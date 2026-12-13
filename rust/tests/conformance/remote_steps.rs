//! remote_sign_in.feature, client side: an in-process fake of the product's broker, approval pages and provider.

use crate::W;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cli_login::error::Error;
use cli_login::oauth::s256;
use cli_login::remote::{remote_login, Body, Http, HttpResponse, RemoteOptions};
use cli_login::target::Target;
use cli_login::testing::FakeClock;
use cucumber::{given, then, when};
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;
use url::Url;

const API: &str = "https://api.example.test/graphql";
const BROKER: &str = "https://broker.example.test";
const TOKEN: &str = "https://auth.example.test/oauth2/token";

#[derive(Clone, Copy, PartialEq)]
enum State {
    Pending,
    Approved,
    Denied,
}

struct Transaction {
    state: State,
    poll_hash: String,
    challenge: String,
    nonce: String,
    code: Option<String>,
}

#[derive(Clone, Copy)]
pub enum Action {
    Approve,
    Deny,
}

/// The broker, the product's approval pages and a fake sign-in provider, all in-process.
pub struct Product {
    now: FakeClock,
    transactions: HashMap<String, Transaction>,
    issued: HashMap<String, (String, String)>, // authorization code -> (challenge, nonce)
    wrong_nonce: bool,
    approver_email: String,
    actions: Vec<Action>,
    fired: bool,
    printed: Rc<RefCell<Vec<String>>>,
    counter: usize,
}

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

impl Product {
    fn transaction_of(url: &str) -> String {
        Url::parse(url).unwrap().query_pairs().find(|(k, _)| k == "t").unwrap().1.into_owned()
    }

    fn approve(&mut self, url: &str) {
        let t = Self::transaction_of(url);
        let code = format!("code-{}", self.issued.len());
        let tx = self.transactions.get_mut(&t).expect("a known transaction");
        self.issued.insert(code.clone(), (tx.challenge.clone(), tx.nonce.clone()));
        tx.state = State::Approved;
        tx.code = Some(code);
    }

    fn deny(&mut self, url: &str) {
        self.transactions.get_mut(&Self::transaction_of(url)).unwrap().state = State::Denied;
    }

    fn start(&mut self, body: &Value) -> (u16, Value) {
        if body["target"] != json!(API) || body["client_id"] != json!("client-1") {
            return (400, json!({"protocol": 1, "error": "invalid_target"}));
        }
        self.counter += 1;
        let t = format!("tx{:020}", self.counter);
        self.transactions.insert(
            t.clone(),
            Transaction {
                state: State::Pending,
                poll_hash: body["poll_secret_hash"].as_str().unwrap().into(),
                challenge: body["code_challenge"].as_str().unwrap().into(),
                nonce: body["nonce"].as_str().unwrap().into(),
                code: None,
            },
        );
        (
            200,
            json!({
                "protocol": 1, "transaction": t, "matching_code": "BCDF-GHJK",
                "approval_url": format!("https://app.example.test/cli/approve?t={t}"),
                "interval": 5, "expires_at": self.now.now() + 600.0,
            }),
        )
    }

    fn poll(&mut self, body: &Value) -> (u16, Value) {
        if !self.fired {
            self.fired = true;
            let url = self.printed.borrow()[0].split_whitespace().nth(5).unwrap().to_string();
            for action in std::mem::take(&mut self.actions) {
                match action {
                    Action::Approve => self.approve(&url),
                    Action::Deny => self.deny(&url),
                }
            }
        }
        let t = body["transaction"].as_str().unwrap_or("");
        let known =
            self.transactions.get(t).filter(|tx| Some(tx.poll_hash.as_str()) == body["poll_secret"].as_str().map(sha256_hex).as_deref());
        match known.map(|tx| (tx.state, tx.code.clone())) {
            None => (400, json!({"protocol": 1, "error": "expired_token"})),
            Some((State::Approved, code)) => {
                self.transactions.remove(t);
                (200, json!({"protocol": 1, "code": code, "redirect_uri": "https://app.example.test/cli/callback"}))
            }
            Some((State::Denied, _)) => (400, json!({"protocol": 1, "error": "access_denied"})),
            Some((State::Pending, _)) => (400, json!({"protocol": 1, "error": "authorization_pending", "interval": 5})),
        }
    }

    fn exchange(&mut self, form: &[(&str, &str)]) -> (u16, Value) {
        let field = |name: &str| form.iter().find(|(k, _)| *k == name).map(|(_, v)| *v).unwrap_or("");
        match self.issued.get(field("code")) {
            Some((challenge, nonce)) if s256(field("code_verifier")) == *challenge => {
                let nonce = if self.wrong_nonce { "another".to_string() } else { nonce.clone() };
                self.issued.remove(field("code"));
                let claims = json!({"nonce": nonce, "email": self.approver_email, "sub": "person-1"});
                let id_token = format!("h.{}.s", URL_SAFE_NO_PAD.encode(claims.to_string()));
                (200, json!({"id_token": id_token, "access_token": "access-token", "refresh_token": "refresh-token", "expires_in": 3600}))
            }
            _ => (400, json!({"error": "invalid_grant"})),
        }
    }
}

struct ProductHttp(Rc<RefCell<Product>>);

impl Http for ProductHttp {
    fn request(&self, _method: &str, url: &str, body: Body, _timeout: Duration) -> std::io::Result<HttpResponse> {
        let mut p = self.0.borrow_mut();
        let (status, answer) = match (url, body) {
            (u, Body::Json(b)) if u == format!("{BROKER}/start") => p.start(b),
            (u, Body::Json(b)) if u == format!("{BROKER}/poll") => p.poll(b),
            (TOKEN, Body::Form(f)) => p.exchange(f),
            _ => panic!("unexpected request to {url}"),
        };
        let body: Map<String, Value> = answer.as_object().cloned().unwrap_or_default();
        Ok(HttpResponse { status, body, headers: HashMap::new() })
    }
}

#[derive(Default)]
pub struct Remote {
    product: Option<Rc<RefCell<Product>>>,
    printed: Rc<RefCell<Vec<String>>>,
    stored: Vec<Value>,
    expected_email: Option<String>,
    actions: Vec<Action>,
    clock: Option<FakeClock>,
}

fn target() -> Target {
    Target::new(
        "https://idp.example.test/pool-1",
        "client-1",
        "https://auth.example.test",
        TOKEN,
        API,
        "key-1",
        "example-product",
        "http://127.0.0.1:5182/oauth/callback",
        Some(BROKER),
        Some("https://app.example.test/cli/callback"),
    )
    .unwrap()
}

#[given("a product with a broker and its approval pages")]
fn product(w: &mut W) {
    let clock = FakeClock::new(1000.0);
    let printed: Rc<RefCell<Vec<String>>> = Default::default();
    w.remote = Remote {
        product: Some(Rc::new(RefCell::new(Product {
            now: clock.clone(),
            transactions: HashMap::new(),
            issued: HashMap::new(),
            wrong_nonce: false,
            approver_email: "person@example.test".into(),
            actions: vec![],
            fired: false,
            printed: printed.clone(),
            counter: 0,
        }))),
        printed,
        clock: Some(clock),
        ..Default::default()
    };
    w.error = None;
}

#[given(regex = r"^the CLI expects to be signed in as (\S+)$")]
fn expect(w: &mut W, email: String) {
    w.remote.expected_email = Some(email);
}

#[when("the CLI starts a remote sign-in")]
fn start(w: &mut W) {
    w.remote.actions.clear();
}

fn finish(w: &mut W) {
    let r = &mut w.remote;
    let product = r.product.clone().unwrap();
    product.borrow_mut().actions = r.actions.clone();
    let (clock, sleep_clock, printed) = (r.clock.clone().unwrap(), r.clock.clone().unwrap(), r.printed.clone());
    let mut opts = RemoteOptions {
        http: Box::new(ProductHttp(product)),
        out: Box::new(move |line| printed.borrow_mut().push(line.into())),
        clock: Box::new(move || clock.now()),
        sleep: Box::new(move |s| sleep_clock.advance(s)),
        host: Some("cloud-box".into()),
        expected_email: r.expected_email.clone(),
        login_command: Some("app login --remote example.test".into()),
        ..Default::default()
    };
    let stored = Rc::new(RefCell::new(Vec::new()));
    let sink = stored.clone();
    let result = remote_login(&target(), &mut opts, |tokens| {
        sink.borrow_mut().push(tokens.clone());
        Ok(())
    });
    r.stored = stored.borrow().clone();
    w.error = result.err();
}

#[when(regex = r"^(\S+@\S+) approves it( first)?$")]
fn someone_approves(w: &mut W, email: String, _first: String) {
    w.remote.product.as_ref().unwrap().borrow_mut().approver_email = email;
    w.remote.actions.push(Action::Approve);
    finish(w);
}

#[when("the person approves it in their browser after checking the code")]
fn approve(w: &mut W) {
    w.remote.actions.push(Action::Approve);
    finish(w);
}

#[when("the person denies it on the approval page")]
fn deny(w: &mut W) {
    w.remote.actions.push(Action::Deny);
    finish(w);
}

#[when("nobody approves it for ten minutes")]
fn nobody(w: &mut W) {
    finish(w);
}

#[when("the person approves it but the sign-in provider answers tokens for a different nonce")]
fn wrong_nonce(w: &mut W) {
    w.remote.product.as_ref().unwrap().borrow_mut().wrong_nonce = true;
    w.remote.actions.push(Action::Approve);
    finish(w);
}

#[then("the CLI stores one session")]
fn stored_one(w: &mut W) {
    assert!(w.error.is_none(), "{:?}", w.error);
    assert_eq!(w.remote.stored.len(), 1);
    assert_eq!(w.remote.stored[0]["refresh_token"], "refresh-token");
}

#[then("the CLI printed only the approval URL and the matching code")]
fn printed_only(w: &mut W) {
    let printed = w.remote.printed.borrow().join("\n");
    assert!(printed.contains("open https://app.example.test/cli/approve?t="), "{printed}");
    assert!(printed.contains("code BCDF-GHJK."), "{printed}");
    for secret in ["access-token", "refresh-token", "code-0"] {
        assert!(!printed.contains(secret), "{printed}");
    }
}

#[then("no session is stored")]
fn nothing(w: &mut W) {
    assert!(w.remote.stored.is_empty());
}

fn code_of(w: &W) -> String {
    w.error.as_ref().and_then(Error::code).map(String::from).unwrap_or_default()
}

#[then("the CLI reports that the sign-in was denied")]
fn denied(w: &mut W) {
    assert_eq!(code_of(w), "access_denied");
}

#[then("the CLI reports that the approval link expired")]
fn expired(w: &mut W) {
    assert_eq!(code_of(w), "expired_token");
}

#[then("the CLI reports that the tokens were for a different request")]
fn nonce(w: &mut W) {
    assert_eq!(code_of(w), "nonce_mismatch");
}

#[then("the report tells the person to start the sign-in again and that nothing was saved")]
fn nonce_again(w: &mut W) {
    let message = w.error.as_ref().unwrap().to_string();
    assert!(
        message.contains("Start the sign-in again with `app login --remote example.test`.") && message.contains("nothing was saved"),
        "{message}"
    );
}

#[then("the report carries one-way tags that tell the cases apart and no nonce or token")]
fn nonce_tags(w: &mut W) {
    let error = w.error.as_ref().unwrap();
    let tags: HashMap<&str, &str> = error.diagnostics().iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let mut keys: Vec<&str> = tags.keys().copied().collect();
    keys.sort();
    assert_eq!(keys, ["broker_nonce", "enroll", "expected_nonce", "own_nonce", "received_nonce", "transaction"]);
    assert_ne!(tags["received_nonce"], tags["expected_nonce"]);
    let message = error.to_string();
    assert!(!message.contains("another") && !message.contains("tx0000"), "{message}");
}

#[then("the CLI reports that someone else approved the sign-in")]
fn someone_else(w: &mut W) {
    assert_eq!(code_of(w), "unexpected_identity");
}

#[then(regex = r"^the CLI printed that it is signed in as (\S+)$")]
fn signed_in_as(w: &mut W, email: String) {
    assert_eq!(w.remote.printed.borrow().last().unwrap(), &format!("Signed in as {email}."));
}
