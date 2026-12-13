//! Remote sign-in: a CLI with no browser gets a session that a person approves from another device.
//!
//! The CLI keeps two secrets and sends only their hashes: the PKCE verifier V (the broker sees `S256(V)`) and the
//! poll secret P (the broker sees `sha256(P)`). See `docs/protocol.md`; this is the CLI side of that contract.

use crate::error::{Error, Result};
use crate::oauth::{s256, token_urlsafe};
use crate::session::{jwt_claims, now, number};
use crate::target::Target;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;
use url::Url;

/// Seconds between polls, whatever the broker says.
pub const MAX_INTERVAL: f64 = 60.0;
/// Seconds a CLI waits for an approval, whatever the broker says.
pub const MAX_WAIT: f64 = 900.0;

pub enum Body<'a> {
    Json(&'a Value),
    Form(&'a [(&'a str, &'a str)]),
}

pub struct HttpResponse {
    pub status: u16,
    pub body: Map<String, Value>,
    /// Header names in lower case.
    pub headers: HashMap<String, String>,
}

/// One HTTPS request. A network failure is an `Err`; an HTTP error status is an `Ok` response.
pub trait Http {
    fn request(&self, method: &str, url: &str, body: Body, timeout: Duration) -> std::io::Result<HttpResponse>;
}

/// The real network. Redirects are refused: the code verifier goes nowhere else.
pub struct DefaultHttp;

impl Http for DefaultHttp {
    fn request(&self, method: &str, url: &str, body: Body, timeout: Duration) -> std::io::Result<HttpResponse> {
        let agent = ureq::AgentBuilder::new().redirects(0).timeout(timeout).build();
        let request = agent.request(method, url).set("accept", "application/json");
        let result = match body {
            Body::Json(v) => request.set("content-type", "application/json").send_string(&v.to_string()),
            Body::Form(f) => request.send_form(f),
        };
        let response = match result {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => return Err(std::io::Error::new(std::io::ErrorKind::Other, t.to_string())),
        };
        let status = response.status();
        let headers =
            response.headers_names().into_iter().filter_map(|n| response.header(&n).map(|v| (n.to_lowercase(), v.to_string()))).collect();
        let mut raw = Vec::new();
        response.into_reader().take(1024 * 1024).read_to_end(&mut raw)?;
        let body = match serde_json::from_slice::<Value>(&raw) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        Ok(HttpResponse { status, body, headers })
    }
}

pub type Enroll = dyn FnMut(&Value, &str, Option<&str>) -> Result<()>;

/// How a remote sign-in talks to the world. Everything is replaceable so specs need no network or clock.
pub struct RemoteOptions {
    pub http: Box<dyn Http>,
    pub out: Box<dyn FnMut(&str)>,
    pub clock: Box<dyn Fn() -> f64>,
    pub sleep: Box<dyn FnMut(f64)>,
    pub host: Option<String>,
    pub note: Option<String>,
    /// Refuse, and store nothing, when someone else approved. The approval URL and code are often relayed through
    /// chat, so whoever approves first owns the session.
    pub expected_email: Option<String>,
    /// Runs after the exchange and the identity checks and before anything is stored; if it fails, nothing is
    /// stored. Only then does the CLI accept an OpenID nonce chosen by the product's approval page.
    pub enroll: Option<Box<Enroll>>,
    pub token: Box<dyn Fn(usize) -> String>,
    /// The command that starts this sign-in again; a nonce mismatch names it.
    pub login_command: Option<String>,
}

impl Default for RemoteOptions {
    fn default() -> Self {
        RemoteOptions {
            http: Box::new(DefaultHttp),
            out: Box::new(|line| println!("{line}")),
            clock: Box::new(now),
            sleep: Box::new(|s| std::thread::sleep(Duration::from_secs_f64(s))),
            host: None,
            note: None,
            expected_email: None,
            enroll: None,
            token: Box::new(token_urlsafe),
            login_command: None,
        }
    }
}

fn fail(code: &str, message: &str) -> Error {
    Error::remote(code, message, false)
}

fn https(value: Option<&Value>, what: &str) -> Result<String> {
    let bad = || fail("invalid_broker_answer", &format!("The broker answered an unusable {what}."));
    let text = value.and_then(Value::as_str).ok_or_else(bad)?;
    let parsed = Url::parse(text).map_err(|_| bad())?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(bad());
    }
    Ok(text.to_string())
}

fn clamp(value: Option<&Value>, default: f64, low: f64, high: Option<f64>) -> f64 {
    let n = value.and_then(number).unwrap_or(default).max(low);
    high.map_or(n, |h| n.min(h))
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn origin(u: &str) -> Option<(String, String)> {
    let p = Url::parse(u).ok()?;
    let host = p.host_str()?.to_string();
    Some((
        p.scheme().to_string(),
        match p.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        },
    ))
}

/// Sign in through the target's broker and return what `store_token_set` returns. Nothing secret is printed: only
/// the approval URL and the matching code, then the identity signed in as.
pub fn remote_login<R>(target: &Target, opts: &mut RemoteOptions, store_token_set: impl FnOnce(&Value) -> Result<R>) -> Result<R> {
    let Some(broker) = target.broker_endpoint.as_deref() else {
        return Err(fail("remote_unavailable", "This target has no remote sign-in broker; sign in on a machine with a browser."));
    };
    let broker = https(Some(&json!(broker)), "broker endpoint")?;
    let broker = broker.trim_end_matches('/');
    let Some(remote_callback) = target.remote_callback_uri.as_deref() else {
        return Err(fail("remote_unavailable", "This target names no remote callback; sign in on a machine with a browser."));
    };
    let remote_callback = https(Some(&json!(remote_callback)), "remote callback URI")?;
    let expected_origin = origin(&remote_callback);
    let (verifier, poll_secret, nonce) = ((opts.token)(64), (opts.token)(32), (opts.token)(24));
    let host = opts.host.clone().unwrap_or_else(|| hostname::get().map(|h| h.to_string_lossy().into_owned()).unwrap_or_default());
    let mut requester = json!({"host": host, "version": crate::VERSION});
    if let Some(note) = &opts.note {
        requester["note"] = json!(note);
    }
    let timeout = Duration::from_secs(30);
    let start = json!({
        "protocol": crate::PROTOCOL_VERSION,
        "client_id": target.client_id,
        "target": target.api_endpoint,
        "code_challenge": s256(&verifier),
        "code_challenge_method": "S256",
        "poll_secret_hash": sha256_hex(&poll_secret),
        "nonce": nonce,
        "requester": requester,
    });
    let started = opts
        .http
        .request("POST", &format!("{broker}/start"), Body::Json(&start), timeout)
        .map_err(|_| Error::remote("broker_unreachable", "The sign-in broker could not be reached; try again.", true))?;
    if started.status == 429 {
        return Err(Error::remote("too_many_requests", "Too many sign-in attempts from this machine; wait a minute and try again.", true));
    }
    let started_body = Value::Object(started.body);
    if started.status != 200 || started_body.get("protocol").and_then(Value::as_u64) != Some(crate::PROTOCOL_VERSION) {
        let code = started_body.get("error").and_then(Value::as_str).unwrap_or("start_refused").to_string();
        return Err(fail(&code, "The sign-in broker refused to start a sign-in."));
    }
    let url = https(started_body.get("approval_url"), "approval URL")?;
    let (Some(transaction), Some(code)) =
        (started_body.get("transaction").and_then(Value::as_str), started_body.get("matching_code").and_then(Value::as_str))
    else {
        return Err(fail("invalid_broker_answer", "The broker answered an unusable transaction."));
    };
    if origin(&url) != expected_origin {
        return Err(fail("invalid_broker_answer", "The broker pointed at an approval page on another site."));
    }
    let mut interval = clamp(started_body.get("interval"), 5.0, 1.0, Some(MAX_INTERVAL));
    let started_at = (opts.clock)();
    let expires_at = clamp(started_body.get("expires_at"), started_at + 600.0, 0.0, None).min(started_at + MAX_WAIT);
    (opts.out)(&format!("To approve this sign-in, open {url}\nand check that the page shows the code {code}."));

    let poll = json!({"transaction": transaction, "poll_secret": poll_secret});
    let answer = loop {
        if (opts.clock)() >= expires_at {
            return Err(fail("expired_token", "The approval link expired; start the sign-in again."));
        }
        (opts.sleep)(interval);
        // A network failure while polling is safe to repeat: the code is handed over only once, to a poll that knows P.
        let Ok(response) = opts.http.request("POST", &format!("{broker}/poll"), Body::Json(&poll), timeout) else { continue };
        if response.status == 200 {
            break Value::Object(response.body);
        }
        let error = response.body.get("error").and_then(Value::as_str).unwrap_or("").to_string();
        match error.as_str() {
            "authorization_pending" => continue,
            "slow_down" => {
                interval =
                    clamp(response.body.get("interval"), interval + 5.0, 1.0, Some(MAX_INTERVAL)).max(interval + 1.0).min(MAX_INTERVAL);
            }
            _ if response.status == 429 => {
                let wait = response.headers.get("retry-after").map(|s| json!(s)).or_else(|| response.body.get("retry_after").cloned());
                (opts.sleep)(clamp(wait.as_ref(), 60.0, 1.0, Some(MAX_INTERVAL)));
            }
            "access_denied" => return Err(fail("access_denied", "The sign-in was denied on the approval page.")),
            "expired_token" => {
                return Err(fail("expired_token", "The approval link expired or was already used; start the sign-in again."))
            }
            _ if response.status < 500 => {
                let code = if error.is_empty() { "poll_refused" } else { &error };
                return Err(fail(code, "The sign-in broker refused the sign-in."));
            }
            _ => {}
        }
    };

    let redirect_uri = https(answer.get("redirect_uri"), "redirect URI")?;
    if redirect_uri != remote_callback {
        return Err(fail("invalid_broker_answer", "The broker answered a callback this target does not use."));
    }
    let authorization_code = answer.get("code").and_then(Value::as_str).filter(|s| !s.is_empty());
    let Some(authorization_code) = authorization_code else {
        return Err(fail("invalid_broker_answer", "The broker answered without a code."));
    };
    let token_endpoint = https(Some(&json!(target.token_endpoint)), "token endpoint")?;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", target.client_id.as_str()),
        ("code", authorization_code),
        ("redirect_uri", redirect_uri.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    // A network failure during the exchange is not retried: the code is single use and may already be spent.
    let exchanged = opts
        .http
        .request("POST", &token_endpoint, Body::Form(&form), timeout)
        .map_err(|_| fail("exchange_uncertain", "The sign-in provider did not answer; start the sign-in again."))?;
    let tokens = Value::Object(exchanged.body);
    if exchanged.status != 200 {
        let code = tokens.get("error").and_then(Value::as_str).unwrap_or("exchange_refused").to_string();
        return Err(fail(&code, "The sign-in provider refused the code; start the sign-in again."));
    }
    let claims = tokens
        .get("id_token")
        .and_then(Value::as_str)
        .and_then(jwt_claims)
        .ok_or_else(|| fail("invalid_token", "The sign-in provider answered an unreadable token."))?;
    let expected_nonce = match (&opts.enroll, answer.get("nonce").and_then(Value::as_str)) {
        (Some(_), Some(n)) => n.to_string(),
        _ => nonce.clone(),
    };
    if claims.get("nonce").and_then(Value::as_str) != Some(expected_nonce.as_str()) {
        let received = claims.get("nonce");
        let tag = |v: Option<&Value>| match v {
            None | Some(Value::Null) => "none".to_string(),
            Some(Value::String(s)) => sha256_hex(s)[..8].to_string(),
            Some(_) => "invalid".to_string(),
        };
        let diagnostics: Vec<(String, String)> = [
            ("enroll", if opts.enroll.is_some() { "on".to_string() } else { "off".to_string() }),
            ("broker_nonce", if answer.get("nonce").map_or(true, Value::is_null) { "none".into() } else { "handed".into() }),
            ("transaction", tag(Some(&json!(transaction)))),
            ("own_nonce", tag(Some(&json!(nonce)))),
            ("expected_nonce", tag(Some(&json!(expected_nonce)))),
            ("received_nonce", tag(received)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let again = match &opts.login_command {
            Some(c) => format!("Start the sign-in again with `{c}`."),
            None => "Start the sign-in again.".to_string(),
        };
        let tags = diagnostics.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ");
        return Err(Error::Remote {
            code: "nonce_mismatch".into(),
            transient: false,
            message: format!(
                "The sign-in answered tokens for a different request; nothing was saved. {again} If it repeats, report these tags (one-way, no secrets): {tags}."
            ),
            diagnostics,
        });
    }
    let email = claims.get("email").and_then(Value::as_str).map(String::from);
    if let Some(expected) = &opts.expected_email {
        if email.as_deref().unwrap_or("").to_lowercase() != expected.to_lowercase() {
            return Err(fail("unexpected_identity", "Someone other than the expected person approved this sign-in; nothing was saved."));
        }
    }
    if let Some(enroll) = opts.enroll.as_mut() {
        let enrollment = answer.get("enrollment").and_then(Value::as_str);
        enroll(&tokens, transaction, enrollment)?;
    }
    let record = store_token_set(&tokens)?;
    let who = email.or_else(|| claims.get("sub").and_then(Value::as_str).map(String::from)).unwrap_or_else(|| "an unknown identity".into());
    (opts.out)(&format!("Signed in as {who}."));
    Ok(record)
}

impl crate::session::Session {
    /// Remote sign-in that stores the session through this session's store, under the key's lock.
    pub fn login_remote(&mut self, opts: &mut RemoteOptions) -> Result<crate::session::Identity> {
        let target = self.target.clone();
        remote_login(&target, opts, |tokens| self.store_token_set(tokens))
    }
}
