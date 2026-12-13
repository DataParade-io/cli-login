//! target.feature and oauth_provider.feature.

use crate::W;
use cli_login::error::Error;
use cli_login::oauth::{HttpProvider, Provider, RawResponse, Transport};
use cli_login::target::Target;
use cli_login::testing::make_target;
use cucumber::{given, then, when};
use std::cell::RefCell;
use std::rc::Rc;

const BROKER: &str = "https://broker.example.test/";
const REMOTE: &str = "https://app.example.test/cli/callback";

fn build(w: &mut W, broker: Option<&str>, remote: Option<&str>) {
    let base = make_target();
    match Target::new(
        &base.issuer,
        &base.client_id,
        &base.oauth_domain,
        &base.token_endpoint,
        &base.api_endpoint,
        &base.key,
        &base.namespace,
        &base.callback_uri,
        broker,
        remote,
    ) {
        Ok(t) => (w.target, w.error) = (Some(t), None),
        Err(e) => (w.target, w.error) = (None, Some(e)),
    }
}

#[given("a target with a broker and an HTTPS remote callback")]
fn broker_and_remote(w: &mut W) {
    build(w, Some(BROKER), Some(REMOTE));
}
#[given("a target with a broker and no remote callback")]
fn broker_only(w: &mut W) {
    build(w, Some(BROKER), None);
}
#[given("a target with a remote callback and no broker")]
fn remote_only(w: &mut W) {
    build(w, None, Some(REMOTE));
}
#[given("a target with a broker and a plain HTTP remote callback")]
fn plain_remote(w: &mut W) {
    build(w, Some(BROKER), Some("http://app.example.test/cli/callback"));
}
#[then("the target is accepted")]
fn accepted(w: &mut W) {
    assert!(w.error.is_none(), "{:?}", w.error);
    assert_eq!(w.target.as_ref().unwrap().remote_callback_uri.as_deref(), Some(REMOTE));
}
#[then("it keeps its loopback callback for local sign-in")]
fn keeps_loopback(w: &mut W) {
    assert!(w.target.as_ref().unwrap().has_loopback_callback());
}
#[then("the target is refused because it needs a remote callback")]
fn needs_remote(w: &mut W) {
    assert!(w.error.as_ref().unwrap().to_string().contains("remote callback"));
}
#[then("the target is refused because it needs a broker")]
fn needs_broker(w: &mut W) {
    assert!(w.error.as_ref().unwrap().to_string().contains("broker"));
}
#[then("the target is refused")]
fn refused(w: &mut W) {
    assert!(w.error.is_some());
}

// ---- oauth_provider.feature ------------------------------------------------------------------------------------

struct Fixed(Rc<RefCell<(u16, Vec<u8>)>>);

impl Transport for Fixed {
    fn post_form(&self, _: &str, _: &[(&str, &str)]) -> Result<RawResponse, ()> {
        let (status, body) = self.0.borrow().clone();
        Ok(RawResponse { status, body })
    }
}

#[given("a provider endpoint that redirects")]
fn redirects(w: &mut W) {
    *w.transport.borrow_mut() = (302, b"{}".to_vec());
}
#[given("a provider that answers invalid_grant")]
fn invalid_grant(w: &mut W) {
    *w.transport.borrow_mut() = (400, br#"{"error": "invalid_grant"}"#.to_vec());
}
#[given("a provider that answers with status 503")]
fn unavailable(w: &mut W) {
    *w.transport.borrow_mut() = (503, b"{}".to_vec());
}

fn post(w: &mut W, url: &str) {
    let provider = HttpProvider::with_transport(Box::new(Fixed(w.transport.clone())));
    w.error = provider.post(url, &[("refresh_token", "secret-value")]).err();
}

#[when("the tool posts a refresh request")]
fn refresh(w: &mut W) {
    post(w, "https://auth.example.test/oauth2/token");
}
#[when("the tool posts to a plain HTTP endpoint")]
fn plain(w: &mut W) {
    *w.transport.borrow_mut() = (200, b"{}".to_vec());
    post(w, "http://auth.example.test/oauth2/token");
}
#[then("the request is rejected and the redirect is not followed")]
fn rejected(w: &mut W) {
    assert!(matches!(w.error, Some(Error::Auth(_))), "{:?}", w.error);
}
#[then("the failure is a permanent session error")]
fn permanent(w: &mut W) {
    assert!(matches!(&w.error, Some(Error::OAuth { transient: false, .. })));
}
#[then("the failure is transient")]
fn transient(w: &mut W) {
    assert!(w.error.as_ref().unwrap().is_transient());
}
#[then("the request is rejected")]
fn plain_rejected(w: &mut W) {
    assert!(matches!(&w.error, Some(Error::Auth(m)) if m.contains("HTTPS")));
}
