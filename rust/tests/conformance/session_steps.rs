//! login_session.feature.

use crate::{EnrollLog, W};
use cli_login::error::Error;
use cli_login::session::{LoginHooks, Session};
use cli_login::testing::{make_id_token, make_target, FakeClock, FakeProvider, FakeStore};
use cucumber::{given, then, when};
use serde_json::{json, Value};

fn new_session(w: &W) -> Session {
    let clock = w.clock.clone();
    let shared = w.shared.clone();
    Session::with_parts(w.target.clone().unwrap(), Box::new(w.store.clone()), Box::new(w.provider.clone()))
        .clock(move || clock.now())
        .receive(move |_callback, url, state, _timeout| {
            let mut s = shared.borrow_mut();
            s.browsers.push("browser".into());
            s.authorize_url = url.into();
            s.state = state.into();
            Ok("fixture-code".into())
        })
        .state_dir(w.dir.as_ref().unwrap().path())
        .login_command("tool login")
}

#[given("a target with an isolated provider and secure store")]
fn isolated(w: &mut W) {
    w.dir = Some(tempfile::tempdir().unwrap());
    w.target = Some(make_target());
    w.clock = FakeClock::new(1000.0);
    w.store = FakeStore::default();
    w.provider = FakeProvider::new(w.clock.clone());
    w.shared = Default::default();
    w.error = None;
    w.session = Some(new_session(w));
}

#[given("the person has signed in")]
fn signed_in(w: &mut W) {
    w.session.as_mut().unwrap().login().unwrap();
    w.shared.borrow_mut().browsers.clear();
    w.saved = w.store.data.borrow().get("key-1").cloned();
}

#[when("the person completes the local sign-in")]
fn local_sign_in(w: &mut W) {
    w.identity = Some(w.session.as_mut().unwrap().login().unwrap());
}

#[then("the tool reports the person's identity")]
fn identity(w: &mut W) {
    assert_eq!(w.identity.as_ref().unwrap().subject, "person-1");
}

#[then("the report contains no token")]
fn no_token(w: &mut W) {
    assert!(!format!("{:?}", w.identity).contains("refresh-secret"));
}

#[then("the secure store holds the session")]
fn holds(w: &mut W) {
    let raw = w.store.data.borrow().get("key-1").cloned().expect("a stored session");
    assert_eq!(serde_json::from_str::<Value>(&raw).unwrap()["subject"], "person-1");
}

#[when("a restarted tool is used after 25 simulated hours")]
fn restarted(w: &mut W) {
    w.clock.advance(25.0 * 3600.0);
    let mut session = new_session(w);
    w.shared.borrow_mut().browsers.clear();
    session.headers("https://api.example.test/graphql").unwrap();
    w.session = Some(session);
}

#[then("it renews with the stored refresh token and opens no browser")]
fn renewed(w: &mut W) {
    let calls = w.provider.calls.borrow();
    let (_, fields) = calls.last().unwrap();
    assert!(fields.contains(&("grant_type".into(), "refresh_token".into())));
    assert!(w.shared.borrow().browsers.is_empty());
}

#[then("this evidence is labelled simulated rather than elapsed live testing")]
fn simulated(_: &mut W) {} // the clock is a FakeClock by construction

fn attempt_renewal(w: &mut W) {
    w.clock.advance(4000.0);
    let mut session = new_session(w);
    w.error = session.headers("https://api.example.test/graphql").err();
    w.session = Some(session);
}

#[when("the provider is unavailable at renewal time")]
fn unavailable(w: &mut W) {
    *w.provider.failure.borrow_mut() = Some(Error::oauth("temporarily_unavailable", true, None));
    attempt_renewal(w);
}

#[then("the tool reports a temporary failure")]
fn temporary(w: &mut W) {
    assert!(w.error.as_ref().unwrap().is_transient());
}

#[then("the stored session is unchanged")]
fn unchanged(w: &mut W) {
    assert_eq!(w.store.data.borrow().get("key-1").cloned(), w.saved);
}

#[when("the provider says the refresh token was revoked")]
fn revoked(w: &mut W) {
    *w.provider.failure.borrow_mut() = Some(Error::oauth("invalid_grant", false, None));
    attempt_renewal(w);
}

#[then("the tool asks the person to sign in again")]
fn asks(w: &mut W) {
    assert!(w.error.as_ref().unwrap().to_string().contains("tool login"));
}

#[then("the stored session is removed")]
fn removed(w: &mut W) {
    assert!(w.store.data.borrow().get("key-1").is_none());
}

#[when("the provider returns a token for a different subject")]
fn other_subject(w: &mut W) {
    *w.provider.subject.borrow_mut() = "someone-else".into();
    attempt_renewal(w);
}

#[then("nothing new is saved")]
fn nothing_new(w: &mut W) {
    assert!(matches!(w.error, Some(Error::Auth(_))));
    assert_eq!(w.store.data.borrow().get("key-1").cloned(), w.saved);
}

#[when("the provider returns a token for another issuer")]
fn other_issuer(w: &mut W) {
    let response = json!({"id_token": make_id_token(w.clock.now(), "person-1", "https://evil.example.test", None), "refresh_token": "refresh-secret", "expires_in": 3600});
    w.error = w.session.as_mut().unwrap().store_token_set(&response).err();
}

#[then("nothing is saved")]
fn nothing_saved(w: &mut W) {
    assert!(w.store.data.borrow().is_empty() && !w.error.as_ref().unwrap().to_string().contains("refresh-secret"));
}

#[when("the person signs out while the provider is unreachable")]
fn offline_logout(w: &mut W) {
    w.provider.revocation_failure.set(true);
    w.logout = Some(new_session(w).logout().unwrap());
}

#[when("the person signs out while the provider is reachable")]
fn online_logout(w: &mut W) {
    w.logout = Some(new_session(w).logout().unwrap());
}

#[then("the local session is removed")]
fn local_removed(w: &mut W) {
    assert!(w.logout.as_ref().unwrap().local_session_removed && w.store.data.borrow().get("key-1").is_none());
}

#[then("remote revocation is reported as unconfirmed")]
fn unconfirmed(w: &mut W) {
    assert_eq!(w.logout.as_ref().unwrap().remote_revocation, "unconfirmed");
}

#[then("remote revocation is reported as confirmed")]
fn confirmed(w: &mut W) {
    assert_eq!(w.logout.as_ref().unwrap().remote_revocation, "confirmed");
}

#[when("the secure store is locked")]
fn locked(w: &mut W) {
    w.store.locked.set(true);
    w.calls_before = w.provider.calls.borrow().len();
    w.error = new_session(w).headers("https://api.example.test/graphql").err();
}

#[then("asking for headers fails with recovery guidance")]
fn guidance(w: &mut W) {
    assert!(w.error.as_ref().unwrap().to_string().contains("unlock"));
}

#[then("the provider is not contacted")]
fn not_contacted(w: &mut W) {
    assert_eq!(w.provider.calls.borrow().len(), w.calls_before);
}

#[then("the sign-in request carries no nonce")]
fn carries_no_nonce(w: &mut W) {
    assert!(!w.shared.borrow().authorize_url.contains("nonce"));
}

// ---- local sign-in with enrollment ---------------------------------------------------------------------------

#[given("the product prepares an enrollment with a nonce")]
fn product_prepares(w: &mut W) {
    *w.provider.nonce.borrow_mut() = Some("product-nonce".into());
    w.fail_enroll.set(false);
    w.shared.borrow_mut().enroll = EnrollLog::default();
    w.enroll_ready = true;
}

#[given("the provider answers tokens for a different nonce")]
fn different_nonce(w: &mut W) {
    *w.provider.nonce.borrow_mut() = Some("someone-elses-nonce".into());
}

#[given("enrollment will fail")]
fn enrollment_fails(w: &mut W) {
    w.fail_enroll.set(true);
}

fn hooks(w: &W) -> LoginHooks {
    let (log_a, log_b) = (w.shared.clone(), w.shared.clone());
    let store = w.store.clone();
    let fail = w.fail_enroll.clone();
    LoginHooks {
        prepare: Some(Box::new(move |state| {
            log_a.borrow_mut().enroll.prepare_state = Some(state.into());
            Ok(("product-nonce".to_string(), json!({"opaque": "enrollment"})))
        })),
        enroll: Some(Box::new(move |_tokens, state, enrollment| {
            let stored = cli_login::stores::Store::get(&store, "key-1").unwrap();
            let mut s = log_b.borrow_mut();
            s.enroll.state = Some(state.into());
            s.enroll.enrollment = Some(enrollment.clone());
            s.enroll.stored = Some(stored);
            if fail.get() {
                Err(Error::auth("enrollment failed"))
            } else {
                Ok(())
            }
        })),
    }
}

#[when("the person completes the local sign-in with enrollment")]
fn sign_in_with_enrollment(w: &mut W) {
    let h = hooks(w);
    w.identity = Some(w.session.as_mut().unwrap().login_with(h).unwrap());
}

#[when("the person tries the local sign-in with enrollment")]
fn try_sign_in_with_enrollment(w: &mut W) {
    let h = hooks(w);
    w.refusal = w.session.as_mut().unwrap().login_with(h).err();
}

#[then("the sign-in request carries the product's nonce")]
fn carries_nonce(w: &mut W) {
    assert!(w.shared.borrow().authorize_url.contains("nonce=product-nonce"));
}

#[then("enrollment ran with the raw state and the opaque enrollment")]
fn enrollment_ran(w: &mut W) {
    let s = w.shared.borrow();
    assert_eq!(s.enroll.state, s.enroll.prepare_state);
    assert_eq!(s.enroll.state.as_deref(), Some(s.state.as_str()));
    assert_eq!(s.enroll.enrollment, Some(json!({"opaque": "enrollment"})));
}

#[then("the secure store held nothing while enrolling")]
fn nothing_while_enrolling(w: &mut W) {
    assert_eq!(w.shared.borrow().enroll.stored, Some(None));
}

#[then(regex = r#"^the sign-in is refused with "([^"]*)"$"#)]
fn refused_with(w: &mut W, code: String) {
    let e = w.refusal.as_ref().expect("a refusal");
    let said = e.code().map(String::from).unwrap_or_else(|| e.to_string());
    assert!(said.contains(&code), "{said}");
}

#[then("the secure store holds no session")]
fn holds_no_session(w: &mut W) {
    assert!(w.store.data.borrow().get("key-1").is_none());
}

#[then("the refresh token was revoked")]
fn refresh_revoked(w: &mut W) {
    let calls = w.provider.calls.borrow();
    let (url, fields) = calls.last().unwrap();
    let token = fields.iter().find(|(k, _)| k == "token").map(|(_, v)| v.clone()).unwrap_or_default();
    assert!(*url == w.target.as_ref().unwrap().revoke_endpoint() && token.starts_with("refresh-secret"), "{url}");
}
