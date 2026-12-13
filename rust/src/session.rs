//! A renewable session: login, renewal, status and logout with honest revocation.
//!
//! The stored record is the same JSON the Python library writes (`subject`, `label`, `refresh_token`,
//! `created_at`), under the same store key and namespace, guarded by the same per-key lock file.

use crate::error::{Error, Result};
use crate::locks::{default_state_dir, key_lock};
use crate::oauth::{authorization_url, pkce_pair, receive_code, token_urlsafe, HttpProvider, Provider, Receive};
use crate::stores::{open_store, Store};
use crate::target::Target;
use base64::{
    alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    Engine,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ApiToken {
    /// The ID token (Papyrus's AppSync).
    Id,
    /// The access token, only ever held in memory, never stored (an API that checks Cognito access tokens).
    Access,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub subject: String,
    pub label: String,
    pub created_at: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Status {
    pub signed_in: bool,
    pub subject: Option<String>,
    pub label: Option<String>,
    pub access_expires_at: Option<f64>,
    pub elapsed_session_seconds: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Logout {
    pub local_session_removed: bool,
    /// `not_needed`, `unconfirmed` or `confirmed`.
    pub remote_revocation: &'static str,
}

/// Optional hooks for a product whose sign-in enrolls each login.
#[derive(Default)]
pub struct LoginHooks {
    pub prepare: Option<Box<dyn FnMut(&str) -> Result<(String, Value)>>>,
    pub enroll: Option<Box<dyn FnMut(&Value, &str, &Value) -> Result<()>>>,
}

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

const LENIENT: GeneralPurpose =
    GeneralPurpose::new(&alphabet::URL_SAFE, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent));

/// The payload of a JWT received straight from the token endpoint over TLS. Display and binding only; the API
/// verifies the signature.
pub(crate) fn jwt_claims(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = LENIENT.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub(crate) fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
    .filter(|n| n.is_finite())
}

pub struct Session {
    pub target: Target,
    store: Box<dyn Store>,
    provider: Box<dyn Provider>,
    clock: Box<dyn Fn() -> f64>,
    receive: Box<Receive>,
    state_dir: PathBuf,
    login_command: String,
    identity_provider: Option<String>,
    api_token: ApiToken,
    bearer: bool,
    token: Option<String>,
    expires: f64,
    subject: Option<String>,
}

struct Record {
    subject: String,
    label: String,
    refresh_token: String,
    created_at: f64,
}

impl Session {
    /// A session on this machine's secure store (see [`open_store`]), talking to the real provider.
    pub fn new(target: Target) -> Result<Session> {
        let store = open_store(&target, &Default::default())?;
        Ok(Session::with_parts(target, store, Box::new(HttpProvider::default())))
    }

    pub fn with_parts(target: Target, store: Box<dyn Store>, provider: Box<dyn Provider>) -> Session {
        let state_dir = default_state_dir(&target.namespace);
        Session {
            target,
            store,
            provider,
            clock: Box::new(now),
            receive: Box::new(receive_code),
            state_dir,
            login_command: "login".into(),
            identity_provider: None,
            api_token: ApiToken::Id,
            bearer: false,
            token: None,
            expires: 0.0,
            subject: None,
        }
    }

    pub fn clock(mut self, clock: impl Fn() -> f64 + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }
    pub fn receive(mut self, receive: impl Fn(&str, &str, &str, f64) -> Result<String> + 'static) -> Self {
        self.receive = Box::new(receive);
        self
    }
    pub fn state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = dir.into();
        self
    }
    pub fn login_command(mut self, command: &str) -> Self {
        self.login_command = command.into();
        self
    }
    pub fn identity_provider(mut self, name: &str) -> Self {
        self.identity_provider = Some(name.into());
        self
    }
    /// Which token `headers()` hands to the API, and whether it is prefixed `Bearer`.
    pub fn api_token(mut self, token: ApiToken, bearer: bool) -> Self {
        self.api_token = token;
        self.bearer = bearer;
        self
    }

    fn record(&self) -> Result<Record> {
        let raw = self.store.get(&self.target.key)?.ok_or_else(|| Error::auth(format!("No session; run `{}`.", self.login_command)))?;
        let invalid = || Error::auth(format!("Stored session is invalid; run `{}` to replace it.", self.login_command));
        let v: Value = serde_json::from_str(&raw).map_err(|_| invalid())?;
        let text = |k: &str| v.get(k).and_then(Value::as_str).map(String::from);
        let refresh_token = text("refresh_token").filter(|s| !s.is_empty()).ok_or_else(invalid)?;
        let subject = text("subject").filter(|s| !s.is_empty()).ok_or_else(invalid)?;
        let label = text("label").ok_or_else(invalid)?;
        let created_at = v.get("created_at").and_then(number).ok_or_else(invalid)?;
        Ok(Record { subject, label, refresh_token, created_at })
    }

    /// Check a token response against the target and save the session under the key's lock.
    pub fn store_token_set(&mut self, response: &Value) -> Result<Identity> {
        let _hold = key_lock(&self.state_dir, &self.target.key)?;
        self.store_locked(response, None)
    }

    fn store_locked(&mut self, response: &Value, previous: Option<&Record>) -> Result<Identity> {
        let mismatch = || Error::auth("Provider token does not match the configured identity or client. No new session was saved.");
        let check = || -> Option<(Value, String, f64, String)> {
            let id_token = response.get("id_token")?.as_str()?;
            let claims = jwt_claims(id_token)?;
            let t = &self.target;
            let now = (self.clock)();
            let sub = claims.get("sub")?.as_str().filter(|s| !s.is_empty())?;
            if claims.get("iss")?.as_str()? != t.issuer
                || claims.get("aud")?.as_str()? != t.client_id
                || claims.get("token_use")?.as_str()? != "id"
                || previous.map_or(false, |p| sub != p.subject)
                || number(claims.get("exp")?)? <= now
            {
                return None;
            }
            let expires_in = number(response.get("expires_in")?)?;
            let mut expires = number(claims.get("exp")?)?.min(now + expires_in);
            let mut value = id_token.to_string();
            if self.api_token == ApiToken::Access {
                value = response.get("access_token")?.as_str()?.to_string();
                let access = jwt_claims(&value)?;
                if access.get("iss")?.as_str()? != t.issuer
                    || access.get("client_id")?.as_str()? != t.client_id
                    || access.get("token_use")?.as_str()? != "access"
                    || access.get("sub")?.as_str()? != sub
                {
                    return None;
                }
                expires = expires.min(number(access.get("exp")?)?);
            }
            if expires <= now {
                return None;
            }
            let refresh = response
                .get("refresh_token")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| previous.map(|p| p.refresh_token.clone()))?;
            Some((claims.clone(), value, expires, refresh))
        };
        let (claims, value, expires, refresh) = check().ok_or_else(mismatch)?;
        let subject = claims["sub"].as_str().unwrap_or_default().to_string();
        let label = claims.get("email").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(&subject).to_string();
        let created_at = previous.map_or_else(|| (self.clock)(), |p| p.created_at);
        let record = json!({"subject": subject, "label": label, "refresh_token": refresh, "created_at": created_at});
        self.store.set(&self.target.key, &record.to_string())?;
        self.token = Some(value);
        self.expires = expires;
        self.subject = Some(subject.clone());
        Ok(Identity { subject, label, created_at })
    }

    /// Local browser sign-in on the target's loopback callback.
    pub fn login(&mut self) -> Result<Identity> {
        self.login_with(LoginHooks::default())
    }

    /// Local sign-in for a product whose sign-in enrolls each login. `hooks.prepare(state)` returns the OpenID nonce
    /// and an opaque enrollment before the authorize URL is built; the ID token must carry the nonce back or nothing
    /// is saved. `hooks.enroll(tokens, state, enrollment)` runs after the exchange and the nonce check, before
    /// anything is stored; if it fails, the tokens are discarded and the refresh token is revoked on a best-effort
    /// basis.
    pub fn login_with(&mut self, mut hooks: LoginHooks) -> Result<Identity> {
        if !self.target.has_loopback_callback() {
            return Err(Error::auth("Local sign-in needs a loopback callback; this target's callback is not one."));
        }
        let state = token_urlsafe(32);
        let (verifier, challenge) = pkce_pair();
        let (mut nonce, mut enrollment) = (None, Value::Null);
        if let Some(prepare) = hooks.prepare.as_mut() {
            let (n, e) = prepare(&state)?;
            if n.is_empty() {
                return Err(Error::auth("prepare must return a non-empty nonce"));
            }
            nonce = Some(n);
            enrollment = e;
        }
        let url = authorization_url(&self.target, &state, &challenge, self.identity_provider.as_deref(), nonce.as_deref());
        let code = (self.receive)(&self.target.callback_uri, &url, &state, 180.0)?;
        let _hold = key_lock(&self.state_dir, &self.target.key)?;
        let response = self.provider.post(
            &self.target.token_endpoint,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &self.target.client_id),
                ("code", &code),
                ("redirect_uri", &self.target.callback_uri),
                ("code_verifier", &verifier),
            ],
        )?;
        if nonce.is_some() || hooks.enroll.is_some() {
            let checked = (|| -> Result<()> {
                if let Some(expected) = &nonce {
                    let claims = response
                        .get("id_token")
                        .and_then(Value::as_str)
                        .and_then(jwt_claims)
                        .ok_or_else(|| Error::remote("invalid_token", "The sign-in provider answered an unreadable token.", false))?;
                    if claims.get("nonce").and_then(Value::as_str) != Some(expected.as_str()) {
                        return Err(Error::remote(
                            "nonce_mismatch",
                            "The sign-in answered tokens for a different request; nothing was saved.",
                            false,
                        ));
                    }
                }
                match hooks.enroll.as_mut() {
                    Some(enroll) => enroll(&response, &state, &enrollment),
                    None => Ok(()),
                }
            })();
            if let Err(error) = checked {
                self.revoke_quietly(&response);
                return Err(error);
            }
        }
        self.store_locked(&response, None)
    }

    /// Best effort: an unsaved login must not leave a live refresh token behind.
    fn revoke_quietly(&self, response: &Value) {
        if let Some(refresh) = response.get("refresh_token").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let _ = self.provider.post(&self.target.revoke_endpoint(), &[("client_id", &self.target.client_id), ("token", refresh)]);
        }
    }

    /// Headers for the target's API, renewing the session first when the token is about to expire.
    pub fn headers(&mut self, endpoint: &str) -> Result<BTreeMap<String, String>> {
        if endpoint != self.target.api_endpoint {
            return Err(Error::auth("Endpoint does not match the signed-in target; sign in to the target that owns it."));
        }
        let _hold = key_lock(&self.state_dir, &self.target.key)?;
        let record = self.record()?; // Check even with a cached access token: local logout must win.
        if self.subject.as_deref().map_or(false, |s| s != record.subject) {
            self.token = None; // Another process explicitly signed in as a different person.
        }
        if self.token.is_none() || self.expires <= (self.clock)() + 60.0 {
            let response = self.provider.post(
                &self.target.token_endpoint,
                &[("grant_type", "refresh_token"), ("client_id", &self.target.client_id), ("refresh_token", &record.refresh_token)],
            );
            let response = match response {
                Ok(r) => r,
                Err(Error::OAuth { code, transient, .. }) => {
                    if code == "invalid_grant" {
                        self.store.delete(&self.target.key)?;
                        self.token = None;
                    }
                    return Err(Error::oauth(&code, transient, Some(&self.login_command)));
                }
                Err(other) => return Err(other),
            };
            self.store_locked(&response, Some(&record))?;
        }
        let token = self.token.clone().unwrap_or_default();
        let value = if self.bearer { format!("Bearer {token}") } else { token };
        Ok(BTreeMap::from([("content-type".into(), "application/json".into()), ("Authorization".into(), value)]))
    }

    pub fn status(&self) -> Result<Status> {
        match self.record() {
            Ok(r) => Ok(Status {
                signed_in: true,
                subject: Some(r.subject),
                label: Some(r.label),
                access_expires_at: if self.expires != 0.0 { Some(self.expires) } else { None },
                elapsed_session_seconds: Some(((self.clock)() - r.created_at).max(0.0)),
            }),
            Err(e) => {
                // Locked or unavailable stores stay errors, never a fabricated signed-out state.
                if self.store.get(&self.target.key)?.is_some() {
                    return Err(e);
                }
                Ok(Status { signed_in: false, subject: None, label: None, access_expires_at: None, elapsed_session_seconds: None })
            }
        }
    }

    pub fn logout(&mut self) -> Result<Logout> {
        let _hold = key_lock(&self.state_dir, &self.target.key)?;
        let raw = self.store.get(&self.target.key)?;
        let mut remote = "not_needed";
        if raw.as_deref().map_or(false, |s| !s.is_empty()) {
            remote = "unconfirmed";
            if let Ok(record) = self.record() {
                let revoked = self
                    .provider
                    .post(&self.target.revoke_endpoint(), &[("client_id", &self.target.client_id), ("token", &record.refresh_token)]);
                if revoked.is_ok() {
                    remote = "confirmed";
                }
            }
        }
        let deleted = self.store.delete(&self.target.key);
        self.token = None;
        self.expires = 0.0;
        deleted?;
        // An access token the API already accepted stays valid until it expires.
        Ok(Logout { local_session_removed: true, remote_revocation: remote })
    }
}
