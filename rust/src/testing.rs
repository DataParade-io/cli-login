//! Fakes for specs: a provider, a store, a clock, a kernel keyring and a Credential Manager, with no network,
//! Keychain or credentials. Public so products can test their own commands the same way.

use crate::error::{Error, Result};
use crate::oauth::Provider;
use crate::stores::credential_manager::CredentialBackend;
use crate::stores::kernel_keyring::Keyctl;
use crate::stores::keychain::KeychainBackend;
use crate::stores::secret_service::{SecretBackend, SsError};
use crate::stores::Store;
use crate::target::Target;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::rc::Rc;

pub const ISSUER: &str = "https://idp.example.test/pool-1";
pub const CLIENT_ID: &str = "client-1";

pub fn make_target() -> Target {
    Target::new(
        ISSUER,
        CLIENT_ID,
        "https://auth.example.test",
        "https://auth.example.test/oauth2/token",
        "https://api.example.test/graphql",
        "key-1",
        "example-product",
        "http://127.0.0.1:5182/oauth/callback",
        None,
        None,
    )
    .expect("the fixture target is valid")
}

fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

pub fn make_id_token(now: f64, subject: &str, issuer: &str, nonce: Option<&str>) -> String {
    let mut claims =
        json!({"iss": issuer, "aud": CLIENT_ID, "sub": subject, "token_use": "id", "exp": now + 3600.0, "email": "person@example.test"});
    if let Some(nonce) = nonce {
        claims["nonce"] = json!(nonce);
    }
    format!("{}.{}.fixture-signature", encode(&json!({"alg": "RS256"})), encode(&claims))
}

pub fn make_access_token(now: f64, subject: &str, issuer: &str) -> String {
    let claims = json!({"iss": issuer, "client_id": CLIENT_ID, "sub": subject, "token_use": "access", "exp": now + 3600.0});
    format!("{}.{}.fixture-signature", encode(&json!({"alg": "RS256"})), encode(&claims))
}

#[derive(Clone)]
pub struct FakeClock(pub Rc<Cell<f64>>);

impl FakeClock {
    pub fn new(now: f64) -> Self {
        FakeClock(Rc::new(Cell::new(now)))
    }
    pub fn now(&self) -> f64 {
        self.0.get()
    }
    pub fn advance(&self, seconds: f64) {
        self.0.set(self.0.get() + seconds);
    }
}

#[derive(Clone, Default)]
pub struct FakeStore {
    pub data: Rc<RefCell<HashMap<String, String>>>,
    pub locked: Rc<Cell<bool>>,
}

impl FakeStore {
    fn check(&self) -> Result<()> {
        if self.locked.get() {
            Err(Error::auth("Unable to read OS secure credential storage; unlock it and retry."))
        } else {
            Ok(())
        }
    }
}

impl Store for FakeStore {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn get(&self, key: &str) -> Result<Option<String>> {
        self.check()?;
        Ok(self.data.borrow().get(key).cloned())
    }
    fn set(&self, key: &str, value: &str) -> Result<()> {
        self.check()?;
        self.data.borrow_mut().insert(key.into(), value.into());
        Ok(())
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.check()?;
        self.data.borrow_mut().remove(key);
        Ok(())
    }
}

/// Answers the token and revoke endpoints; `failure` is raised by the next token call.
#[derive(Clone)]
pub struct FakeProvider {
    pub clock: FakeClock,
    pub subject: Rc<RefCell<String>>,
    pub issuer: Rc<RefCell<String>>,
    pub calls: Rc<RefCell<Vec<(String, Vec<(String, String)>)>>>,
    pub failure: Rc<RefCell<Option<Error>>>,
    pub revocation_failure: Rc<Cell<bool>>,
    /// Put into the ID token's `nonce` claim when set.
    pub nonce: Rc<RefCell<Option<String>>>,
}

impl FakeProvider {
    pub fn new(clock: FakeClock) -> Self {
        FakeProvider {
            clock,
            subject: Rc::new(RefCell::new("person-1".into())),
            issuer: Rc::new(RefCell::new(ISSUER.into())),
            calls: Default::default(),
            failure: Default::default(),
            revocation_failure: Default::default(),
            nonce: Default::default(),
        }
    }
}

impl Provider for FakeProvider {
    fn post(&self, url: &str, fields: &[(&str, &str)]) -> Result<Value> {
        self.calls.borrow_mut().push((url.into(), fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()));
        if url.ends_with("/oauth2/revoke") {
            return if self.revocation_failure.get() {
                Err(Error::auth("Provider temporarily unavailable; retry later."))
            } else {
                Ok(json!({}))
            };
        }
        if let Some(failure) = self.failure.borrow().clone() {
            return Err(failure);
        }
        let (now, subject, issuer) = (self.clock.now(), self.subject.borrow().clone(), self.issuer.borrow().clone());
        Ok(json!({
            "id_token": make_id_token(now, &subject, &issuer, self.nonce.borrow().as_deref()),
            "access_token": make_access_token(now, &subject, &issuer),
            "refresh_token": format!("refresh-secret-{}", self.calls.borrow().len()),
            "expires_in": 3600,
        }))
    }
}

/// An in-memory kernel keyring. `blocked` is an errno raised by every call, as a seccomp profile does.
#[derive(Default)]
pub struct FakeKeyctl {
    pub blocked: Option<i32>,
    pub persistent: bool,
    pub keys: RefCell<HashMap<(i64, String), (i64, Vec<u8>)>>,
    pub next_id: Cell<i64>,
}

impl FakeKeyctl {
    pub fn new(blocked: Option<i32>, persistent: bool) -> Self {
        FakeKeyctl { blocked, persistent, keys: Default::default(), next_id: Cell::new(100) }
    }
    pub fn count(&self) -> usize {
        self.keys.borrow().len()
    }
    fn guard(&self) -> io::Result<()> {
        self.blocked.map_or(Ok(()), |e| Err(io::Error::from_raw_os_error(e)))
    }
}

impl Keyctl for Rc<FakeKeyctl> {
    fn user_keyring(&self) -> io::Result<i64> {
        self.guard()?;
        Ok(1)
    }
    fn persistent_keyring(&self) -> io::Result<i64> {
        self.guard()?;
        if self.persistent {
            Ok(2)
        } else {
            Err(io::Error::from_raw_os_error(95))
        }
    }
    fn add_key(&self, ring: i64, description: &str, payload: &[u8]) -> io::Result<i64> {
        self.guard()?;
        let mut keys = self.keys.borrow_mut();
        let id = keys.get(&(ring, description.into())).map(|k| k.0).unwrap_or_else(|| {
            self.next_id.set(self.next_id.get() + 1);
            self.next_id.get() - 1
        });
        keys.insert((ring, description.into()), (id, payload.to_vec()));
        Ok(id)
    }
    fn search(&self, ring: i64, description: &str) -> io::Result<i64> {
        self.guard()?;
        self.keys.borrow().get(&(ring, description.into())).map(|k| k.0).ok_or_else(|| io::Error::from_raw_os_error(126))
    }
    fn read(&self, key: i64) -> io::Result<Vec<u8>> {
        self.guard()?;
        self.keys.borrow().values().find(|k| k.0 == key).map(|k| k.1.clone()).ok_or_else(|| io::Error::from_raw_os_error(126))
    }
    fn unlink(&self, key: i64, _ring: i64) -> io::Result<()> {
        self.guard()?;
        self.keys.borrow_mut().retain(|_, k| k.0 != key);
        Ok(())
    }
}

/// An in-memory Credential Manager with the real 2,560-byte blob limit and optional crash injection.
#[derive(Default)]
pub struct FakeCredentialManager {
    pub items: RefCell<HashMap<String, Vec<u8>>>,
    pub writes: Cell<usize>,
    pub fail_after_writes: Cell<Option<usize>>,
    pub broken: bool,
}

impl FakeCredentialManager {
    fn guard(&self) -> io::Result<()> {
        if self.broken {
            Err(io::Error::from_raw_os_error(5))
        } else {
            Ok(())
        }
    }
}

impl CredentialBackend for Rc<FakeCredentialManager> {
    fn write(&self, target: &str, blob: &[u8], _user: &str) -> io::Result<()> {
        self.guard()?;
        if blob.len() > 2560 {
            return Err(io::Error::from_raw_os_error(1783));
        }
        if self.fail_after_writes.get().map_or(false, |n| self.writes.get() >= n) {
            return Err(io::Error::from_raw_os_error(1));
        }
        self.writes.set(self.writes.get() + 1);
        self.items.borrow_mut().insert(target.into(), blob.to_vec());
        Ok(())
    }
    fn read(&self, target: &str) -> io::Result<Option<Vec<u8>>> {
        self.guard()?;
        Ok(self.items.borrow().get(target).cloned())
    }
    fn delete(&self, target: &str) -> io::Result<()> {
        self.guard()?;
        self.items.borrow_mut().remove(target);
        Ok(())
    }
    fn enumerate(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.guard()?;
        Ok(self.items.borrow().keys().filter(|t| t.starts_with(prefix)).cloned().collect())
    }
}

/// A default collection that can be locked or missing.
#[derive(Default)]
pub struct FakeSecretService {
    pub locked: Cell<bool>,
    pub no_bus: bool,
    pub items: RefCell<Vec<(Vec<(String, String)>, Vec<u8>)>>,
    pub labels: RefCell<Vec<String>>,
}

impl FakeSecretService {
    fn open(&self) -> std::result::Result<(), SsError> {
        if self.no_bus {
            Err(SsError::NoBus)
        } else if self.locked.get() {
            Err(SsError::Locked)
        } else {
            Ok(())
        }
    }
}

fn owned(attrs: &[(&str, &str)]) -> Vec<(String, String)> {
    attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

impl SecretBackend for Rc<FakeSecretService> {
    fn check(&self) -> std::result::Result<(), SsError> {
        self.open()
    }
    fn find(&self, attrs: &[(&str, &str)]) -> std::result::Result<Option<Vec<u8>>, SsError> {
        self.open()?;
        let want = owned(attrs);
        Ok(self.items.borrow().iter().find(|(a, _)| *a == want).map(|(_, s)| s.clone()))
    }
    fn create(&self, label: &str, attrs: &[(&str, &str)], secret: &[u8]) -> std::result::Result<(), SsError> {
        self.open()?;
        let want = owned(attrs);
        let mut items = self.items.borrow_mut();
        items.retain(|(a, _)| *a != want);
        items.push((want, secret.to_vec()));
        self.labels.borrow_mut().push(label.into());
        Ok(())
    }
    fn remove(&self, attrs: &[(&str, &str)]) -> std::result::Result<(), SsError> {
        self.open()?;
        let want = owned(attrs);
        self.items.borrow_mut().retain(|(a, _)| *a != want);
        Ok(())
    }
}

/// An in-memory Keychain keyed by (service, account); `broken` fails every call.
#[derive(Default)]
pub struct FakeKeychain {
    pub items: RefCell<HashMap<(String, String), String>>,
    pub broken: bool,
}

impl KeychainBackend for Rc<FakeKeychain> {
    fn get_password(&self, service: &str, account: &str) -> std::result::Result<Option<String>, String> {
        if self.broken {
            return Err("raw backend failure naming secret-value".into());
        }
        Ok(self.items.borrow().get(&(service.into(), account.into())).cloned())
    }
    fn set_password(&self, service: &str, account: &str, value: &str) -> std::result::Result<(), String> {
        if self.broken {
            return Err("raw backend failure".into());
        }
        self.items.borrow_mut().insert((service.into(), account.into()), value.into());
        Ok(())
    }
    fn delete_password(&self, service: &str, account: &str) -> std::result::Result<(), String> {
        self.items.borrow_mut().remove(&(service.into(), account.into()));
        Ok(())
    }
}
