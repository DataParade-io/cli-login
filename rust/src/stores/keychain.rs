//! macOS Keychain, generic passwords with the product namespace as the service and the key as the account.
//! No plaintext fallback, ever. Compiles everywhere; the real backend exists only on macOS.

use super::Store;
use crate::error::{Error, Result};

/// A minimal generic-password adapter. Specs substitute an in-memory double.
pub trait KeychainBackend {
    fn get_password(&self, service: &str, account: &str) -> std::result::Result<Option<String>, String>;
    fn set_password(&self, service: &str, account: &str, value: &str) -> std::result::Result<(), String>;
    fn delete_password(&self, service: &str, account: &str) -> std::result::Result<(), String>;
}

#[cfg(target_os = "macos")]
pub struct SystemKeychain;

#[cfg(target_os = "macos")]
impl KeychainBackend for SystemKeychain {
    fn get_password(&self, service: &str, account: &str) -> std::result::Result<Option<String>, String> {
        use security_framework::passwords::get_generic_password;
        match get_generic_password(service, account) {
            Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| "unreadable".into()),
            Err(e) if e.code() == -25300 => Ok(None), // errSecItemNotFound
            Err(_) => Err("read failed".into()),
        }
    }
    fn set_password(&self, service: &str, account: &str, value: &str) -> std::result::Result<(), String> {
        security_framework::passwords::set_generic_password(service, account, value.as_bytes()).map_err(|_| "save failed".into())
    }
    fn delete_password(&self, service: &str, account: &str) -> std::result::Result<(), String> {
        match security_framework::passwords::delete_generic_password(service, account) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == -25300 => Ok(()),
            Err(_) => Err("delete failed".into()),
        }
    }
}

/// Keychain store whose service name is the target's namespace, so a product that already stores sessions under a
/// service name keeps that name as its namespace and its existing sessions are found.
pub struct KeychainStore {
    namespace: String,
    backend: Box<dyn KeychainBackend>,
}

impl KeychainStore {
    pub fn new(namespace: &str, backend: Box<dyn KeychainBackend>) -> Result<Self> {
        if namespace.is_empty() {
            return Err(Error::auth("A store namespace is required."));
        }
        Ok(KeychainStore { namespace: namespace.into(), backend })
    }

    #[cfg(target_os = "macos")]
    pub fn system(namespace: &str) -> Result<Self> {
        Self::new(namespace, Box::new(SystemKeychain))
    }

    #[cfg(not(target_os = "macos"))]
    pub fn system(_namespace: &str) -> Result<Self> {
        Err(Error::auth("macOS Keychain is unavailable. Use the tool on an unlocked Mac; no plaintext credential fallback is supported."))
    }
}

impl Store for KeychainStore {
    fn name(&self) -> &'static str {
        "Keychain"
    }
    fn get(&self, key: &str) -> Result<Option<String>> {
        self.backend
            .get_password(&self.namespace, key)
            .map_err(|_| Error::auth("Unable to read OS secure credential storage; unlock it and retry."))
    }
    fn set(&self, key: &str, value: &str) -> Result<()> {
        self.backend
            .set_password(&self.namespace, key, value)
            .map_err(|_| Error::auth("Unable to save the session in OS secure credential storage; unlock it and retry login."))
    }
    fn delete(&self, key: &str) -> Result<()> {
        if self.get(key)?.is_none() {
            return Ok(());
        }
        self.backend
            .delete_password(&self.namespace, key)
            .map_err(|_| Error::auth("Unable to remove the local OS credential; unlock the secure store and retry logout."))
    }
}
