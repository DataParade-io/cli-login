//! Linux Secret Service (D-Bus). Items are attributed by `application=cli-login`, `namespace` and `key` and
//! labelled `<namespace>/<key>`, exactly as the Python library does. The store never asks for an unlock prompt: a
//! locked or absent keyring is reported as unavailable so that selection moves on, and the message says how to
//! recover.

use super::Store;
use crate::error::{Error, Result};

pub const APPLICATION: &str = "cli-login";
pub const NO_BUS: &str = "No Secret Service is reachable (no D-Bus session or no keyring daemon such as gnome-keyring or KeePassXC); on a cloud machine use the memory agent.";
pub const LOCKED: &str = "The Secret Service keyring is locked; unlock it (log in to the desktop session) and retry.";

#[derive(Debug, PartialEq)]
pub enum SsError {
    NoBus,
    Locked,
    Other,
}

/// The default collection. Every call connects, checks the lock and acts, so a keyring that locks later fails
/// closed. Specs substitute an in-memory double.
pub trait SecretBackend {
    fn check(&self) -> std::result::Result<(), SsError>;
    fn find(&self, attributes: &[(&str, &str)]) -> std::result::Result<Option<Vec<u8>>, SsError>;
    fn create(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> std::result::Result<(), SsError>;
    fn remove(&self, attributes: &[(&str, &str)]) -> std::result::Result<(), SsError>;
}

#[cfg(target_os = "linux")]
pub struct SystemSecretService;

#[cfg(target_os = "linux")]
impl SystemSecretService {
    fn open<T>(
        &self,
        act: impl FnOnce(&secret_service::blocking::Collection<'_>) -> std::result::Result<T, secret_service::Error>,
    ) -> std::result::Result<T, SsError> {
        use secret_service::{blocking::SecretService, EncryptionType, Error as E};
        let service = SecretService::connect(EncryptionType::Dh).map_err(|_| SsError::NoBus)?;
        let collection = service.get_default_collection().map_err(|_| SsError::NoBus)?;
        match collection.is_locked() {
            Ok(false) => {}
            Ok(true) | Err(E::Locked) => return Err(SsError::Locked),
            Err(_) => return Err(SsError::NoBus),
        }
        act(&collection).map_err(|e| if matches!(e, E::Locked) { SsError::Locked } else { SsError::Other })
    }
}

#[cfg(target_os = "linux")]
impl SecretBackend for SystemSecretService {
    fn check(&self) -> std::result::Result<(), SsError> {
        self.open(|_| Ok(()))
    }
    fn find(&self, attributes: &[(&str, &str)]) -> std::result::Result<Option<Vec<u8>>, SsError> {
        let attrs: std::collections::HashMap<&str, &str> = attributes.iter().copied().collect();
        self.open(|c| match c.search_items(attrs)?.first() {
            Some(item) => Ok(Some(item.get_secret()?)),
            None => Ok(None),
        })
    }
    fn create(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> std::result::Result<(), SsError> {
        let attrs: std::collections::HashMap<&str, &str> = attributes.iter().copied().collect();
        self.open(|c| c.create_item(label, attrs, secret, true, "text/plain").map(|_| ()))
    }
    fn remove(&self, attributes: &[(&str, &str)]) -> std::result::Result<(), SsError> {
        let attrs: std::collections::HashMap<&str, &str> = attributes.iter().copied().collect();
        self.open(|c| {
            for item in c.search_items(attrs)? {
                item.delete()?;
            }
            Ok(())
        })
    }
}

pub struct SecretServiceStore {
    namespace: String,
    backend: Box<dyn SecretBackend>,
}

impl SecretServiceStore {
    pub fn new(namespace: &str, backend: Box<dyn SecretBackend>) -> Result<Self> {
        if namespace.is_empty() {
            return Err(Error::auth("A store namespace is required."));
        }
        Ok(SecretServiceStore { namespace: namespace.into(), backend })
    }

    #[cfg(target_os = "linux")]
    pub fn system(namespace: &str) -> Result<Self> {
        Self::new(namespace, Box::new(SystemSecretService))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn system(_namespace: &str) -> Result<Self> {
        Err(Error::StoreUnavailable("The Secret Service exists only on Linux.".into()))
    }

    fn explain(error: SsError, failure: &str) -> Error {
        Error::auth(match error {
            SsError::NoBus => NO_BUS,
            SsError::Locked => LOCKED,
            SsError::Other => failure,
        })
    }
}

impl Store for SecretServiceStore {
    fn name(&self) -> &'static str {
        "Secret Service"
    }

    fn probe(&self) -> Result<()> {
        self.backend.check().map_err(|e| Error::StoreUnavailable(if e == SsError::Locked { LOCKED } else { NO_BUS }.into()))
    }

    fn get(&self, key: &str) -> Result<Option<String>> {
        let attrs = [("application", APPLICATION), ("namespace", self.namespace.as_str()), ("key", key)];
        match self.backend.find(&attrs).map_err(|e| Self::explain(e, "Unable to read the Secret Service keyring; unlock it and retry."))? {
            Some(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| Error::auth("Unable to read the Secret Service keyring; unlock it and retry.")),
            None => Ok(None),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<()> {
        let attrs = [("application", APPLICATION), ("namespace", self.namespace.as_str()), ("key", key)];
        let label = format!("{}/{key}", self.namespace);
        self.backend
            .create(&label, &attrs, value.as_bytes())
            .map_err(|e| Self::explain(e, "Unable to save the session in the Secret Service keyring; unlock it and retry login."))
    }

    fn delete(&self, key: &str) -> Result<()> {
        let attrs = [("application", APPLICATION), ("namespace", self.namespace.as_str()), ("key", key)];
        self.backend
            .remove(&attrs)
            .map_err(|e| Self::explain(e, "Unable to remove the session from the Secret Service keyring; unlock it and retry logout."))
    }
}
