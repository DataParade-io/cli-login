//! Secure session stores. Choosing one fails closed; there is no plaintext fallback.
//!
//! Order of choice:
//! - macOS: the Keychain.
//! - Linux: Secret Service, then the kernel keyring, then a running memory agent.
//! - Windows: Credential Manager.
//!
//! Set `CLI_LOGIN_STORE` (or [`StoreOptions::backend`]) to one of `keychain`, `secret-service`, `kernel-keyring`,
//! `agent` or `credential-manager` to choose explicitly. Any other value, a file or plaintext included, is refused.
//!
//! Every store uses the same keys as the Python library, so both read and write one session.

pub mod agent;
pub mod credential_manager;
pub mod kernel_keyring;
pub mod keychain;
pub mod secret_service;

use crate::error::{Error, Result};
use crate::target::Target;
use std::collections::HashMap;
use std::path::PathBuf;

pub const ENV_STORE: &str = "CLI_LOGIN_STORE";

/// One secure place that holds a session record per key.
pub trait Store {
    fn name(&self) -> &'static str;
    /// Fails with [`Error::StoreUnavailable`] when this store cannot be used here.
    fn probe(&self) -> Result<()> {
        Ok(())
    }
    fn get(&self, key: &str) -> Result<Option<String>>;
    fn set(&self, key: &str, value: &str) -> Result<()>;
    fn delete(&self, key: &str) -> Result<()>;
}

#[derive(Default, Clone)]
pub struct StoreOptions {
    /// Choose a store explicitly; overrides `CLI_LOGIN_STORE`.
    pub backend: Option<String>,
    pub state_dir: Option<PathBuf>,
    /// Environment to read instead of the process's own.
    pub environ: Option<HashMap<String, String>>,
    /// `darwin`, `linux` or `win32`; the running platform when absent.
    pub platform: Option<String>,
    /// The command a person runs to start the memory agent, shown in guidance. Defaults to the Python module.
    pub agent_command: Option<String>,
}

pub type Factory = Box<dyn Fn(&Target, &StoreOptions) -> Result<Box<dyn Store>>>;

/// Backend name to (factory, platform prefixes). Specs replace entries.
pub struct Registry {
    pub backends: Vec<(&'static str, Factory, &'static [&'static str])>,
}

pub const NAMES: [&str; 5] = ["keychain", "secret-service", "kernel-keyring", "agent", "credential-manager"];

impl Registry {
    pub fn system() -> Registry {
        Registry {
            backends: vec![
                ("keychain", Box::new(|t, _| Ok(Box::new(keychain::KeychainStore::system(&t.namespace)?) as Box<dyn Store>)), &["darwin"]),
                (
                    "secret-service",
                    Box::new(|t, _| Ok(Box::new(secret_service::SecretServiceStore::system(&t.namespace)?) as Box<dyn Store>)),
                    &["linux"],
                ),
                (
                    "kernel-keyring",
                    Box::new(|t, _| Ok(Box::new(kernel_keyring::KernelKeyringStore::system(&t.namespace)?) as Box<dyn Store>)),
                    &["linux"],
                ),
                (
                    "agent",
                    Box::new(|t, o| {
                        let state = o.state_dir.clone();
                        Ok(Box::new(agent::AgentStore::new(&t.namespace, state.as_deref(), None, o.environ.as_ref())?) as Box<dyn Store>)
                    }),
                    &["linux", "darwin"],
                ),
                (
                    "credential-manager",
                    Box::new(|t, _| Ok(Box::new(credential_manager::CredentialStore::system(&t.namespace)?) as Box<dyn Store>)),
                    &["win32"],
                ),
            ],
        }
    }

    fn get(&self, name: &str) -> Option<&(&'static str, Factory, &'static [&'static str])> {
        self.backends.iter().find(|b| b.0 == name)
    }
}

pub fn current_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(windows) {
        "win32"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "other"
    }
}

fn default_order(platform: &str) -> Option<&'static [&'static str]> {
    match platform {
        p if p.starts_with("darwin") => Some(&["keychain"]),
        p if p.starts_with("linux") => Some(&["secret-service", "kernel-keyring", "agent"]),
        p if p.starts_with("win32") => Some(&["credential-manager"]),
        _ => None,
    }
}

fn attempt(registry: &Registry, name: &str, target: &Target, options: &StoreOptions) -> Result<Box<dyn Store>> {
    let factory = &registry.get(name).expect("a registered backend").1;
    let store = factory(target, options)?;
    store.probe()?;
    Ok(store)
}

/// The default command that starts this namespace's memory agent, for guidance in error messages.
pub fn agent_command(namespace: &str, state_dir: Option<&std::path::Path>) -> String {
    let mut command = format!("python -m cli_login.stores.agent serve --namespace {namespace}");
    if let Some(dir) = state_dir {
        command += &format!(" --state-dir {}", dir.display());
    }
    command + " --background"
}

/// The secure store for this machine, or an error that says exactly what to do.
pub fn open_store(target: &Target, options: &StoreOptions) -> Result<Box<dyn Store>> {
    open_store_in(&Registry::system(), target, options)
}

pub fn open_store_in(registry: &Registry, target: &Target, options: &StoreOptions) -> Result<Box<dyn Store>> {
    let platform = options.platform.clone().unwrap_or_else(|| current_platform().to_string());
    let env_choice = match &options.environ {
        Some(map) => map.get(ENV_STORE).cloned(),
        None => std::env::var(ENV_STORE).ok(),
    };
    let chosen = options.backend.clone().or(env_choice).filter(|s| !s.is_empty());
    if let Some(chosen) = chosen {
        let Some((_, _, platforms)) = registry.get(&chosen) else {
            return Err(Error::auth(format!(
                "Unknown credential store '{chosen}'; choose one of {}. Plaintext storage is never used.",
                NAMES.join(", ")
            )));
        };
        if !platforms.iter().any(|p| platform.starts_with(p)) {
            return Err(Error::auth(format!("The {chosen} store is not available on this platform.")));
        }
        return attempt(registry, &chosen, target, options).map_err(|e| match e {
            Error::StoreUnavailable(m) => Error::Auth(m),
            other => other,
        });
    }
    let Some(order) = default_order(&platform) else {
        return Err(Error::auth("No secure credential store is available on this platform; plaintext storage is never used."));
    };
    let mut reasons = Vec::new();
    for name in order {
        match attempt(registry, name, target, options) {
            Ok(store) => return Ok(store),
            Err(Error::StoreUnavailable(reason)) => reasons.push((*name, reason)),
            Err(other) => return Err(other),
        }
    }
    let mut lines = vec!["No secure credential store is available on this machine.".to_string()];
    lines.extend(reasons.iter().map(|(n, r)| format!("- {n}: {r}")));
    if platform.starts_with("linux") {
        let command = options.agent_command.clone().unwrap_or_else(|| agent_command(&target.namespace, options.state_dir.as_deref()));
        lines.push(format!(
            "On a cloud machine, start the memory agent: {command} then sign in again. Elsewhere, unlock your desktop keyring. Plaintext storage is never used."
        ));
    }
    Err(Error::Auth(lines.join("\n")))
}
