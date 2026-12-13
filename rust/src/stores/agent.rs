//! The memory-agent client: secrets held in memory only, behind a private Unix socket (ssh-agent style), for cloud
//! machines with no desktop keyring and no usable kernel keyring.
//!
//! This is the client side of the Python library's agent and speaks the same protocol: each connection carries one
//! request and one answer, each a 4-byte big-endian length followed by a JSON object. Operations: `ping`, `get`,
//! `set`, `delete`, `stop`. Start the agent with `python -m cli_login.stores.agent serve --namespace <namespace>`.
//!
//! The client checks that the socket and its directory belong to this user and that the agent runs as this user.
//! Windows is not supported; use Credential Manager there.

use super::Store;
use crate::error::{Error, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const ENV_SOCKET: &str = "CLI_LOGIN_AGENT_SOCKET";
pub const MAX_MESSAGE: usize = 1 << 20;
pub const UNSUPPORTED_ON_WINDOWS: &str =
    "The memory agent is not supported on Windows in this version; use Windows Credential Manager (the default store there).";

/// Where the namespace's agent listens: the environment override, else the state directory.
pub fn socket_path_for(namespace: &str, state_dir: Option<&Path>, environ: Option<&HashMap<String, String>>) -> PathBuf {
    let override_path = match environ {
        Some(map) => map.get(ENV_SOCKET).cloned(),
        None => std::env::var(ENV_SOCKET).ok(),
    };
    if let Some(p) = override_path.filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    let base = state_dir.map(Path::to_path_buf).unwrap_or_else(|| crate::locks::default_state_dir(namespace));
    base.join("agent").join("agent.sock")
}

fn safe_key(key: &str) -> bool {
    crate::target::is_safe_name(key)
}

#[cfg(unix)]
pub use unix::AgentClient;

#[cfg(unix)]
mod unix {
    use super::*;
    use serde_json::{json, Value};
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    const IO_TIMEOUT: Duration = Duration::from_secs(5);
    // sockaddr_un.sun_path is 104 bytes on macOS and 108 on Linux, including the terminating NUL.
    const MAX_SOCKET_PATH: usize = 100;

    pub struct AgentClient {
        path: PathBuf,
        namespace: String,
    }

    fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
        use std::os::fd::AsRawFd;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut _, &mut len)
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(cred.uid)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let (mut uid, mut gid) = (0 as libc::uid_t, 0 as libc::gid_t);
            if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(uid)
        }
    }

    impl AgentClient {
        pub fn new(path: &Path, namespace: &str) -> Self {
            AgentClient { path: path.to_path_buf(), namespace: namespace.into() }
        }

        fn not_running(&self) -> Error {
            Error::StoreUnavailable(format!(
                "The memory agent is not running. Start it with: {} and then sign in again.",
                crate::stores::agent_command(&self.namespace, None)
            ))
        }

        fn private_directory(&self) -> Result<()> {
            let dir = self.path.parent().unwrap_or(Path::new("."));
            if dir.is_symlink() {
                return Err(Error::StoreUnavailable("The memory agent directory must not be a symlink.".into()));
            }
            let info = std::fs::symlink_metadata(dir).map_err(|_| self.not_running())?;
            if !info.is_dir() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0 {
                return Err(Error::StoreUnavailable(format!(
                    "The memory agent directory must be owned by you with mode 0700; fix it or set {ENV_SOCKET} to a socket inside a private directory."
                )));
            }
            Ok(())
        }

        pub fn request(&self, message: &Value) -> Result<Value> {
            self.private_directory()?;
            let info = std::fs::symlink_metadata(&self.path).map_err(|_| self.not_running())?;
            let euid = unsafe { libc::geteuid() };
            use std::os::unix::fs::FileTypeExt;
            if !info.file_type().is_socket() || info.uid() != euid {
                return Err(Error::StoreUnavailable("The memory agent socket is not owned by you; refusing to use it.".into()));
            }
            if std::os::unix::ffi::OsStrExt::as_bytes(self.path.as_os_str()).len() > MAX_SOCKET_PATH {
                return Err(Error::auth(format!(
                    "The memory agent socket path is too long for a Unix socket; set {ENV_SOCKET} to a shorter path inside a private directory."
                )));
            }
            let mut stream = UnixStream::connect(&self.path).map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => self.not_running(),
                _ => Error::StoreUnavailable("The memory agent did not answer; stop it with `... stop` and start it again.".into()),
            })?;
            let silent = || Error::StoreUnavailable("The memory agent did not answer; stop it with `... stop` and start it again.".into());
            stream.set_read_timeout(Some(IO_TIMEOUT)).ok();
            stream.set_write_timeout(Some(IO_TIMEOUT)).ok();
            if peer_uid(&stream).map_err(|_| silent())? != euid {
                return Err(Error::StoreUnavailable("The memory agent runs as a different user; refusing to use it.".into()));
            }
            let data = serde_json::to_vec(message).map_err(|_| silent())?;
            if data.len() > MAX_MESSAGE {
                return Err(silent());
            }
            stream.write_all(&(data.len() as u32).to_be_bytes()).and_then(|_| stream.write_all(&data)).map_err(|_| silent())?;
            let mut len = [0u8; 4];
            stream.read_exact(&mut len).map_err(|_| silent())?;
            let size = u32::from_be_bytes(len) as usize;
            if size > MAX_MESSAGE {
                return Err(silent());
            }
            let mut body = vec![0u8; size];
            stream.read_exact(&mut body).map_err(|_| silent())?;
            let answer: Value = serde_json::from_slice(&body).map_err(|_| silent())?;
            if !answer.is_object() {
                return Err(silent());
            }
            if answer.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err(Error::auth("The memory agent refused the request."));
            }
            Ok(answer)
        }

        pub fn ping(&self) -> Result<Value> {
            let answer = self.request(&json!({"op": "ping"}))?;
            if answer.get("namespace").and_then(Value::as_str) != Some(self.namespace.as_str()) {
                return Err(Error::StoreUnavailable(
                    "The memory agent at this socket serves a different product; refusing to use it.".into(),
                ));
            }
            Ok(answer)
        }
    }
}

#[cfg(unix)]
pub struct AgentStore {
    namespace: String,
    client: AgentClient,
}

#[cfg(unix)]
impl AgentStore {
    pub fn new(
        namespace: &str,
        state_dir: Option<&Path>,
        socket_path: Option<&Path>,
        environ: Option<&HashMap<String, String>>,
    ) -> Result<Self> {
        if namespace.is_empty() {
            return Err(Error::auth("A store namespace is required."));
        }
        let path = socket_path.map(Path::to_path_buf).unwrap_or_else(|| socket_path_for(namespace, state_dir, environ));
        Ok(AgentStore { namespace: namespace.into(), client: AgentClient::new(&path, namespace) })
    }

    fn key(key: &str) -> Result<&str> {
        if safe_key(key) {
            Ok(key)
        } else {
            Err(Error::auth("Invalid session key."))
        }
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn client(&self) -> &AgentClient {
        &self.client
    }
}

#[cfg(unix)]
impl Store for AgentStore {
    fn name(&self) -> &'static str {
        "memory agent"
    }
    fn probe(&self) -> Result<()> {
        self.client.ping().map(|_| ())
    }
    fn get(&self, key: &str) -> Result<Option<String>> {
        let answer = self.client.request(&serde_json::json!({"op": "get", "key": Self::key(key)?}))?;
        Ok(answer.get("value").and_then(|v| v.as_str()).map(String::from))
    }
    fn set(&self, key: &str, value: &str) -> Result<()> {
        self.client.request(&serde_json::json!({"op": "set", "key": Self::key(key)?, "value": value})).map(|_| ())
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.client.request(&serde_json::json!({"op": "delete", "key": Self::key(key)?})).map(|_| ())
    }
}

#[cfg(not(unix))]
pub struct AgentStore;

#[cfg(not(unix))]
impl AgentStore {
    pub fn new(_: &str, _: Option<&Path>, _: Option<&Path>, _: Option<&HashMap<String, String>>) -> Result<Self> {
        Err(Error::auth(UNSUPPORTED_ON_WINDOWS))
    }
}

#[cfg(not(unix))]
impl Store for AgentStore {
    fn name(&self) -> &'static str {
        "memory agent"
    }
    fn get(&self, _: &str) -> Result<Option<String>> {
        Err(Error::auth(UNSUPPORTED_ON_WINDOWS))
    }
    fn set(&self, _: &str, _: &str) -> Result<()> {
        Err(Error::auth(UNSUPPORTED_ON_WINDOWS))
    }
    fn delete(&self, _: &str) -> Result<()> {
        Err(Error::auth(UNSUPPORTED_ON_WINDOWS))
    }
}
