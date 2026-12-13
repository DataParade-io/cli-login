//! The Linux kernel keyring, through raw syscalls. Secrets live in kernel memory, in the user's persistent keyring
//! when the kernel offers one, else in the user keyring, under the description `cli-login:<namespace>:<key>`
//! (the same as the Python library).
//!
//! Docker's default seccomp profile blocks `add_key` and `keyctl`, so the store probes first with a real write,
//! read and delete, and reports itself unavailable when the kernel refuses.

use super::Store;
use crate::error::{Error, Result};
use std::cell::Cell;
use std::io;

pub const MAX_PAYLOAD: usize = 32767; // the kernel's limit for a "user" key
const ENOKEY: i32 = 126;
const EKEYEXPIRED: i32 = 127;
const EKEYREVOKED: i32 = 128;
const EPERM: i32 = 1;
const EACCES: i32 = 13;
const ENOSYS: i32 = 38;

/// The syscalls. Specs substitute an in-memory double.
pub trait Keyctl {
    fn user_keyring(&self) -> io::Result<i64>;
    fn persistent_keyring(&self) -> io::Result<i64>;
    fn add_key(&self, ring: i64, description: &str, payload: &[u8]) -> io::Result<i64>;
    fn search(&self, ring: i64, description: &str) -> io::Result<i64>;
    fn read(&self, key: i64) -> io::Result<Vec<u8>>;
    fn unlink(&self, key: i64, ring: i64) -> io::Result<()>;
}

#[cfg(target_os = "linux")]
pub struct SystemKeyctl;

#[cfg(target_os = "linux")]
mod real {
    use super::*;
    use std::ffi::CString;

    const KEY_SPEC_SESSION_KEYRING: i64 = -3;
    const KEY_SPEC_USER_KEYRING: i64 = -4;
    const KEYCTL_GET_KEYRING_ID: i64 = 0;
    const KEYCTL_UNLINK: i64 = 9;
    const KEYCTL_SEARCH: i64 = 10;
    const KEYCTL_READ: i64 = 11;
    const KEYCTL_GET_PERSISTENT: i64 = 22;

    fn check(result: libc::c_long) -> io::Result<i64> {
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result as i64)
        }
    }

    fn keyctl(command: i64, a: i64, b: i64, c: i64) -> io::Result<i64> {
        check(unsafe { libc::syscall(libc::SYS_keyctl, command, a, b, c, 0i64) })
    }

    impl Keyctl for SystemKeyctl {
        fn user_keyring(&self) -> io::Result<i64> {
            keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_KEYRING, 1, 0)
        }
        fn persistent_keyring(&self) -> io::Result<i64> {
            // Link it into the session keyring: only a keyring the process possesses may be written to.
            keyctl(KEYCTL_GET_PERSISTENT, -1, KEY_SPEC_SESSION_KEYRING, 0)
        }
        fn add_key(&self, ring: i64, description: &str, payload: &[u8]) -> io::Result<i64> {
            let description = CString::new(description).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
            check(unsafe {
                libc::syscall(libc::SYS_add_key, c"user".as_ptr(), description.as_ptr(), payload.as_ptr(), payload.len(), ring)
            })
        }
        fn search(&self, ring: i64, description: &str) -> io::Result<i64> {
            let description = CString::new(description).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
            check(unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_SEARCH, ring, c"user".as_ptr(), description.as_ptr(), 0i64) })
        }
        fn read(&self, key: i64) -> io::Result<Vec<u8>> {
            let mut size = 512usize;
            loop {
                let mut buffer = vec![0u8; size];
                let needed = check(unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_READ, key, buffer.as_mut_ptr(), size, 0i64) })? as usize;
                if needed <= size {
                    buffer.truncate(needed);
                    return Ok(buffer);
                }
                size = needed;
            }
        }
        fn unlink(&self, key: i64, ring: i64) -> io::Result<()> {
            keyctl(KEYCTL_UNLINK, key, ring, 0).map(|_| ())
        }
    }
}

pub struct KernelKeyringStore {
    namespace: String,
    backend: Box<dyn Keyctl>,
    ring: Cell<Option<i64>>,
}

impl KernelKeyringStore {
    pub fn new(namespace: &str, backend: Box<dyn Keyctl>) -> Result<Self> {
        if namespace.is_empty() {
            return Err(Error::auth("A store namespace is required."));
        }
        Ok(KernelKeyringStore { namespace: namespace.into(), backend, ring: Cell::new(None) })
    }

    #[cfg(target_os = "linux")]
    pub fn system(namespace: &str) -> Result<Self> {
        Self::new(namespace, Box::new(SystemKeyctl))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn system(_namespace: &str) -> Result<Self> {
        Err(Error::StoreUnavailable("The kernel keyring exists only on Linux.".into()))
    }

    fn description(&self, key: &str) -> String {
        format!("cli-login:{}:{key}", self.namespace)
    }

    fn keyring(&self) -> io::Result<i64> {
        if let Some(ring) = self.ring.get() {
            return Ok(ring);
        }
        let ring = self.backend.persistent_keyring().or_else(|_| self.backend.user_keyring())?; // kernels without persistent keyrings
        self.ring.set(Some(ring));
        Ok(ring)
    }

    /// The key's id, or `None` when there is no such key.
    fn find(&self, key: &str) -> io::Result<Option<(i64, i64)>> {
        let ring = self.keyring()?;
        match self.backend.search(ring, &self.description(key)) {
            Ok(id) => Ok(Some((id, ring))),
            Err(e) if matches!(e.raw_os_error(), Some(ENOKEY | EKEYREVOKED | EKEYEXPIRED)) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl Store for KernelKeyringStore {
    fn name(&self) -> &'static str {
        "kernel keyring"
    }

    /// Write, read back and remove a throwaway key; unavailable if the kernel refuses any step.
    fn probe(&self) -> Result<()> {
        let description = format!("cli-login:probe:{}", std::process::id());
        let attempt = || -> io::Result<bool> {
            let ring = self.keyring()?;
            let key = self.backend.add_key(ring, &description, b"probe")?;
            let ok = self.backend.read(key).map(|v| v == b"probe");
            self.backend.unlink(key, ring)?;
            ok
        };
        match attempt() {
            Ok(true) => Ok(()),
            Ok(false) => Err(Error::StoreUnavailable("The kernel keyring did not return what was written; use the memory agent.".into())),
            Err(e) => {
                let blocked = matches!(e.raw_os_error(), Some(EPERM | ENOSYS | EACCES));
                let head = if blocked {
                    "the kernel keyring is unavailable here (a container's seccomp profile often blocks it)"
                } else {
                    "The kernel keyring could not be used"
                };
                Err(Error::StoreUnavailable(format!("{head}; use the memory agent instead.")))
            }
        }
    }

    fn get(&self, key: &str) -> Result<Option<String>> {
        let fail = || Error::auth("Unable to read the kernel keyring; start a new login or use the memory agent.");
        match self.find(key).map_err(|_| fail())? {
            None => Ok(None),
            Some((id, _)) => {
                let bytes = self.backend.read(id).map_err(|_| fail())?;
                String::from_utf8(bytes).map(Some).map_err(|_| fail())
            }
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<()> {
        if value.len() > MAX_PAYLOAD {
            return Err(Error::auth("The session is too large for the kernel keyring."));
        }
        // Adding a key with the same type and description replaces its payload in place.
        self.keyring()
            .and_then(|ring| self.backend.add_key(ring, &self.description(key), value.as_bytes()))
            .map(|_| ())
            .map_err(|_| Error::auth("Unable to save the session in the kernel keyring; use the memory agent or retry login."))
    }

    fn delete(&self, key: &str) -> Result<()> {
        let fail = || Error::auth("Unable to remove the session from the kernel keyring; retry logout.");
        match self.find(key).map_err(|_| fail())? {
            None => Ok(()),
            Some((id, ring)) => self.backend.unlink(id, ring).map_err(|_| fail()),
        }
    }
}
