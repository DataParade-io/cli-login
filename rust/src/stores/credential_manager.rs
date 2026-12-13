//! Windows Credential Manager. A generic credential holds at most 2,560 bytes, so a larger value is split into
//! chunks, in the same layout the Python library uses:
//!
//! - `<namespace>/<key>` is the header: `I1:` + the whole value, or `C1:<generation>:<count>:<sha256 of the value>`.
//! - `<namespace>/<key>#<generation>-<n>` holds chunk `n` of that generation.
//!
//! The header is switched last, so an interrupted save leaves either the old value or the new one.

use super::Store;
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use std::io;

pub const MAX_BLOB: usize = 2560;
const INLINE: &[u8] = b"I1:";
const CHUNKED: &[u8] = b"C1:";

/// The four Credential Manager calls. Specs substitute an in-memory double.
pub trait CredentialBackend {
    fn write(&self, target: &str, blob: &[u8], user: &str) -> io::Result<()>;
    fn read(&self, target: &str) -> io::Result<Option<Vec<u8>>>;
    fn delete(&self, target: &str) -> io::Result<()>;
    fn enumerate(&self, prefix: &str) -> io::Result<Vec<String>>;
}

#[cfg(windows)]
pub use real::SystemCredentials;

#[cfg(windows)]
mod real {
    use super::CredentialBackend;
    use std::io;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::*;

    pub struct SystemCredentials;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn last() -> io::Error {
        io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
    }
    fn not_found() -> bool {
        unsafe { GetLastError() == ERROR_NOT_FOUND }
    }
    unsafe fn text(p: *const u16) -> String {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    impl CredentialBackend for SystemCredentials {
        fn write(&self, target: &str, blob: &[u8], user: &str) -> io::Result<()> {
            let (t, u) = (wide(target), wide(user));
            let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
            cred.Type = CRED_TYPE_GENERIC;
            cred.TargetName = t.as_ptr() as *mut u16;
            cred.CredentialBlobSize = blob.len() as u32;
            cred.CredentialBlob = blob.as_ptr() as *mut u8;
            cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
            cred.UserName = u.as_ptr() as *mut u16;
            if unsafe { CredWriteW(&cred, 0) } == 0 {
                Err(last())
            } else {
                Ok(())
            }
        }
        fn read(&self, target: &str) -> io::Result<Option<Vec<u8>>> {
            let t = wide(target);
            let mut p: *mut CREDENTIALW = std::ptr::null_mut();
            if unsafe { CredReadW(t.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) } == 0 {
                return if not_found() { Ok(None) } else { Err(last()) };
            }
            let c = unsafe { &*p };
            let bytes = if c.CredentialBlobSize == 0 {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize) }.to_vec()
            };
            unsafe { CredFree(p as *const _) };
            Ok(Some(bytes))
        }
        fn delete(&self, target: &str) -> io::Result<()> {
            let t = wide(target);
            if unsafe { CredDeleteW(t.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 && !not_found() {
                Err(last())
            } else {
                Ok(())
            }
        }
        fn enumerate(&self, prefix: &str) -> io::Result<Vec<String>> {
            let filter = wide(&format!("{prefix}*"));
            let (mut count, mut items): (u32, *mut *mut CREDENTIALW) = (0, std::ptr::null_mut());
            if unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut items) } == 0 {
                return if not_found() { Ok(vec![]) } else { Err(last()) };
            }
            let names = (0..count as usize).map(|i| unsafe { text((**items.add(i)).TargetName) }).collect();
            unsafe { CredFree(items as *const _) };
            Ok(names)
        }
    }
}

pub struct CredentialStore {
    namespace: String,
    backend: Box<dyn CredentialBackend>,
}

impl CredentialStore {
    pub fn new(namespace: &str, backend: Box<dyn CredentialBackend>) -> Result<Self> {
        if namespace.is_empty() {
            return Err(Error::auth("A store namespace is required."));
        }
        Ok(CredentialStore { namespace: namespace.into(), backend })
    }

    #[cfg(windows)]
    pub fn system(namespace: &str) -> Result<Self> {
        Self::new(namespace, Box::new(SystemCredentials))
    }

    #[cfg(not(windows))]
    pub fn system(_namespace: &str) -> Result<Self> {
        Err(Error::StoreUnavailable("Windows Credential Manager exists only on Windows.".into()))
    }

    fn header(&self, key: &str) -> String {
        format!("{}/{key}", self.namespace)
    }
    fn chunk(&self, key: &str, generation: &str, index: usize) -> String {
        format!("{}/{key}#{generation}-{index}", self.namespace)
    }

    fn sweep(&self, key: &str, keep: Option<&str>) -> io::Result<()> {
        let header = self.header(key);
        for target in self.backend.enumerate(&format!("{header}#"))? {
            if keep.map_or(true, |g| !target.starts_with(&format!("{header}#{g}-"))) {
                self.backend.delete(&target)?;
            }
        }
        Ok(())
    }
}

fn damaged() -> Error {
    Error::auth("The stored session is damaged; run the login command to replace it.")
}

fn hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

impl Store for CredentialStore {
    fn name(&self) -> &'static str {
        "Windows Credential Manager"
    }

    fn probe(&self) -> Result<()> {
        self.backend
            .read(&self.header("probe"))
            .map(|_| ())
            .map_err(|_| Error::StoreUnavailable("Windows Credential Manager could not be reached; sign in to Windows and retry.".into()))
    }

    fn get(&self, key: &str) -> Result<Option<String>> {
        let unreadable = |_| Error::auth("Unable to read Windows Credential Manager; retry, or sign in to Windows again.");
        let Some(header) = self.backend.read(&self.header(key)).map_err(unreadable)? else { return Ok(None) };
        if let Some(rest) = header.strip_prefix(INLINE) {
            return String::from_utf8(rest.to_vec()).map(Some).map_err(|_| damaged());
        }
        let rest = header.strip_prefix(CHUNKED).ok_or_else(damaged)?;
        let rest = std::str::from_utf8(rest).map_err(|_| damaged())?;
        let parts: Vec<&str> = rest.split(':').collect();
        let [generation, count, digest] = parts[..] else { return Err(damaged()) };
        let count: usize = count.parse().map_err(|_| damaged())?;
        let mut value = Vec::new();
        for index in 0..count {
            let part = self.backend.read(&self.chunk(key, generation, index)).map_err(unreadable)?.ok_or_else(damaged)?;
            value.extend(part);
        }
        if hex(&value) != digest {
            return Err(damaged());
        }
        String::from_utf8(value).map(Some).map_err(|_| damaged())
    }

    fn set(&self, key: &str, value: &str) -> Result<()> {
        let data = value.as_bytes();
        let failed = |_| Error::auth("Unable to save the session in Windows Credential Manager; retry login.");
        if INLINE.len() + data.len() <= MAX_BLOB {
            let blob = [INLINE, data].concat();
            self.backend.write(&self.header(key), &blob, &self.namespace).map_err(failed)?;
            return self.sweep(key, None).map_err(failed);
        }
        let mut raw = [0u8; 6];
        getrandom::fill(&mut raw).expect("random source");
        let generation: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let pieces: Vec<&[u8]> = data.chunks(MAX_BLOB).collect();
        for (index, piece) in pieces.iter().enumerate() {
            self.backend.write(&self.chunk(key, &generation, index), piece, &self.namespace).map_err(failed)?;
        }
        let header = format!("{generation}:{}:{}", pieces.len(), hex(data));
        self.backend.write(&self.header(key), &[CHUNKED, header.as_bytes()].concat(), &self.namespace).map_err(failed)?;
        self.sweep(key, Some(&generation)).map_err(failed)
    }

    fn delete(&self, key: &str) -> Result<()> {
        let failed = |_| Error::auth("Unable to remove the session from Windows Credential Manager; retry logout.");
        self.backend.delete(&self.header(key)).map_err(failed)?;
        self.sweep(key, None).map_err(failed)
    }
}
