//! Per-key process locks (`flock` on Unix, `LockFileEx` on Windows) on the same files the Python library uses:
//! `session-<key>.lock` in the private state directory, so Rust and Python processes take turns.

use crate::error::{Error, Result};
use crate::target::is_safe_name;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

pub fn default_state_dir(namespace: &str) -> PathBuf {
    home::home_dir().unwrap_or_default().join(".config").join("cli-login").join(namespace)
}

/// Create the private (0700) metadata directory, refusing a symlink.
pub fn ensure_state_dir(path: &Path) -> Result<PathBuf> {
    if path.is_symlink() {
        return Err(Error::auth("CLI session metadata directory must not be a symlink."));
    }
    let fail = || Error::auth("Unable to access private CLI session metadata; check directory permissions.");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(|_| fail())?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|_| fail())?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path).map_err(|_| fail())?;
    Ok(path.to_path_buf())
}

/// An exclusive hold on one key's lock; released on drop.
pub struct KeyLock {
    file: File,
}

pub fn key_lock(state_dir: &Path, key: &str) -> Result<KeyLock> {
    if !is_safe_name(key) {
        return Err(Error::auth("Invalid lock key."));
    }
    let path = ensure_state_dir(state_dir)?.join(format!("session-{key}.lock"));
    if path.is_symlink() {
        return Err(Error::auth("The CLI session lock must not be a symlink."));
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path).map_err(|_| Error::auth("Unable to open the private CLI session lock; check directory permissions."))?;
    lock(&file).map_err(|_| Error::auth("Unable to lock the CLI session safely; retry after checking directory permissions."))?;
    Ok(KeyLock { file })
}

#[cfg(unix)]
fn lock(file: &File) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(unix)]
fn unlock(file: &File) {
    use std::os::fd::AsRawFd;
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
}

#[cfg(windows)]
fn lock(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
    use windows_sys::Win32::System::IO::OVERLAPPED;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    // Byte 0, length 1, waiting without a deadline: the same region the Python library locks.
    let ok = unsafe { LockFileEx(file.as_raw_handle() as _, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &mut overlapped) };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn unlock(file: &File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    use windows_sys::Win32::System::IO::OVERLAPPED;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    unsafe { UnlockFileEx(file.as_raw_handle() as _, 0, 1, 0, &mut overlapped) };
}

impl Drop for KeyLock {
    fn drop(&mut self) {
        unlock(&self.file); // closing the descriptor would release it too
    }
}
