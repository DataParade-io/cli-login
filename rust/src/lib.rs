//! Rust client for cli-login. See `docs/design.md` and `docs/protocol.md` in the repository.
//!
//! It shares its session record, store keys, lock files and memory-agent protocol with the Python library, so a
//! Rust tool and a Python tool for the same product share one signed-in session.

pub mod error;
pub mod locks;
pub mod oauth;
pub mod remote;
pub mod session;
pub mod stores;
pub mod target;
pub mod testing;

pub use error::{Error, Result};
pub use session::Session;
pub use target::Target;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL_VERSION: u64 = 1;
