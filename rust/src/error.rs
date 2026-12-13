//! Error types. Messages never carry token values or provider payloads.

use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// A safe, operator-facing message.
    Auth(String),
    /// A secure store cannot be used here (absent, locked or blocked). Choosing a store moves on to the next one.
    StoreUnavailable(String),
    /// The provider refused or could not serve a token request.
    OAuth { code: String, transient: bool, message: String },
    /// A remote sign-in that did not finish.
    Remote { code: String, transient: bool, message: String, diagnostics: Vec<(String, String)> },
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn auth(message: impl Into<String>) -> Self {
        Error::Auth(message.into())
    }

    pub fn oauth(code: &str, transient: bool, login_command: Option<&str>) -> Self {
        let login = login_command.unwrap_or("login");
        let message = if transient {
            "Sign-in provider temporarily unavailable; retry later.".to_string()
        } else {
            format!("Session expired or was revoked; run `{login}`.")
        };
        Error::OAuth { code: code.into(), transient, message }
    }

    pub fn remote(code: &str, message: &str, transient: bool) -> Self {
        Error::Remote { code: code.into(), transient, message: message.into(), diagnostics: Vec::new() }
    }

    /// One-way tags that tell failures apart without exposing anything (a nonce mismatch carries them).
    pub fn diagnostics(&self) -> &[(String, String)] {
        match self {
            Error::Remote { diagnostics, .. } => diagnostics,
            _ => &[],
        }
    }

    /// The provider's or the broker's error code, when there is one.
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::OAuth { code, .. } | Error::Remote { code, .. } => Some(code),
            _ => None,
        }
    }

    pub fn is_transient(&self) -> bool {
        matches!(self, Error::OAuth { transient: true, .. } | Error::Remote { transient: true, .. })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Auth(m) | Error::StoreUnavailable(m) => f.write_str(m),
            Error::OAuth { message, .. } | Error::Remote { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}
