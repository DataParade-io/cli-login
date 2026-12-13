//! The product's target: everything the library needs to sign in, and nothing secret.

use crate::error::{Error, Result};
use url::Url;

fn safe_name(value: &str) -> bool {
    !value.is_empty() && value.len() <= 200 && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Require a plain HTTPS URL (or origin): no credentials, query or fragment.
pub fn https_url(value: &str, label: &str, origin: bool) -> Result<()> {
    let bad = || Error::auth(format!("Invalid {label}: a configured HTTPS {} is required.", if origin { "origin" } else { "URL" }));
    let parsed = Url::parse(value).map_err(|_| bad())?;
    let ok = parsed.scheme() == "https"
        && parsed.host_str().map_or(false, |h| !h.is_empty())
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && (!origin || matches!(parsed.path(), "" | "/"));
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}

/// True for a fixed-port HTTP callback on literal 127.0.0.1 or localhost.
pub fn is_loopback_callback(callback_uri: &str) -> bool {
    let Ok(u) = Url::parse(callback_uri) else { return false };
    u.scheme() == "http"
        && matches!(u.host_str(), Some("127.0.0.1") | Some("localhost"))
        && u.port().map_or(false, |p| p >= 1024)
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub issuer: String,
    pub client_id: String,
    pub oauth_domain: String,
    pub token_endpoint: String,
    pub api_endpoint: String,
    pub key: String,
    pub namespace: String,
    pub callback_uri: String,
    pub broker_endpoint: Option<String>,
    pub remote_callback_uri: Option<String>,
}

impl Target {
    /// Validate and build a target; every check the Python `Target` makes.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        issuer: &str,
        client_id: &str,
        oauth_domain: &str,
        token_endpoint: &str,
        api_endpoint: &str,
        key: &str,
        namespace: &str,
        callback_uri: &str,
        broker_endpoint: Option<&str>,
        remote_callback_uri: Option<&str>,
    ) -> Result<Target> {
        https_url(issuer, "issuer", false)?;
        https_url(oauth_domain, "oauth_domain", true)?;
        https_url(token_endpoint, "token_endpoint", false)?;
        https_url(api_endpoint, "api_endpoint", false)?;
        if let Some(b) = broker_endpoint {
            https_url(b, "broker_endpoint", false)?;
            if remote_callback_uri.is_none() {
                return Err(Error::auth("A broker needs a remote callback URI: the HTTPS callback page the product serves."));
            }
        }
        if let Some(r) = remote_callback_uri {
            if broker_endpoint.is_none() {
                return Err(Error::auth("A remote callback URI is only used with a broker; configure broker_endpoint as well."));
            }
            https_url(r, "remote_callback_uri", false)?;
        }
        if client_id.is_empty() {
            return Err(Error::auth("A registered OAuth client id is required."));
        }
        for (label, value) in [("key", key), ("namespace", namespace)] {
            if !safe_name(value) {
                return Err(Error::auth(format!("Invalid {label}: letters, digits, dot, dash and underscore only.")));
            }
        }
        if !is_loopback_callback(callback_uri) && https_url(callback_uri, "callback_uri", false).is_err() {
            return Err(Error::auth(
                "The callback must be an HTTPS URL, or an HTTP URL on literal 127.0.0.1 or localhost with a fixed unprivileged port.",
            ));
        }
        Ok(Target {
            issuer: issuer.into(),
            client_id: client_id.into(),
            oauth_domain: oauth_domain.trim_end_matches('/').into(),
            token_endpoint: token_endpoint.into(),
            api_endpoint: api_endpoint.into(),
            key: key.into(),
            namespace: namespace.into(),
            callback_uri: callback_uri.into(),
            broker_endpoint: broker_endpoint.map(Into::into),
            remote_callback_uri: remote_callback_uri.map(Into::into),
        })
    }

    pub fn revoke_endpoint(&self) -> String {
        format!("{}/oauth2/revoke", self.oauth_domain)
    }

    pub fn authorize_endpoint(&self) -> String {
        format!("{}/oauth2/authorize", self.oauth_domain)
    }

    pub fn has_loopback_callback(&self) -> bool {
        is_loopback_callback(&self.callback_uri)
    }
}

pub(crate) fn is_safe_name(value: &str) -> bool {
    safe_name(value)
}
