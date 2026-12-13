//! PKCE, the authorization URL, the loopback callback receiver and the HTTP provider.

use crate::error::{Error, Result};
use crate::target::{https_url, Target};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};
use url::Url;

/// `n` random bytes as unpadded URL-safe base64 (Python's `secrets.token_urlsafe`).
pub fn token_urlsafe(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    getrandom::fill(&mut bytes).expect("the operating system's random source is unavailable");
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// A fresh (verifier, S256 challenge) pair.
pub fn pkce_pair() -> (String, String) {
    let verifier = token_urlsafe(64);
    let challenge = s256(&verifier);
    (verifier, challenge)
}

pub fn authorization_url(target: &Target, state: &str, challenge: &str, identity_provider: Option<&str>, nonce: Option<&str>) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("response_type", "code")
        .append_pair("client_id", &target.client_id)
        .append_pair("redirect_uri", &target.callback_uri)
        .append_pair("scope", "openid email profile")
        .append_pair("state", state)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256");
    if let Some(idp) = identity_provider.filter(|s| !s.is_empty()) {
        q.append_pair("identity_provider", idp);
    }
    if let Some(nonce) = nonce.filter(|s| !s.is_empty()) {
        q.append_pair("nonce", nonce);
    }
    format!("{}?{}", target.authorize_endpoint(), q.finish())
}

/// Posts form fields to the token or revoke endpoint.
pub trait Provider {
    fn post(&self, url: &str, fields: &[(&str, &str)]) -> Result<Value>;
}

/// One form POST on the wire. A network failure is an `Err`; any HTTP status is an `Ok`.
pub trait Transport {
    fn post_form(&self, url: &str, fields: &[(&str, &str)]) -> std::result::Result<RawResponse, ()>;
}

pub struct RawResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// The real network. Redirects are refused: secrets go nowhere else.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl Default for UreqTransport {
    fn default() -> Self {
        UreqTransport { agent: ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(20)).build() }
    }
}

impl Transport for UreqTransport {
    fn post_form(&self, url: &str, fields: &[(&str, &str)]) -> std::result::Result<RawResponse, ()> {
        let response = match self.agent.post(url).send_form(fields) {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(_)) => return Err(()),
        };
        let status = response.status();
        let mut body = Vec::new();
        response.into_reader().take(1024 * 1024).read_to_end(&mut body).map_err(|_| ())?;
        Ok(RawResponse { status, body })
    }
}

/// Posts to the configured provider over HTTPS only.
pub struct HttpProvider {
    transport: Box<dyn Transport>,
}

impl Default for HttpProvider {
    fn default() -> Self {
        HttpProvider { transport: Box::new(UreqTransport::default()) }
    }
}

impl HttpProvider {
    pub fn with_transport(transport: Box<dyn Transport>) -> Self {
        HttpProvider { transport }
    }
}

impl Provider for HttpProvider {
    fn post(&self, url: &str, fields: &[(&str, &str)]) -> Result<Value> {
        https_url(url, "OAuth endpoint", false)?;
        let response = self.transport.post_form(url, fields).map_err(|_| Error::oauth("temporarily_unavailable", true, None))?;
        if !(200..300).contains(&response.status) {
            return Err(classify(response.status, &response.body)); // a redirect, for one
        }
        if response.body.is_empty() {
            return Ok(Value::Object(Default::default()));
        }
        serde_json::from_slice(&response.body)
            .map_err(|_| Error::auth("Sign-in provider returned an invalid response; retry without discarding your session."))
    }
}

fn classify(status: u16, body: &[u8]) -> Error {
    let body = &body[..body.len().min(4096)];
    let code = serde_json::from_slice::<Value>(body).ok().and_then(|v| v.get("error")?.as_str().map(String::from));
    if code.as_deref() == Some("invalid_grant") {
        return Error::oauth("invalid_grant", false, None);
    }
    if status == 429 || status >= 500 {
        return Error::oauth("temporarily_unavailable", true, None);
    }
    Error::auth("OAuth request rejected. Check the registered client and callback configuration; no provider payload was logged.")
}

/// Opens the browser and waits for the one authorization code on the loopback callback.
pub type Receive = dyn Fn(&str, &str, &str, f64) -> Result<String>;

pub fn receive_code(callback_uri: &str, authorization_url: &str, state: &str, timeout: f64) -> Result<String> {
    let callback = Url::parse(callback_uri).map_err(|_| Error::auth("A callback URI is required."))?;
    let port = callback.port().unwrap_or(0);
    // Never resolve the registered host to pick an interface, and never bind a wildcard.
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|_| {
        Error::auth(format!(
            "Sign-in needs local port {port} for its callback, but it is already in use. Stop whatever is using it and run the login again."
        ))
    })?;
    listener.set_nonblocking(true).ok();
    if webbrowser::open(authorization_url).is_err() {
        return Err(Error::auth("Could not open the system browser. Run the login in an interactive desktop session."));
    }
    let want_path = if callback.path().is_empty() { "/" } else { callback.path() }.to_string();
    let deadline = Instant::now() + Duration::from_secs_f64(timeout);
    let mut outcome: Option<(String, bool)> = None;
    while outcome.is_none() && Instant::now() < deadline {
        match listener.accept() {
            Ok((stream, _)) => outcome = handle(stream, &want_path, state),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    match outcome {
        None => Err(Error::auth("Sign-in timed out. Run the login again.")),
        Some((code, denied)) if denied || code.is_empty() => Err(Error::auth("Sign-in was declined. No session was saved.")),
        Some((code, _)) => Ok(code),
    }
}

fn handle(mut stream: TcpStream, want_path: &str, state: &str) -> Option<(String, bool)> {
    stream.set_nonblocking(false).ok();
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf).unwrap_or(0);
    let head = String::from_utf8_lossy(&buf[..n]);
    let target = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
    let parsed = Url::parse(&format!("http://127.0.0.1{target}")).ok();
    let mut result = None;
    if let Some(u) = &parsed {
        let pairs: Vec<(String, String)> = u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
        let all = |name: &str| pairs.iter().filter(|(k, _)| k == name).map(|(_, v)| v.clone()).collect::<Vec<_>>();
        let codes = all("code");
        let errors = all("error");
        let valid = u.path() == want_path
            && all("state") == [state.to_string()]
            && ((codes.len() == 1 && !codes[0].is_empty()) || errors.len() == 1);
        if valid {
            result = Some((codes.first().cloned().unwrap_or_default(), !errors.is_empty()));
        }
    }
    let (status, body) = if result.is_some() {
        ("200 OK", "Sign-in response received. You may close this page.")
    } else {
        ("400 Bad Request", "Invalid sign-in response.")
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    result
}
