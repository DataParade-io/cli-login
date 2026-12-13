//! Conformance: runs the shared Gherkin features in `../features` against the Rust client.
//!
//! Scenarios tagged `@broker` and `@server` check the broker and the memory-agent server, which only the Python
//! library implements; scenarios tagged `@python` check wording specific to Python. Everything else is the
//! client's contract.

mod agent_server;
mod locks_steps;
mod remote_steps;
mod session_steps;
mod store_steps;
mod target_steps;

use cli_login::error::Error;
use cli_login::session::{Identity, Logout, Session};
use cli_login::stores::Store;
use cli_login::target::Target;
use cli_login::testing::{FakeClock, FakeCredentialManager, FakeKeychain, FakeKeyctl, FakeProvider, FakeSecretService, FakeStore};
use cucumber::World;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

#[derive(Default)]
pub struct Shared {
    pub browsers: Vec<String>,
    pub authorize_url: String,
    pub state: String,
    pub enroll: EnrollLog,
}

#[derive(Default, Clone)]
pub struct EnrollLog {
    pub prepare_state: Option<String>,
    pub state: Option<String>,
    pub enrollment: Option<serde_json::Value>,
    pub stored: Option<Option<String>>,
}

#[derive(World)]
#[world(init = W::new)]
pub struct W {
    pub error: Option<Error>,
    pub target: Option<Target>,
    // session
    pub clock: FakeClock,
    pub store: FakeStore,
    pub provider: FakeProvider,
    pub dir: Option<tempfile::TempDir>,
    pub shared: Rc<RefCell<Shared>>,
    pub session: Option<Session>,
    pub identity: Option<Identity>,
    pub saved: Option<String>,
    pub calls_before: usize,
    pub logout: Option<Logout>,
    pub fail_enroll: Rc<Cell<bool>>,
    pub enroll_ready: bool,
    pub refusal: Option<Error>,
    // provider
    pub transport: Rc<RefCell<(u16, Vec<u8>)>>,
    // remote
    pub remote: remote_steps::Remote,
    // locks
    pub locks: locks_steps::Locks,
    // stores
    pub generic: Option<Box<dyn Store>>,
    pub make: Option<Rc<dyn Fn(&str) -> Box<dyn Store>>>,
    pub keyctl: Option<Rc<FakeKeyctl>>,
    pub creds: Option<Rc<FakeCredentialManager>>,
    pub secrets: Option<Rc<FakeSecretService>>,
    pub keychain: Option<Rc<FakeKeychain>>,
    pub chosen: Option<Box<dyn Store>>,
    pub platform: String,
    pub state_dir: Option<tempfile::TempDir>,
    pub agent: Option<agent_server::TestAgent>,
    pub long: String,
    pub old: String,
}

impl std::fmt::Debug for W {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("W")
    }
}

impl W {
    fn new() -> std::result::Result<W, std::convert::Infallible> {
        let clock = FakeClock::new(1000.0);
        Ok(W {
            error: None,
            target: None,
            provider: FakeProvider::new(clock.clone()),
            clock,
            store: FakeStore::default(),
            dir: None,
            shared: Default::default(),
            session: None,
            identity: None,
            saved: None,
            calls_before: 0,
            logout: None,
            fail_enroll: Default::default(),
            enroll_ready: false,
            refusal: None,
            transport: Rc::new(RefCell::new((200, b"{}".to_vec()))),
            remote: Default::default(),
            locks: Default::default(),
            generic: None,
            make: None,
            keyctl: None,
            creds: None,
            secrets: None,
            keychain: None,
            chosen: None,
            platform: String::new(),
            state_dir: None,
            agent: None,
            long: String::new(),
            old: String::new(),
        })
    }
}

fn main() {
    // `@unix` scenarios need Unix sockets; the memory agent is not supported on Windows.
    let skipped: &'static [&'static str] =
        if cfg!(windows) { &["python", "broker", "server", "unix"] } else { &["python", "broker", "server"] };
    futures::executor::block_on(
        W::cucumber().max_concurrent_scenarios(1).fail_on_skipped().filter_run("../features", move |feature, _, scenario| {
            !scenario.tags.iter().chain(feature.tags.iter()).any(|t| skipped.contains(&t.as_str()))
        }),
    );
}
