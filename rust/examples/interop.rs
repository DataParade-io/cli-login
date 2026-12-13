//! Interop check against the Python library: `interop <agent-state-dir> status|renew|logout`.
//! The Python side signs in through the same memory agent; this process then reads and renews that session.

use cli_login::session::now;
use cli_login::stores::agent::AgentStore;
use cli_login::testing::{make_target, FakeClock, FakeProvider};
use cli_login::Session;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let target = make_target();
    let store = AgentStore::new(&target.namespace, Some(Path::new(&args[0])), None, Some(&Default::default())).unwrap();
    let provider = FakeProvider::new(FakeClock::new(now()));
    let mut session = Session::with_parts(target.clone(), Box::new(store), Box::new(provider)).state_dir(Path::new(&args[0]).join("locks"));
    match args[1].as_str() {
        "status" => println!("{:?}", session.status().unwrap()),
        "renew" => println!("{:?}", session.headers(&target.api_endpoint).map(|h| h.keys().cloned().collect::<Vec<_>>())),
        "logout" => println!("{:?}", session.logout().unwrap()),
        _ => std::process::exit(2),
    }
}
