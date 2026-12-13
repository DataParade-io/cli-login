//! A child process for the lock and renewal specs: `lock_helper <command> <state_dir> ...`.
//! Mirrors `cli_login.testing_processes` in the Python library.

use cli_login::error::{Error, Result};
use cli_login::locks::key_lock;
use cli_login::oauth::Provider;
use cli_login::session::now;
use cli_login::stores::Store;
use cli_login::testing::{make_target, FakeClock, FakeProvider};
use cli_login::Session;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// A store several test processes share; callers lock the key, as `Session` does. Never offered by `open_store`.
struct FileStore(PathBuf);

impl FileStore {
    fn read(&self) -> Map<String, Value> {
        std::fs::read_to_string(&self.0).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }
    fn write(&self, data: &Map<String, Value>) {
        std::fs::write(&self.0, Value::Object(data.clone()).to_string()).unwrap();
    }
}

impl Store for FileStore {
    fn name(&self) -> &'static str {
        "file (spec double)"
    }
    fn get(&self, key: &str) -> Result<Option<String>> {
        Ok(self.read().get(key).and_then(Value::as_str).map(String::from))
    }
    fn set(&self, key: &str, value: &str) -> Result<()> {
        let mut data = self.read();
        data.insert(key.into(), Value::String(value.into()));
        self.write(&data);
        Ok(())
    }
    fn delete(&self, key: &str) -> Result<()> {
        let mut data = self.read();
        data.remove(key);
        self.write(&data);
        Ok(())
    }
}

fn session(state_dir: &str, store_file: &str) -> Session {
    let provider = FakeProvider::new(FakeClock::new(now()));
    Session::with_parts(make_target(), Box::new(FileStore(store_file.into())), Box::new(provider))
        .state_dir(state_dir)
        .login_command("tool login")
}

fn wait_for(path: &Path) {
    while !path.exists() {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match run(&args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    };
    std::process::exit(code);
}

fn run(args: &[String]) -> Result<()> {
    match args[0].as_str() {
        "counter" => {
            let (state, key, counter, times) = (Path::new(&args[1]), &args[2], Path::new(&args[3]), args[4].parse::<u32>().unwrap());
            for _ in 0..times {
                let _hold = key_lock(state, key)?;
                let value: u64 = std::fs::read_to_string(counter).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
                std::thread::sleep(std::time::Duration::from_millis(2)); // widen the window in which an unlocked writer loses an update
                std::fs::write(counter, (value + 1).to_string()).unwrap();
            }
        }
        "hold" => {
            let _hold = key_lock(Path::new(&args[1]), &args[2])?;
            std::fs::write(&args[3], "held").unwrap();
            wait_for(Path::new(&args[4]));
        }
        "login" => {
            let target = make_target();
            let tokens = FakeProvider::new(FakeClock::new(now())).post(&target.token_endpoint, &[("grant_type", "authorization_code")])?;
            session(&args[1], &args[2]).store_token_set(&tokens)?;
        }
        "renew" => match session(&args[1], &args[2]).headers(&make_target().api_endpoint) {
            Ok(_) => println!("renewed"),
            Err(Error::Auth(m)) if m.contains("No session") => println!("no-session"),
            Err(e) => println!("failed:{e}"),
        },
        "logout" => {
            session(&args[1], &args[2]).logout()?;
            println!("logged-out");
        }
        other => return Err(Error::auth(format!("unknown command {other}"))),
    }
    Ok(())
}
