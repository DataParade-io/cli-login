//! locks.feature, with real child processes (`examples/lock_helper.rs`).

use crate::W;
use cli_login::locks::key_lock;
use cucumber::{given, then, when};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Locks {
    holder: Option<Holder>, // before `dir`, so the holder is released while its directory still exists
    dir: Option<tempfile::TempDir>,
    counter: Option<PathBuf>,
    waited: Option<Duration>,
    store_file: Option<PathBuf>,
    outputs: Vec<String>,
    skipped: bool,
}

struct Holder {
    child: Child,
    release: PathBuf,
}

impl Holder {
    fn release(&mut self) -> bool {
        if std::fs::write(&self.release, "go").is_err() {
            let _ = self.child.kill();
        }
        self.child.wait().map(|s| s.success()).unwrap_or(false)
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.release();
    }
}

fn helper() -> PathBuf {
    // target/debug/deps/conformance-<hash> -> target/debug/examples/lock_helper
    let exe = std::env::current_exe().unwrap();
    let path = exe.parent().unwrap().parent().unwrap().join("examples").join(format!("lock_helper{}", std::env::consts::EXE_SUFFIX));
    assert!(path.exists(), "build the helper first: cargo build --examples ({})", path.display());
    path
}

fn spawn(args: &[&str]) -> Child {
    Command::new(helper()).args(args).spawn().unwrap()
}

fn wait_for(path: &Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(start.elapsed() < Duration::from_secs(30), "timed out waiting for {}", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn state(w: &W) -> String {
    w.locks.dir.as_ref().unwrap().path().join("state").to_string_lossy().into_owned()
}

fn dir(w: &W) -> PathBuf {
    w.locks.dir.as_ref().unwrap().path().to_path_buf()
}

#[given("a private state directory")]
fn private(w: &mut W) {
    w.locks = Locks { dir: Some(tempfile::tempdir().unwrap()), ..Default::default() };
    w.error = None;
}

#[given(regex = r#"^a real process holds the lock for key "([^"]*)"$"#)]
fn holder(w: &mut W, key: String) {
    let (ready, release) = (dir(w).join("ready"), dir(w).join("release"));
    let child = spawn(&["hold", &state(w), &key, ready.to_str().unwrap(), release.to_str().unwrap()]);
    w.locks.holder = Some(Holder { child, release });
    wait_for(&ready);
}

#[when(regex = r#"^(\d+) real processes each add 1 to a shared counter (\d+) times while holding the lock for key "([^"]*)"$"#)]
fn counters(w: &mut W, count: usize, times: usize, key: String) {
    let counter = dir(w).join("counter");
    let state = state(w);
    let children: Vec<Child> =
        (0..count).map(|_| spawn(&["counter", &state, &key, counter.to_str().unwrap(), &times.to_string()])).collect();
    for mut c in children {
        assert!(c.wait().unwrap().success());
    }
    w.locks.counter = Some(counter);
}

#[then(regex = r"^the counter reads (\d+)$")]
fn counter(w: &mut W, value: u64) {
    let read: u64 = std::fs::read_to_string(w.locks.counter.as_ref().unwrap()).unwrap().trim().parse().unwrap();
    assert_eq!(read, value);
}

#[when(regex = r#"^this process takes the lock for key "([^"]*)"$"#)]
fn take(w: &mut W, key: String) {
    let started = Instant::now();
    let _held = key_lock(Path::new(&state(w)), &key).unwrap();
    w.locks.waited = Some(started.elapsed());
}

#[then("it is granted at once")]
fn at_once(w: &mut W) {
    assert!(w.locks.waited.unwrap() < Duration::from_secs(5));
}

#[when(regex = r#"^the holder releases the lock for key "([^"]*)"$"#)]
fn release(w: &mut W, _key: String) {
    assert!(w.locks.holder.as_mut().unwrap().release());
}

#[then(regex = r#"^this process can take the lock for key "([^"]*)"$"#)]
fn can_take(w: &mut W, key: String) {
    key_lock(Path::new(&state(w)), &key).unwrap();
}

#[when(regex = r#"^a lock is requested for the key "([^"]*)"$"#)]
fn request(w: &mut W, key: String) {
    w.error = key_lock(Path::new(&state(w)), &key).err();
}

#[given(regex = r#"^the lock file for key "([^"]*)" is a symlink$"#)]
fn symlinked(w: &mut W, key: String) {
    let state = PathBuf::from(state(w));
    std::fs::create_dir_all(&state).unwrap();
    let target = dir(w).join("elsewhere");
    std::fs::write(&target, "").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, state.join(format!("session-{key}.lock"))).unwrap();
    #[cfg(not(unix))]
    {
        let _ = key;
        w.locks.skipped = std::os::windows::fs::symlink_file(&target, state.join(format!("session-{key}.lock"))).is_err();
    }
}

#[then("it is refused with an error")]
fn refused(w: &mut W) {
    if !w.locks.skipped {
        assert!(w.error.is_some());
    }
}

#[given("a shared session store used by real processes")]
fn shared(w: &mut W) {
    private(w);
    w.locks.store_file = Some(dir(w).join("store.json"));
}

#[given("a real process has signed the person in")]
fn signed_in(w: &mut W) {
    let file = w.locks.store_file.clone().unwrap();
    assert!(spawn(&["login", &state(w), file.to_str().unwrap()]).wait().unwrap().success());
}

#[when(regex = r"^(\d+) real processes renew the session while 1 real process signs out$")]
fn race(w: &mut W, renewals: usize) {
    let file = w.locks.store_file.clone().unwrap();
    let run =
        |command: &str| Command::new(helper()).args([command, &state(w), file.to_str().unwrap()]).stdout(Stdio::piped()).spawn().unwrap();
    let children: Vec<Child> = (0..renewals).map(|_| run("renew")).chain(std::iter::once(run("logout"))).collect();
    w.locks.outputs =
        children.into_iter().map(|c| String::from_utf8_lossy(&c.wait_with_output().unwrap().stdout).trim().to_string()).collect();
}

#[then("every renewal either succeeded or reported that no session exists")]
fn renewals(w: &mut W) {
    assert!(w.locks.outputs.iter().all(|o| ["renewed", "no-session", "logged-out"].contains(&o.as_str())), "{:?}", w.locks.outputs);
}

#[then("the shared store ends with no session")]
fn ends_empty(w: &mut W) {
    let text = std::fs::read_to_string(w.locks.store_file.as_ref().unwrap()).unwrap_or_default();
    let data: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    assert!(data.get("key-1").is_none(), "{text}");
}
