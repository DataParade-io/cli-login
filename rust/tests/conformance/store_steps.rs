//! stores_*.feature: every store against an in-memory backend, plus store selection.

use crate::W;
use cli_login::error::Error;
use cli_login::stores::agent::AgentStore;
use cli_login::stores::credential_manager::CredentialStore;
use cli_login::stores::kernel_keyring::KernelKeyringStore;
use cli_login::stores::keychain::KeychainStore;
use cli_login::stores::secret_service::SecretServiceStore;
use cli_login::stores::{open_store_in, Factory, Registry, Store, StoreOptions};
use cli_login::testing::{make_target, FakeCredentialManager, FakeKeychain, FakeKeyctl, FakeSecretService};
use cucumber::{given, then, when};
use std::collections::HashMap;
use std::rc::Rc;

const NS: &str = "example-product";

/// A state directory short enough for a Unix socket path (macOS temp paths are too long).
fn short_dir() -> tempfile::TempDir {
    let builder = &mut tempfile::Builder::new();
    let builder = builder.prefix("acl-");
    if cfg!(unix) {
        builder.tempdir_in("/tmp").unwrap()
    } else {
        builder.tempdir().unwrap()
    }
}

fn store(w: &W) -> &dyn Store {
    w.generic.as_deref().expect("a store")
}

fn make(w: &mut W, f: impl Fn(&str) -> Box<dyn Store> + 'static) {
    w.make = Some(Rc::new(f));
}

// ---- shared steps ------------------------------------------------------------------------------------------------

#[when(regex = r#"^the session "([^"]*)" is saved under the key "([^"]*)"$"#)]
fn save(w: &mut W, value: String, key: String) {
    store(w).set(&key, &value).unwrap();
}

#[when(regex = r#"^the key "([^"]*)" is deleted$"#)]
fn delete(w: &mut W, key: String) {
    store(w).delete(&key).unwrap();
}

#[then(regex = r#"^reading "([^"]*)" returns "([^"]*)"$"#)]
fn returns(w: &mut W, key: String, value: String) {
    assert_eq!(store(w).get(&key).unwrap().as_deref(), Some(value.as_str()));
}

#[then(regex = r#"^a store for the namespace "([^"]*)" reading "([^"]*)" returns nothing$"#)]
fn other_namespace(w: &mut W, namespace: String, key: String) {
    let other = (w.make.clone().unwrap())(&namespace);
    assert_eq!(other.get(&key).unwrap(), None);
}

#[then(regex = r#"^it is unavailable with guidance mentioning "([^"]*)"$"#)]
fn unavailable(w: &mut W, text: String) {
    match &w.error {
        Some(Error::StoreUnavailable(m)) => assert!(m.contains(&text), "{m}"),
        other => panic!("expected an unavailable store, got {other:?}"),
    }
}

#[then("the guidance contains no backend text")]
fn no_backend_text(w: &mut W) {
    assert!(!w.error.as_ref().unwrap().to_string().contains("secret-value"));
}

#[then(regex = r#"^reading "([^"]*)" fails with guidance mentioning "([^"]*)"$"#)]
fn read_fails(w: &mut W, key: String, text: String) {
    let e = store(w).get(&key).expect_err("expected failure").to_string();
    assert!(e.contains(&text) && !e.contains("secret-value"), "{e}");
}

// ---- kernel keyring ------------------------------------------------------------------------------------------------

fn use_keyctl(w: &mut W, fake: FakeKeyctl) {
    let fake = Rc::new(fake);
    w.keyctl = Some(fake.clone());
    make(w, move |ns| Box::new(KernelKeyringStore::new(ns, Box::new(fake.clone())).unwrap()));
}

#[given("a working kernel keyring")]
fn working(w: &mut W) {
    use_keyctl(w, FakeKeyctl::new(None, true));
}
#[given("a kernel keyring without persistent keyrings")]
fn no_persistent(w: &mut W) {
    use_keyctl(w, FakeKeyctl::new(None, false));
}
#[given(regex = r"^a kernel keyring blocked with (EPERM|ENOSYS)$")]
fn blocked(w: &mut W, name: String) {
    use_keyctl(w, FakeKeyctl::new(Some(if name == "EPERM" { 1 } else { 38 }), true));
}
#[when(regex = r#"^a kernel keyring store is opened for the namespace "([^"]*)"$"#)]
fn kk_opened(w: &mut W, ns: String) {
    w.generic = Some((w.make.clone().unwrap())(&ns));
}
#[when("a kernel keyring store is probed")]
fn kk_probed(w: &mut W) {
    let s = (w.make.clone().unwrap())(NS);
    w.error = s.probe().err();
    w.generic = Some(s);
}
#[then(regex = r"^the keyring holds (\d+) sessions?$")]
fn keyring_holds(w: &mut W, count: usize) {
    assert_eq!(w.keyctl.as_ref().unwrap().count(), count);
}

// ---- secret service ------------------------------------------------------------------------------------------------

fn use_secrets(w: &mut W, fake: FakeSecretService) {
    let fake = Rc::new(fake);
    w.secrets = Some(fake.clone());
    make(w, move |ns| Box::new(SecretServiceStore::new(ns, Box::new(fake.clone())).unwrap()));
}

#[given("an unlocked Secret Service keyring")]
fn unlocked(w: &mut W) {
    use_secrets(w, FakeSecretService::default());
}
#[given("a locked Secret Service keyring")]
fn locked(w: &mut W) {
    let f = FakeSecretService::default();
    f.locked.set(true);
    use_secrets(w, f);
}
#[given("a machine with no Secret Service")]
fn no_bus(w: &mut W) {
    use_secrets(w, FakeSecretService { no_bus: true, ..Default::default() });
}
#[when(regex = r#"^a Secret Service store is opened for the namespace "([^"]*)"$"#)]
fn ss_opened(w: &mut W, ns: String) {
    w.generic = Some((w.make.clone().unwrap())(&ns));
}
#[when("a Secret Service store is probed")]
fn ss_probed(w: &mut W) {
    let s = (w.make.clone().unwrap())(NS);
    w.error = s.probe().err();
    w.generic = Some(s);
}
#[when("the keyring becomes locked")]
fn becomes_locked(w: &mut W) {
    w.secrets.as_ref().unwrap().locked.set(true);
}
#[then(regex = r#"^the keyring item is labelled "([^"]*)"$"#)]
fn labelled(w: &mut W, label: String) {
    assert_eq!(*w.secrets.as_ref().unwrap().labels.borrow(), vec![label]);
}

// ---- Windows Credential Manager ------------------------------------------------------------------------------------

fn use_creds(w: &mut W, fake: FakeCredentialManager) {
    let fake = Rc::new(fake);
    w.creds = Some(fake.clone());
    make(w, move |ns| Box::new(CredentialStore::new(ns, Box::new(fake.clone())).unwrap()));
}

#[given("an empty Credential Manager")]
fn empty_cm(w: &mut W) {
    use_creds(w, FakeCredentialManager::default());
}
#[given("a Credential Manager that refuses access")]
fn refuses(w: &mut W) {
    use_creds(w, FakeCredentialManager { broken: true, ..Default::default() });
}
#[when(regex = r#"^a Windows store is opened for the namespace "([^"]*)"$"#)]
fn win_opened(w: &mut W, ns: String) {
    w.generic = Some((w.make.clone().unwrap())(&ns));
}
#[when(regex = r#"^a session of (\d+) characters is saved under the key "([^"]*)"$"#)]
fn save_long(w: &mut W, size: usize, key: String) {
    w.long = "abcdefghij".repeat(size / 10 + 1)[..size].to_string();
    store(w).set(&key, &w.long).unwrap();
}
#[when(regex = r#"^a session of (\d+) two-byte characters is saved under the key "([^"]*)"$"#)]
fn save_wide(w: &mut W, size: usize, key: String) {
    w.long = "é".repeat(size);
    store(w).set(&key, &w.long).unwrap();
}
#[when(regex = r"^a save of a different 7000-character session is interrupted after (\d+) writes$")]
fn interrupted(w: &mut W, writes: usize) {
    w.old = w.long.clone();
    let fake = w.creds.clone().unwrap();
    fake.fail_after_writes.set(Some(fake.writes.get() + writes));
    let _ = store(w).set("key-1", &"z".repeat(7000));
    fake.fail_after_writes.set(None);
}
#[when("one stored chunk is altered")]
fn alter(w: &mut W) {
    let fake = w.creds.clone().unwrap();
    let mut items = fake.items.borrow_mut();
    let chunk = items.keys().find(|t| t.contains('#')).cloned().unwrap();
    let len = items[&chunk].len();
    items.insert(chunk, vec![b'x'; len]);
}
#[then(regex = r#"^reading "([^"]*)" returns the long session$"#)]
fn returns_long(w: &mut W, key: String) {
    assert_eq!(store(w).get(&key).unwrap(), Some(w.long.clone()));
}
#[then(regex = r#"^reading "([^"]*)" returns either the old or the new session, whole$"#)]
fn old_or_new(w: &mut W, key: String) {
    let got = store(w).get(&key).unwrap().unwrap();
    assert!(got == w.old || got == "z".repeat(7000));
}
#[then(regex = r#"^the credential "([^"]*)" exists$"#)]
fn exists(w: &mut W, target: String) {
    assert!(w.creds.as_ref().unwrap().items.borrow().contains_key(&target));
}
#[then(regex = r"^the Credential Manager holds (\d+) credentials?$")]
fn cm_holds(w: &mut W, count: usize) {
    assert_eq!(w.creds.as_ref().unwrap().items.borrow().len(), count);
}
#[then(regex = r"^no credential holds more than (\d+) bytes$")]
fn limit(w: &mut W, max: usize) {
    assert!(w.creds.as_ref().unwrap().items.borrow().values().all(|b| b.len() <= max));
}
#[then(regex = r#"^reading "([^"]*)" fails saying the session is damaged$"#)]
fn damaged(w: &mut W, key: String) {
    assert!(store(w).get(&key).expect_err("expected failure").to_string().contains("damaged"));
}
#[then(regex = r#"^reading "([^"]*)" fails with guidance and no secret text$"#)]
fn fails_guidance(w: &mut W, key: String) {
    let e = store(w).get(&key).expect_err("expected failure").to_string();
    assert!(e.contains("retry") && !e.contains("access denied"), "{e}");
}

// ---- macOS Keychain ------------------------------------------------------------------------------------------------

#[given(regex = r#"^a Keychain holding a session under service "([^"]*)" and key "([^"]*)"$"#)]
fn holding(w: &mut W, service: String, key: String) {
    let fake = FakeKeychain::default();
    fake.items.borrow_mut().insert((service, key), "stored-session".into());
    w.keychain = Some(Rc::new(fake));
}
#[given("a Keychain that cannot be read")]
fn broken_keychain(w: &mut W) {
    w.keychain = Some(Rc::new(FakeKeychain { broken: true, ..Default::default() }));
}
#[when(regex = r#"^a store is opened for the namespace "([^"]*)"$"#)]
fn keychain_opened(w: &mut W, ns: String) {
    w.generic = Some(Box::new(KeychainStore::new(&ns, Box::new(w.keychain.clone().unwrap())).unwrap()));
}
#[then(regex = r#"^reading "([^"]*)" returns that session$"#)]
fn returns_that(w: &mut W, key: String) {
    assert_eq!(store(w).get(&key).unwrap().as_deref(), Some("stored-session"));
}
#[then(regex = r#"^reading "([^"]*)" returns nothing$"#)]
fn returns_nothing(w: &mut W, key: String) {
    assert_eq!(store(w).get(&key).unwrap(), None);
}
#[then("reading fails with recovery guidance and no secret text")]
fn keychain_fails(w: &mut W) {
    let e = store(w).get("k").expect_err("expected failure").to_string();
    assert!(e.contains("unlock") && !e.contains("secret-value"), "{e}");
}

// ---- the memory agent (client) -------------------------------------------------------------------------------------

fn agent_state(w: &mut W) {
    let dir = short_dir();
    let path = dir.path().to_path_buf();
    w.state_dir = Some(dir);
    make(w, move |ns| Box::new(AgentStore::new(ns, Some(&path), None, Some(&HashMap::new())).unwrap()));
    w.generic = Some((w.make.clone().unwrap())(NS));
}

#[cfg(unix)]
#[given(regex = r#"^a running memory agent for the namespace "([^"]*)"$"#)]
fn running(w: &mut W, namespace: String) {
    agent_state(w);
    w.agent = Some(crate::agent_server::start(&namespace, w.state_dir.as_ref().unwrap().path()));
}

#[cfg(unix)]
#[given("no memory agent is running")]
fn none_running(w: &mut W) {
    agent_state(w);
}

#[when(regex = r#"^the session "([^"]*)" is saved under the key "([^"]*)" through the agent$"#)]
fn agent_save(w: &mut W, value: String, key: String) {
    store(w).set(&key, &value).unwrap();
}
#[when(regex = r#"^the key "([^"]*)" is deleted through the agent$"#)]
fn agent_delete(w: &mut W, key: String) {
    store(w).delete(&key).unwrap();
}
#[then(regex = r#"^reading "([^"]*)" through the agent returns "([^"]*)"$"#)]
fn agent_returns(w: &mut W, key: String, value: String) {
    assert_eq!(store(w).get(&key).unwrap().as_deref(), Some(value.as_str()));
}
#[then(regex = r#"^reading "([^"]*)" through the agent returns nothing$"#)]
fn agent_nothing(w: &mut W, key: String) {
    assert_eq!(store(w).get(&key).unwrap(), None);
}
#[then(regex = r#"^a client for the namespace "([^"]*)" at the same socket is unavailable$"#)]
fn other_product(w: &mut W, namespace: String) {
    match (w.make.clone().unwrap())(&namespace).probe() {
        Err(Error::StoreUnavailable(m)) => assert!(m.contains("different product"), "{m}"),
        other => panic!("expected unavailable, got {other:?}"),
    }
}
#[then(regex = r#"^a client store is unavailable with guidance mentioning "([^"]*)"$"#)]
fn client_unavailable(w: &mut W, text: String) {
    match store(w).probe() {
        Err(Error::StoreUnavailable(m)) => assert!(m.contains(&text), "{m}"),
        other => panic!("expected unavailable, got {other:?}"),
    }
}
#[then(regex = r#"^saving under the key "([^"]*)" through the agent fails$"#)]
fn bad_key(w: &mut W, key: String) {
    assert!(matches!(store(w).set(&key, "v"), Err(Error::Auth(_))));
}

// ---- selection -----------------------------------------------------------------------------------------------------

fn registry(secret: Rc<FakeSecretService>, keyring: Rc<FakeKeyctl>) -> Registry {
    let agent: Factory =
        Box::new(|t, o| Ok(Box::new(AgentStore::new(&t.namespace, o.state_dir.as_deref(), None, o.environ.as_ref())?) as Box<dyn Store>));
    Registry {
        backends: vec![
            (
                "keychain",
                Box::new(|t, _| {
                    Ok(Box::new(KeychainStore::new(&t.namespace, Box::new(Rc::new(FakeKeychain::default())))?) as Box<dyn Store>)
                }),
                &["darwin"],
            ),
            (
                "secret-service",
                Box::new(move |t, _| Ok(Box::new(SecretServiceStore::new(&t.namespace, Box::new(secret.clone()))?) as Box<dyn Store>)),
                &["linux"],
            ),
            (
                "kernel-keyring",
                Box::new(move |t, _| Ok(Box::new(KernelKeyringStore::new(&t.namespace, Box::new(keyring.clone()))?) as Box<dyn Store>)),
                &["linux"],
            ),
            ("agent", agent, &["linux", "darwin"]),
            (
                "credential-manager",
                Box::new(|t, _| {
                    Ok(Box::new(CredentialStore::new(&t.namespace, Box::new(Rc::new(FakeCredentialManager::default())))?) as Box<dyn Store>)
                }),
                &["win32"],
            ),
        ],
    }
}

fn setup(w: &mut W, platform: &str, secret: FakeSecretService, keyring: FakeKeyctl, agent_running: bool) {
    w.platform = platform.into();
    let dir = short_dir();
    #[cfg(unix)]
    if agent_running {
        w.agent = Some(crate::agent_server::start(NS, dir.path()));
    }
    #[cfg(not(unix))]
    let _ = agent_running;
    w.state_dir = Some(dir);
    let (secret, keyring) = (Rc::new(secret), Rc::new(keyring));
    w.secrets = Some(secret);
    w.keyctl = Some(keyring);
    w.error = None;
    w.chosen = None;
}

fn defaults() -> (FakeSecretService, FakeKeyctl) {
    (FakeSecretService::default(), FakeKeyctl::new(None, true))
}

#[given("a macOS machine")]
fn mac(w: &mut W) {
    let (s, k) = defaults();
    setup(w, "darwin", s, k, false);
}
#[given("a Windows machine")]
fn windows(w: &mut W) {
    let (s, k) = defaults();
    setup(w, "win32", s, k, false);
}
#[given("a Linux machine where every store works")]
fn linux_all(w: &mut W) {
    let (s, k) = defaults();
    setup(w, "linux", s, k, false);
}
#[given("a Linux machine whose Secret Service is locked and whose kernel keyring works")]
fn linux_locked(w: &mut W) {
    let (s, k) = defaults();
    s.locked.set(true);
    setup(w, "linux", s, k, false);
}
#[given("a Linux machine whose Secret Service is absent, whose kernel keyring is blocked, and whose memory agent runs")]
fn linux_container(w: &mut W) {
    setup(w, "linux", FakeSecretService { no_bus: true, ..Default::default() }, FakeKeyctl::new(Some(1), true), true);
}

fn attempt(w: &mut W, backend: Option<&str>) {
    let registry = registry(w.secrets.clone().unwrap(), w.keyctl.clone().unwrap());
    let options = StoreOptions {
        backend: backend.map(String::from),
        state_dir: Some(w.state_dir.as_ref().unwrap().path().to_path_buf()),
        environ: Some(HashMap::new()),
        platform: Some(w.platform.clone()),
        agent_command: None,
    };
    match open_store_in(&registry, &make_target(), &options) {
        Ok(s) => (w.chosen, w.error) = (Some(s), None),
        Err(e) => (w.chosen, w.error) = (None, Some(e)),
    }
}

#[when("a store is opened for the target")]
fn opened(w: &mut W) {
    attempt(w, None);
}
#[when(regex = r#"^a store is opened for the target choosing "([^"]*)"$"#)]
fn opened_choosing(w: &mut W, choice: String) {
    attempt(w, Some(&choice));
}
#[then(regex = r#"^it is the Keychain store for the namespace "([^"]*)"$"#)]
fn is_keychain(w: &mut W, _namespace: String) {
    assert_eq!(w.chosen.as_ref().expect("a store").name(), "Keychain");
}
#[then(regex = r#"^the chosen store is "([^"]*)"$"#)]
fn chosen(w: &mut W, name: String) {
    assert!(w.error.is_none(), "{:?}", w.error);
    assert_eq!(w.chosen.as_ref().unwrap().name(), name);
}
#[then("the guidance says plaintext storage is never used")]
#[then("it fails saying plaintext storage is never used")]
fn never_plaintext(w: &mut W) {
    assert!(matches!(&w.error, Some(Error::Auth(m)) if m.contains("never used")), "{:?}", w.error);
}
#[then(regex = r#"^it fails with guidance mentioning "([^"]*)"$"#)]
fn fails_mentioning(w: &mut W, text: String) {
    assert!(w.error.as_ref().unwrap().to_string().contains(&text), "{:?}", w.error);
}
#[then("it fails saying the store is not available on this platform")]
fn wrong_platform(w: &mut W) {
    assert!(w.error.as_ref().unwrap().to_string().contains("not available on this platform"));
}
