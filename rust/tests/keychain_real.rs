//! Round trip through the real macOS Keychain. Ignored by default (it touches the user's login keychain):
//! `cargo test --test keychain_real -- --ignored`.
#![cfg(target_os = "macos")]

use cli_login::stores::keychain::KeychainStore;
use cli_login::stores::Store;

#[test]
#[ignore]
fn real_keychain_round_trip() {
    let store = KeychainStore::system("cli-login-rust-smoketest").unwrap();
    assert_eq!(store.get("k").unwrap(), None);
    store.set("k", "first").unwrap();
    store.set("k", "second").unwrap();
    assert_eq!(store.get("k").unwrap().as_deref(), Some("second"));
    store.delete("k").unwrap();
    store.delete("k").unwrap();
    assert_eq!(store.get("k").unwrap(), None);
}
