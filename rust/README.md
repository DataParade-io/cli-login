# cli-login for Rust

The client side of [cli-login](https://github.com/DataParade-io/cli-login) in Rust: PKCE sign-in on a loopback callback, `login --remote`
through a broker, secure session storage, renewal under a per-key lock, and honest logout. It is a port of the
Python client, and it shares one session with it: a Rust tool and a Python tool for the same product (same target
`namespace` and `key`) read and renew the same signed-in session.

Not ported: the broker, the approval pages and the memory-agent *server*. Those stay in Python
(`python -m cli_login.stores.agent serve --namespace <product-namespace> --background` starts the agent this
client talks to).

## What is shared with Python

| Thing | Shared format |
| --- | --- |
| Session record | JSON `{"subject", "label", "refresh_token", "created_at"}` under the target's `key` |
| macOS Keychain | service = the namespace, account = the key |
| Secret Service | attributes `application=cli-login`, `namespace`, `key`; label `<namespace>/<key>` |
| Kernel keyring | `user` key `cli-login:<namespace>:<key>` in the persistent (else user) keyring |
| Windows Credential Manager | `<namespace>/<key>`, with the same chunk layout above 2,560 bytes |
| Memory agent | 4-byte length plus JSON over `~/.config/cli-login/<namespace>/agent/agent.sock` |
| Locks | `~/.config/cli-login/<namespace>/session-<key>.lock`, `flock` or `LockFileEx` on byte 0 |

On macOS, the Keychain asks once before a different program reads an item another program created (Python's
interpreter and a Rust binary are different programs). Choose "Always Allow" for the program you use.

## Use

```rust
use cli_login::{Session, Target};

let target = Target::new(
    "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_example", // issuer
    "client-id", "https://auth.example.com", "https://auth.example.com/oauth2/token",
    "https://api.example.com/graphql", "site-key", "my-product",
    "http://127.0.0.1:5182/oauth/callback",
    Some("https://broker.example.com"), Some("https://app.example.com/cli/callback"),
)?;
let mut session = Session::new(target.clone())?;       // opens this machine's secure store
session.login()?;                                       // browser sign-in on the loopback callback
// or, on a machine with no browser:
let mut options = cli_login::remote::RemoteOptions::default();
session.login_remote(&mut options)?;                    // prints a URL and a code, then waits for approval
let headers = session.headers(&target.api_endpoint)?;   // renews first when the token is about to expire
let status = session.status()?;
let logout = session.logout()?;                         // revokes at the provider, reports if it could not
```

`Session::with_parts` takes any [`Store`](src/stores/mod.rs) and [`Provider`](src/oauth.rs);
[`cli_login::testing`](src/testing.rs) has the fakes the conformance specs use.

## Conformance

`tests/conformance` runs the same `.feature` files as the Python library, from `../features`, against this
client. Scenarios tagged `@broker` and `@server` check the broker and the agent server, and `@python` marks
wording specific to Python; the Rust runner skips those and runs everything else.

```bash
cd rust
cargo build --examples   # the lock specs spawn real child processes
cargo test
```

`cargo test --test keychain_real -- --ignored` round-trips the real macOS Keychain.

## Releasing

The crate has its own version in `Cargo.toml`. To release, raise it, merge to `develop`, then push the tag
`rust-v<version>` on that commit. `.github/workflows/release-crate.yml` publishes it with crates.io trusted
publishing. The first release of a crate cannot use trusted publishing, so `0.1.0` is published by an owner.
