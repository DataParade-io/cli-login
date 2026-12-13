//! A minimal in-test memory agent that speaks the Python agent's protocol, so the client can be checked without
//! Python. It is not shipped: the real agent is `python -m cli_login.stores.agent serve`.

#[cfg(unix)]
mod imp {
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;

    pub struct TestAgent {
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    fn serve(mut conn: UnixStream, namespace: &str, secrets: &mut HashMap<String, String>) {
        conn.set_nonblocking(false).ok();
        conn.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
        let mut len = [0u8; 4];
        if conn.read_exact(&mut len).is_err() {
            return;
        }
        let size = u32::from_be_bytes(len) as usize;
        if size > 1 << 20 {
            return;
        }
        let mut body = vec![0u8; size];
        if conn.read_exact(&mut body).is_err() {
            return;
        }
        let Ok(request) = serde_json::from_slice::<Value>(&body) else { return };
        let key = request["key"].as_str().unwrap_or("").to_string();
        let answer = match request["op"].as_str() {
            Some("ping") => json!({"ok": true, "namespace": namespace, "pid": std::process::id(), "count": secrets.len()}),
            Some("get") => json!({"ok": true, "value": secrets.get(&key)}),
            Some("set") => {
                secrets.insert(key, request["value"].as_str().unwrap_or("").into());
                json!({"ok": true})
            }
            Some("delete") => {
                secrets.remove(&key);
                json!({"ok": true})
            }
            _ => json!({"ok": false, "error": "unknown_operation"}),
        };
        let data = answer.to_string();
        let _ = conn.write_all(&(data.len() as u32).to_be_bytes());
        let _ = conn.write_all(data.as_bytes());
    }

    pub fn start(namespace: &str, state_dir: &Path) -> TestAgent {
        let directory = state_dir.join("agent");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = directory.join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, namespace) = (stop.clone(), namespace.to_string());
        let handle = std::thread::spawn(move || {
            let mut secrets = HashMap::new();
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((conn, _)) => serve(conn, &namespace, &mut secrets),
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
                }
            }
            let _ = std::fs::remove_file(&socket);
        });
        TestAgent { stop, handle: Some(handle) }
    }

    impl Drop for TestAgent {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
}

#[cfg(unix)]
pub use imp::{start, TestAgent};

#[cfg(not(unix))]
pub struct TestAgent;
