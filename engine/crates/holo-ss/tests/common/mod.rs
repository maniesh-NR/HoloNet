//! Shared helpers for the holo-ss real-peer interop suites (R-05).
#![allow(dead_code)] // each interop test file uses a different subset

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use holo_ss::{master_key, serve_conn, ClientConn, Method, SaltCache, ServePolicy, Target, SALT_CACHE_CAPACITY};

pub const PASSWORD: &str = "holonet-interop-pw";

/// `<dir from env var>/<name>` if the variable is set, else bare `name` (PATH).
pub fn bin(env_dir: &str, name: &str) -> PathBuf {
    match std::env::var_os(env_dir) {
        Some(d) => PathBuf::from(d).join(name),
        None => PathBuf::from(name),
    }
}

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub struct Proc {
    child: Child,
    pub log: PathBuf,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.log);
    }
}

pub fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("holo-interop-{}-{}-{}.{}", tag, std::process::id(), nanos, ext))
}

pub fn spawn_proc(path: PathBuf, args: &[&str], tag: &str) -> Proc {
    let log = temp_path(tag, "log");
    let f = std::fs::File::create(&log).unwrap();
    let f2 = f.try_clone().unwrap();
    let child = Command::new(&path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(f))
        .stderr(Stdio::from(f2))
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {} ({e}); set its *_DIR env var or put it on PATH", path.display()));
    Proc { child, log }
}

pub fn wait_listening(port: u16, p: &Proc) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            std::thread::sleep(Duration::from_millis(150));
            return;
        }
        if Instant::now() > deadline {
            let log = std::fs::read_to_string(&p.log).unwrap_or_default();
            panic!("process did not listen on {port}; log:\n{log}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// TCP echo target; returns its port.
pub fn spawn_echo() -> u16 {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ln.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for sock in ln.incoming() {
            let Ok(mut sock) = sock else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while let Ok(n) = sock.read(&mut buf) {
                    if n == 0 || sock.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(31).wrapping_add(7) % 251) as u8).collect()
}

pub fn read_exact_timeout<R: Read>(r: &mut R, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    let mut off = 0;
    let deadline = Instant::now() + Duration::from_secs(20);
    while off < n {
        let k = r.read(&mut out[off..]).expect("read from tunnel");
        assert!(k > 0, "tunnel closed after {off} of {n} bytes");
        off += k;
        assert!(Instant::now() < deadline, "timeout after {off} of {n} bytes");
    }
    out
}

/// Run `f` on a thread and fail (instead of hanging the suite) if it does not
/// finish: a real peer that cannot decrypt our bytes typically just keeps the
/// socket open, so a wire mismatch would otherwise show up as a hang.
pub fn bounded<F: FnOnce() + Send + 'static>(what: &str, secs: u64, f: F) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let _ = tx.send(r);
    });
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(Ok(())) => {}
        Ok(Err(p)) => std::panic::resume_unwind(p),
        Err(_) => panic!("{what}: no completion within {secs}s (peer silent — wire mismatch?)"),
    }
}

/// Direction A driver: our `ClientConn` -> `server_port` -> echo target.
pub fn holo_client_roundtrip(server_port: u16, method: Method, echo: u16, payload_len: usize) {
    let master = master_key(PASSWORD);
    let target = Target::parse(&format!("127.0.0.1:{echo}")).unwrap();
    let mut c = ClientConn::connect(
        &format!("127.0.0.1:{server_port}"),
        &master,
        method,
        target,
        Duration::from_secs(5),
    )
    .expect("dial real server");
    let payload = pattern(payload_len);
    c.write_all(&payload).expect("write through tunnel");
    c.flush().ok();
    // the real server sends its salt together with its first response bytes,
    // so the read side is initialised only AFTER the request went out.
    c.set_read_master(&master, method);
    let back = read_exact_timeout(&mut c, payload_len);
    assert_eq!(back, payload, "{}: echo through the real server differs", method.name());
}

/// Our server (`serve_conn`) on a fresh port, relaying to `echo`; returns
/// (port, targets decoded by the server).
pub fn spawn_holo_server(method: Method, echo: u16) -> (u16, Arc<Mutex<Vec<String>>>) {
    let port = free_port();
    let ln = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let targets: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (t2, guard, salts) = (
        targets.clone(),
        Arc::new(Mutex::new(holo_net::ProbeGuard::new())),
        Arc::new(Mutex::new(SaltCache::new(SALT_CACHE_CAPACITY))),
    );
    std::thread::spawn(move || {
        for sock in ln.incoming() {
            let Ok(sock) = sock else { continue };
            let (t2, guard, salts) = (t2.clone(), guard.clone(), salts.clone());
            std::thread::spawn(move || {
                let master = master_key(PASSWORD);
                let _ = serve_conn(sock, &master, method, &guard, &salts, ServePolicy::default(), |t| {
                    t2.lock().unwrap().push(t.to_string());
                    TcpStream::connect(("127.0.0.1", echo))
                });
            });
        }
    });
    (port, targets)
}

/// Direction B driver: SOCKS5 CONNECT to the echo target through a real
/// local proxy on `local_port`, then echo `payload_len` bytes.
pub fn socks5_roundtrip(local_port: u16, echo: u16, payload_len: usize) {
    let mut s = TcpStream::connect(("127.0.0.1", local_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).unwrap();
    assert_eq!(m, [5, 0], "SOCKS5 method selection");
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0, "SOCKS5 CONNECT reply must be success");
    let payload = pattern(payload_len);
    s.write_all(&payload).unwrap();
    let back = read_exact_timeout(&mut s, payload_len);
    assert_eq!(back, payload, "echo through the tunnel differs");
}
