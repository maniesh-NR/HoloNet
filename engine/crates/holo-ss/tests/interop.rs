//! R-05 subprocess-oracle interop harness (harness/memory/ROADMAP.md,
//! research backlog, progress review 0002): wire-compatibility of the
//! holo-ss SIP004 data plane against the reference implementations
//! shadowsocks-rust and sing-box, run as subprocesses.
//!
//! D-0002 (zero third-party crates) stays intact: the oracles are never
//! compiled into the workspace — they are downloaded release binaries
//! driven over TCP only.
//!
//! Honesty contract:
//! - Every test here is `#[ignore]` and runs ONLY in the explicit suite
//!   (`cargo test -p holo-ss --test interop -- --ignored`), which the CI
//!   job "Interop oracle (shadowsocks-rust / sing-box)" executes after
//!   staging pinned oracle binaries.
//! - When the suite is run explicitly, a missing `HOLO_INTEROP_BIN_DIR`
//!   or oracle binary is a HARD FAILURE (never a silent pass): the point
//!   of the harness is wire evidence, not absence of it.
//! - Pinned oracle versions (upgrade deliberately, re-run, update the
//!   pin in .github/workflows/ci.yml in the same change):
//!     shadowsocks-rust v1.25.0   (ssserver / sslocal)
//!     sing-box          v1.14.6  (shadowsocks inbound + outbound)
//! - shadowsocks-rust release binaries are built without the
//!   `aead-cipher-extra` feature, so xchacha20-ietf-poly1305 is verified
//!   against sing-box only (both directions).
//!
//! Matrix: both directions (our client → oracle server; oracle client →
//! our server) × {chacha20-ietf-poly1305, xchacha20-ietf-poly1305,
//! aes-256-gcm} as availability allows, 300 KiB deterministic echo
//! roundtrip each. First live run (2026-11-30) caught a real defect:
//! chacha20/xchacha20 were not wire-compatible with ANY reference peer —
//! the chacha20poly1305 mac_data prepended 16 zero bytes to the MAC for
//! every empty-AAD chunk (see holo-crypto mac_data + the
//! aead_chacha20poly1305_empty_and_aligned_aad vector test).
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use holo_proto::{Dialer as _, Network};
use holo_ss::{
    master_key, serve_conn, Method, SaltCache, ServePolicy, SsDialer, SALT_CACHE_CAPACITY,
};

const PASS: &str = "interop-oracle-passw0rd";
const PAYLOAD_LEN: usize = 300 * 1024;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn payload() -> Vec<u8> {
    (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect()
}

fn bin_dir() -> PathBuf {
    match std::env::var_os("HOLO_INTEROP_BIN_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => panic!(
            "interop: HOLO_INTEROP_BIN_DIR is not set — this suite runs only \
             against staged oracle binaries (CI job 'Interop oracle'); \
             locally, download pinned shadowsocks-rust + sing-box releases \
             into one flat directory and point the variable at it"
        ),
    }
}

fn oracle_bin(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    assert!(
        p.is_file(),
        "interop: oracle binary missing: {}",
        p.display()
    );
    p
}

struct Oracle(Child);

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_port(port: u16, who: &str) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "interop: {who} never opened port {port}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn spawn_echo() -> u16 {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ln.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for sock in ln.incoming() {
            let Ok(mut sock) = sock else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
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

/// Our SIP004 server relay (production serve_conn path) on a free port.
fn spawn_our_ss_server(method: Method, upstream: u16) -> u16 {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ln.local_addr().unwrap().port();
    let guard = Arc::new(Mutex::new(holo_net::ProbeGuard::new()));
    let salts = Arc::new(Mutex::new(SaltCache::new(SALT_CACHE_CAPACITY)));
    std::thread::spawn(move || {
        for sock in ln.incoming() {
            let Ok(sock) = sock else { continue };
            let master = master_key(PASS);
            let guard = guard.clone();
            let salts = salts.clone();
            std::thread::spawn(move || {
                if let Err(e) = serve_conn(
                    sock,
                    &master,
                    method,
                    &guard,
                    &salts,
                    ServePolicy::default(),
                    |target| {
                        let _ = target;
                        TcpStream::connect(("127.0.0.1", upstream))
                    },
                ) {
                    eprintln!("interop: serve_conn error: {e}");
                }
            });
        }
    });
    port
}

/// 300 KiB deterministic echo roundtrip over an established stream.
fn roundtrip<S: Read + Write + ?Sized>(stream: &mut S, label: &str) {
    let data = payload();
    stream.write_all(&data).expect("interop: write payload");
    let mut back = vec![0u8; data.len()];
    stream.read_exact(&mut back).expect("interop: read echo");
    assert_eq!(back, data, "{label}: echo payload mismatch");
}

/// Our SS client (production SsDialer path) through a listening oracle
/// server, dialed at the echo target.
fn dial_through_oracle(ss_port: u16, method: Method, echo: u16, label: &str) {
    let dialer = SsDialer::new(&format!("127.0.0.1:{ss_port}"), PASS, method);
    let mut conn = dialer
        .dial(Network::Tcp, &format!("127.0.0.1:{echo}"))
        .unwrap_or_else(|e| panic!("{label}: our client failed against the oracle server: {e}"));
    roundtrip(&mut *conn, label);
}

/// SOCKS5 no-auth CONNECT handshake toward `target_port` on a listening
/// oracle client (sslocal / sing-box socks inbound).
fn oracle_socks_connect(socks_port: u16, target_port: u16, label: &str) -> TcpStream {
    let mut c = TcpStream::connect(("127.0.0.1", socks_port))
        .unwrap_or_else(|e| panic!("{label}: cannot reach oracle client SOCKS port: {e}"));
    c.write_all(&[5, 1, 0]).unwrap();
    let mut rep = [0u8; 2];
    c.read_exact(&mut rep).unwrap();
    assert_eq!(rep, [5, 0], "{label}: SOCKS5 greeting");
    c.write_all(&[5, 1, 0, 1]).unwrap();
    c.write_all(&[127, 0, 0, 1]).unwrap();
    c.write_all(&target_port.to_be_bytes()).unwrap();
    let mut reply = [0u8; 10];
    c.read_exact(&mut reply).unwrap();
    assert_eq!(
        reply[1], 0x00,
        "{label}: SOCKS5 CONNECT refused (code {})",
        reply[1]
    );
    c
}

fn ssserver_oracle(method: Method) -> (u16, Oracle) {
    let port = free_port();
    let child = Command::new(oracle_bin(&bin_dir(), "ssserver"))
        .args([
            "-s",
            &format!("127.0.0.1:{port}"),
            "-k",
            PASS,
            "-m",
            method.name(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("interop: spawn ssserver");
    wait_port(port, "ssserver");
    (port, Oracle(child))
}

fn sslocal_oracle(ss_port: u16, method: Method) -> (u16, Oracle) {
    let socks_port = free_port();
    let child = Command::new(oracle_bin(&bin_dir(), "sslocal"))
        .args([
            "-b",
            &format!("127.0.0.1:{socks_port}"),
            "-s",
            &format!("127.0.0.1:{ss_port}"),
            "-k",
            PASS,
            "-m",
            method.name(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("interop: spawn sslocal");
    wait_port(socks_port, "sslocal");
    (socks_port, Oracle(child))
}

fn singbox_server_oracle(method: Method) -> (u16, Oracle) {
    let port = free_port();
    let cfg = std::env::temp_dir().join(format!("holo-interop-sb-server-{port}.json"));
    std::fs::write(
        &cfg,
        format!(
            r#"{{"log":{{"level":"error"}},"inbounds":[{{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","listen_port":{port},"method":"{}","password":"{PASS}"}}],"outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
            method.name()
        ),
    )
    .expect("interop: write sing-box server config");
    let child = Command::new(oracle_bin(&bin_dir(), "sing-box"))
        .args(["run", "-c"])
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("interop: spawn sing-box (server)");
    wait_port(port, "sing-box server");
    (port, Oracle(child))
}

fn singbox_client_oracle(ss_port: u16, method: Method) -> (u16, Oracle) {
    let socks_port = free_port();
    let cfg = std::env::temp_dir().join(format!("holo-interop-sb-client-{socks_port}.json"));
    std::fs::write(
        &cfg,
        format!(
            r#"{{"log":{{"level":"error"}},"inbounds":[{{"type":"socks","tag":"socks-in","listen":"127.0.0.1","listen_port":{socks_port}}}] ,"outbounds":[{{"type":"shadowsocks","tag":"ss-out","server":"127.0.0.1","server_port":{ss_port},"method":"{}","password":"{PASS}"}}]}}"#,
            method.name()
        ),
    )
    .expect("interop: write sing-box client config");
    let child = Command::new(oracle_bin(&bin_dir(), "sing-box"))
        .args(["run", "-c"])
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("interop: spawn sing-box (client)");
    wait_port(socks_port, "sing-box client");
    (socks_port, Oracle(child))
}

// ---------------------------------------------------------------------------
// direction A: our client → oracle server
// ---------------------------------------------------------------------------

#[test]
#[ignore]
fn client_through_ssserver_chacha20() {
    let echo = spawn_echo();
    let (port, _oracle) = ssserver_oracle(Method::ChaCha20IetfPoly1305);
    dial_through_oracle(
        port,
        Method::ChaCha20IetfPoly1305,
        echo,
        "ssserver chacha20-ietf-poly1305",
    );
}

#[test]
#[ignore]
fn client_through_ssserver_aes256gcm() {
    let echo = spawn_echo();
    let (port, _oracle) = ssserver_oracle(Method::Aes256Gcm);
    dial_through_oracle(port, Method::Aes256Gcm, echo, "ssserver aes-256-gcm");
}

#[test]
#[ignore]
fn client_through_singbox_chacha20() {
    let echo = spawn_echo();
    let (port, _oracle) = singbox_server_oracle(Method::ChaCha20IetfPoly1305);
    dial_through_oracle(
        port,
        Method::ChaCha20IetfPoly1305,
        echo,
        "sing-box chacha20-ietf-poly1305",
    );
}

#[test]
#[ignore]
fn client_through_singbox_xchacha20() {
    let echo = spawn_echo();
    let (port, _oracle) = singbox_server_oracle(Method::XChaCha20IetfPoly1305);
    dial_through_oracle(
        port,
        Method::XChaCha20IetfPoly1305,
        echo,
        "sing-box xchacha20-ietf-poly1305",
    );
}

#[test]
#[ignore]
fn client_through_singbox_aes256gcm() {
    let echo = spawn_echo();
    let (port, _oracle) = singbox_server_oracle(Method::Aes256Gcm);
    dial_through_oracle(port, Method::Aes256Gcm, echo, "sing-box aes-256-gcm");
}

// ---------------------------------------------------------------------------
// direction B: oracle client → our server
// ---------------------------------------------------------------------------

#[test]
#[ignore]
fn sslocal_through_our_server_chacha20() {
    let echo = spawn_echo();
    let our_port = spawn_our_ss_server(Method::ChaCha20IetfPoly1305, echo);
    let (socks, _oracle) = sslocal_oracle(our_port, Method::ChaCha20IetfPoly1305);
    let mut c = oracle_socks_connect(socks, echo, "sslocal chacha20-ietf-poly1305");
    roundtrip(&mut c, "sslocal chacha20-ietf-poly1305");
}

#[test]
#[ignore]
fn sslocal_through_our_server_aes256gcm() {
    let echo = spawn_echo();
    let our_port = spawn_our_ss_server(Method::Aes256Gcm, echo);
    let (socks, _oracle) = sslocal_oracle(our_port, Method::Aes256Gcm);
    let mut c = oracle_socks_connect(socks, echo, "sslocal aes-256-gcm");
    roundtrip(&mut c, "sslocal aes-256-gcm");
}

#[test]
#[ignore]
fn singbox_through_our_server_chacha20() {
    let echo = spawn_echo();
    let our_port = spawn_our_ss_server(Method::ChaCha20IetfPoly1305, echo);
    let (socks, _oracle) = singbox_client_oracle(our_port, Method::ChaCha20IetfPoly1305);
    let mut c = oracle_socks_connect(socks, echo, "sing-box chacha20-ietf-poly1305");
    roundtrip(&mut c, "sing-box chacha20-ietf-poly1305");
}

#[test]
#[ignore]
fn singbox_through_our_server_xchacha20() {
    let echo = spawn_echo();
    let our_port = spawn_our_ss_server(Method::XChaCha20IetfPoly1305, echo);
    let (socks, _oracle) = singbox_client_oracle(our_port, Method::XChaCha20IetfPoly1305);
    let mut c = oracle_socks_connect(socks, echo, "sing-box xchacha20-ietf-poly1305");
    roundtrip(&mut c, "sing-box xchacha20-ietf-poly1305");
}

#[test]
#[ignore]
fn singbox_through_our_server_aes256gcm() {
    let echo = spawn_echo();
    let our_port = spawn_our_ss_server(Method::Aes256Gcm, echo);
    let (socks, _oracle) = singbox_client_oracle(our_port, Method::Aes256Gcm);
    let mut c = oracle_socks_connect(socks, echo, "sing-box aes-256-gcm");
    roundtrip(&mut c, "sing-box aes-256-gcm");
}
