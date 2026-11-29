//! R-05 / S2 driver — holo-trojan (our from-scratch TLS 1.3 client + Trojan
//! framing) against a REAL sing-box Trojan inbound (Go `crypto/tls`).
//!
//! The server presents a throw-away RSA-2048 certificate generated with the
//! `openssl` CLI; the dialer pins its SPKI (SHA-256) and checks the SAN.
//!
//! `#[ignore]`d (missing binaries must never read as a pass).  Needs
//! `openssl` and `sing-box` (`HOLO_SINGBOX_DIR` or PATH):
//!
//! ```text
//! cargo test -p holo-trojan --test interop_singbox -- --ignored --test-threads=1
//! ```

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use holo_proto::{Dialer, Network};
use holo_trojan::TrojanDialer;

const HOST: &str = "holonet-interop.test";
const PASSWORD: &str = "holonet-trojan-interop";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn openssl(args: &[&str], stdin: Option<&[u8]>) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("openssl CLI must be on PATH");
    {
        let mut si = child.stdin.take().unwrap();
        if let Some(b) = stdin {
            si.write_all(b).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

struct Fixture {
    dir: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    pin: [u8; 32],
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture() -> Fixture {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("holo-trojan-interop-{}-{}", std::process::id(), nanos));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    openssl(
        &[
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
            "-days", "2", "-subj", &format!("/CN={HOST}"),
            "-addext", &format!("subjectAltName=DNS:{HOST}"),
        ],
        None,
    );
    let pubkey = openssl(&["x509", "-in", cert.to_str().unwrap(), "-pubkey", "-noout"], None);
    let spki = openssl(&["pkey", "-pubin", "-outform", "DER"], Some(&pubkey));
    let pin = holo_crypto::sha256::digest(&spki);
    Fixture { dir, cert, key, pin }
}

struct Proc(Child, PathBuf);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_file(&self.1);
    }
}

fn start_singbox(fx: &Fixture, port: u16) -> Proc {
    let cfg = fx.dir.join("sb.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"log":{{"level":"warn"}},"inbounds":[{{"type":"trojan","listen":"127.0.0.1","listen_port":{port},"users":[{{"name":"u","password":"{PASSWORD}"}}],"tls":{{"enabled":true,"server_name":"{HOST}","min_version":"1.3","certificate_path":"{}","key_path":"{}"}}}}],"outbounds":[{{"type":"direct"}}]}}"#,
            fx.cert.display(),
            fx.key.display()
        ),
    )
    .unwrap();
    let bin = match std::env::var_os("HOLO_SINGBOX_DIR") {
        Some(d) => PathBuf::from(d).join("sing-box"),
        None => PathBuf::from("sing-box"),
    };
    let log = fx.dir.join("sb.log");
    let f = std::fs::File::create(&log).unwrap();
    let child = Command::new(&bin)
        .args(["run", "-c", cfg.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::from(f.try_clone().unwrap()))
        .stderr(Stdio::from(f))
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {} ({e})", bin.display()));
    let p = Proc(child, log.clone());
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            std::thread::sleep(Duration::from_millis(200));
            return p;
        }
        assert!(Instant::now() < deadline, "sing-box did not listen; log:\n{}", std::fs::read_to_string(&log).unwrap_or_default());
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn spawn_echo() -> u16 {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ln.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in ln.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut b = [0u8; 8192];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 || s.write_all(&b[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// Fail instead of hanging if the peer goes silent.
fn bounded<F: FnOnce() + Send + 'static>(what: &str, secs: u64, f: F) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)));
    });
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(Ok(())) => {}
        Ok(Err(p)) => std::panic::resume_unwind(p),
        Err(_) => panic!("{what}: no completion within {secs}s"),
    }
}

fn roundtrip(payload_len: usize) {
    let fx = fixture();
    let port = free_port();
    let _sb = start_singbox(&fx, port);
    let echo = spawn_echo();
    let d = TrojanDialer::new(&format!("127.0.0.1:{port}"), PASSWORD, HOST, fx.pin);
    d.probe().expect("pinned TLS handshake against sing-box");
    let conn = d.dial(Network::Tcp, &format!("127.0.0.1:{echo}")).expect("dial through sing-box");
    let (mut r, mut w) = conn.split_rw();
    let payload: Vec<u8> = (0..payload_len).map(|i| (i.wrapping_mul(31).wrapping_add(7) % 251) as u8).collect();
    let tx = payload.clone();
    let wt = std::thread::spawn(move || {
        w.write_all(&tx).unwrap();
        w
    });
    let mut back = vec![0u8; payload_len];
    r.read_exact(&mut back).expect("echo through sing-box trojan");
    assert_eq!(back, payload, "echo differs");
    drop(wt.join().unwrap());
}

#[test]
#[ignore = "needs openssl + sing-box (HOLO_SINGBOX_DIR or PATH)"]
fn trojan_dialer_to_real_singbox_small() {
    bounded("small", 40, || roundtrip(64));
}

#[test]
#[ignore = "needs openssl + sing-box (HOLO_SINGBOX_DIR or PATH)"]
fn trojan_dialer_to_real_singbox_multirecord() {
    bounded("multirecord", 60, || roundtrip(300_000));
}

#[test]
#[ignore = "needs openssl + sing-box (HOLO_SINGBOX_DIR or PATH)"]
fn trojan_dialer_rejects_wrong_pin_against_real_server() {
    bounded("wrongpin", 40, || {
        let fx = fixture();
        let port = free_port();
        let _sb = start_singbox(&fx, port);
        let mut bad = fx.pin;
        bad[0] ^= 1;
        let d = TrojanDialer::new(&format!("127.0.0.1:{port}"), PASSWORD, HOST, bad);
        let e = d.probe().err().expect("wrong pin must fail");
        assert!(e.to_string().to_lowercase().contains("pin"), "{e}");
    });
}
