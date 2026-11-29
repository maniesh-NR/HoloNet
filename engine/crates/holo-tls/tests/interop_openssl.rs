//! R-05 interop harness (TLS-LAYER slice) — the holo-tls CLIENT against a REAL,
//! independent TLS 1.3 peer (`openssl s_server`), not against our own loopback
//! test server.  (R-05 proper — shadowsocks-rust / sing-box oracles for holo-ss
//! and the trojan driver — is still open; see ROADMAP / D-0038.)
//!
//! Why this exists: every other holo-tls e2e test pairs the client with the
//! in-crate test server written by the same authors from the same reading of
//! RFC 8446, so a shared misreading passes everywhere.  A second
//! implementation is the only check that catches that class of defect.
//!
//! These tests are `#[ignore]`d on purpose: they need the `openssl` CLI and
//! must never count as "passed" on a machine without it (honesty rule: no
//! fake success).  Run them explicitly:
//!
//! ```text
//! cargo test -p holo-tls --test interop_openssl -- --ignored --test-threads=1
//! ```
//!
//! Each test: generate a throw-away RSA-2048 cert (SAN = the test hostname),
//! compute the SPKI pin (SHA-256 over the full SubjectPublicKeyInfo DER, the
//! HoloNet pin convention), start `openssl s_server -tls1_3 -rev` on a free
//! loopback port, drive `Client::connect`, exchange application data.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use holo_tls::client::{Client, ClientConfig, ClientError};

const HOST: &str = "holonet-interop.test";

struct Fixture {
    dir: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    pin: [u8; 32],
}

fn openssl(args: &[&str], stdin: Option<&[u8]>) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("openssl CLI must be on PATH for the R-05 interop tests");
    {
        let mut si = child.stdin.take().unwrap();
        if let Some(b) = stdin {
            si.write_all(b).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn fixture(tag: &str) -> Fixture {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("holo-tls-interop-{}-{}-{}", tag, std::process::id(), nanos));
    std::fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
            "-days",
            "2",
            "-subj",
            &format!("/CN={}", HOST),
            "-addext",
            &format!("subjectAltName=DNS:{}", HOST),
        ],
        None,
    );
    let pubkey_pem = openssl(&["x509", "-in", cert.to_str().unwrap(), "-pubkey", "-noout"], None);
    let spki_der = openssl(&["pkey", "-pubin", "-outform", "DER"], Some(&pubkey_pem));
    let pin = holo_crypto::sha256::digest(&spki_der);
    Fixture { dir, cert, key, pin }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Server {
    child: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start `openssl s_server` (TLS 1.3 only, line-reversing echo).  `suites`
/// restricts the TLS 1.3 ciphersuites; `None` = OpenSSL's defaults.
fn start_server(fx: &Fixture, suites: Option<&str>) -> Server {
    start_server_opts(fx, suites, false)
}

/// Same, optionally with `-serverpref` (server order wins over client order).
fn start_server_opts(fx: &Fixture, suites: Option<&str>, serverpref: bool) -> Server {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut cmd = Command::new("openssl");
    cmd.args([
        "s_server",
        "-accept",
        &format!("127.0.0.1:{}", port),
        "-tls1_3",
        "-cert",
        fx.cert.to_str().unwrap(),
        "-key",
        fx.key.to_str().unwrap(),
        "-rev",
        "-no_ticket",
        "-quiet",
    ]);
    if let Some(s) = suites {
        cmd.args(["-ciphersuites", s]);
    }
    if serverpref {
        cmd.arg("-serverpref");
    }
    let child = cmd
        .stdin(Stdio::piped()) // kept open so s_server does not exit on EOF
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_server");
    let srv = Server { child, port };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            // The readiness probe is a bare TCP connect that closes at once;
            // s_server logs a failed accept and keeps serving.
            std::thread::sleep(Duration::from_millis(150));
            return srv;
        }
        assert!(Instant::now() < deadline, "openssl s_server did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn dial(srv: &Server, cfg: &ClientConfig) -> Result<holo_tls::client::ClientConn, ClientError> {
    let s = TcpStream::connect(("127.0.0.1", srv.port)).expect("connect to s_server");
    Client::connect(s, cfg)
}

/// Send `msg` + '\n' and read the reversed line back (`s_server -rev`).
fn rev_roundtrip(conn: &mut holo_tls::client::ClientConn, msg: &str) -> String {
    let mut line = msg.as_bytes().to_vec();
    line.push(b'\n');
    let mut off = 0;
    while off < line.len() {
        off += conn.write(&line[off..]).expect("app-data write");
    }
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    let deadline = Instant::now() + Duration::from_secs(10);
    while !got.ends_with(b"\n") {
        let n = conn.read(&mut buf).expect("app-data read");
        assert!(n > 0, "peer closed before the echo arrived");
        got.extend_from_slice(&buf[..n]);
        assert!(Instant::now() < deadline, "echo timeout");
    }
    String::from_utf8(got).unwrap().trim_end().to_string()
}

fn reversed(s: &str) -> String {
    s.chars().rev().collect()
}

#[test]
#[ignore = "R-05: needs the openssl CLI"]
fn interop_tls_aes_128_gcm_sha256() {
    let fx = fixture("aes128");
    let srv = start_server(&fx, Some("TLS_AES_128_GCM_SHA256"));
    let mut conn = dial(&srv, &ClientConfig::new(fx.pin, HOST)).expect("handshake vs OpenSSL");
    assert_eq!(conn.cipher_suite(), 0x1301);
    assert_eq!(rev_roundtrip(&mut conn, "holonet-r05-aes128"), reversed("holonet-r05-aes128"));
}

#[test]
#[ignore = "R-05: needs the openssl CLI"]
fn interop_tls_chacha20_poly1305_sha256() {
    let fx = fixture("chacha");
    let srv = start_server(&fx, Some("TLS_CHACHA20_POLY1305_SHA256"));
    let mut conn = dial(&srv, &ClientConfig::new(fx.pin, HOST)).expect("handshake vs OpenSSL");
    assert_eq!(conn.cipher_suite(), 0x1303);
    assert_eq!(rev_roundtrip(&mut conn, "holonet-r05-chacha"), reversed("holonet-r05-chacha"));
}

/// OpenSSL's DEFAULT TLS 1.3 preference puts TLS_AES_256_GCM_SHA384 (0x1302)
/// first.  The client advertises 0x1302 but runs it with a SHA-256 schedule
/// (documented deviation in client.rs) — so against a default-configured real
/// server the handshake can only succeed if the client does NOT offer 0x1302.
#[test]
#[ignore = "R-05: needs the openssl CLI"]
fn interop_default_server_suite_preference() {
    let fx = fixture("default");
    let srv = start_server(&fx, None);
    let mut conn = dial(&srv, &ClientConfig::new(fx.pin, HOST))
        .expect("handshake vs a default-configured OpenSSL server");
    assert_ne!(conn.cipher_suite(), 0x1302, "0x1302 must never be negotiated with a real peer");
    assert_eq!(rev_roundtrip(&mut conn, "holonet-r05-default"), reversed("holonet-r05-default"));
}

#[test]
#[ignore = "R-05: needs the openssl CLI"]
fn interop_wrong_pin_rejected_by_client() {
    let fx = fixture("badpin");
    let srv = start_server(&fx, Some("TLS_AES_128_GCM_SHA256"));
    let mut bad = fx.pin;
    bad[0] ^= 0x01;
    let err = dial(&srv, &ClientConfig::new(bad, HOST)).err().expect("must reject a wrong pin");
    let msg = format!("{}", err);
    assert!(msg.to_lowercase().contains("pin"), "expected a pin error, got: {}", msg);
}

#[test]
#[ignore = "R-05: needs the openssl CLI"]
fn interop_wrong_hostname_rejected_by_client() {
    let fx = fixture("badhost");
    let srv = start_server(&fx, Some("TLS_AES_128_GCM_SHA256"));
    let err = dial(&srv, &ClientConfig::new(fx.pin, "not-the-cert-name.test"))
        .err()
        .expect("must reject a hostname outside the cert SANs");
    let msg = format!("{}", err);
    assert!(
        msg.to_lowercase().contains("host") || msg.to_lowercase().contains("name") || msg.to_lowercase().contains("san"),
        "expected a hostname error, got: {}",
        msg
    );
}

/// A server that enforces ITS preference (`-serverpref`, common in production)
/// and ranks TLS_AES_256_GCM_SHA384 first.  The client must still complete a
/// handshake — which is only possible if it never offers 0x1302 while it
/// cannot run that suite's real SHA-384 schedule.
#[test]
#[ignore = "R-05: needs the openssl CLI"]
fn interop_server_preferring_aes256_sha384_still_connects() {
    let fx = fixture("pref256");
    let srv = start_server_opts(
        &fx,
        Some("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"),
        true,
    );
    let mut conn = dial(&srv, &ClientConfig::new(fx.pin, HOST))
        .expect("handshake vs a server that prefers TLS_AES_256_GCM_SHA384");
    assert_eq!(conn.cipher_suite(), 0x1301);
    assert_eq!(rev_roundtrip(&mut conn, "holonet-r05-pref"), reversed("holonet-r05-pref"));
}

/// Regression for the Poly1305 AEAD padding bug found by R-05: `mac_data`
/// appended a full 16 pad bytes when the ciphertext (or AAD) length was
/// already a multiple of 16, so ~1 in 16 ChaCha20-Poly1305 records had a wrong
/// tag against any real peer (our own client and loopback server shared the
/// bug, which is why no loopback test ever saw it).  The echo line is
/// `msg + '\n'`; the TLS 1.3 record's ciphertext (before the tag) is
/// `len(msg) + 2` bytes (line feed + inner content type), so message lengths
/// 14, 30, 46 hit exactly the aligned case.  Every length 1..=64 is swept.
#[test]
#[ignore = "R-05: needs the openssl CLI"]
fn interop_chacha20_record_lengths_multiple_of_16() {
    let fx = fixture("chacha16");
    let srv = start_server(&fx, Some("TLS_CHACHA20_POLY1305_SHA256"));
    let mut conn = dial(&srv, &ClientConfig::new(fx.pin, HOST)).expect("handshake vs OpenSSL");
    assert_eq!(conn.cipher_suite(), 0x1303);
    for len in 1..=64usize {
        let msg: String = (0..len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        assert_eq!(rev_roundtrip(&mut conn, &msg), reversed(&msg), "message length {len}");
    }
}
