//! R-05 (proper, shadowsocks-rust half) — holo-ss against the REAL
//! shadowsocks-rust `ssserver` / `sslocal` binaries, in BOTH directions:
//!
//!   A. holo-ss CLIENT  ->  real `ssserver`  ->  echo target
//!   B. real `sslocal` (SOCKS5 in)  ->  holo-ss SERVER (`serve_conn`)  ->  echo target
//!
//! Why: every other holo-ss test pairs our client with our server, written
//! from one reading of SIP004.  The framing (salt, HKDF-SHA1 "ss-subkey",
//! length chunk + payload chunk, per-direction counters, address header inside
//! the first chunk) and the AEAD primitives are only proven wire-compatible by
//! a second implementation.  (First run found the Poly1305 AEAD padding bug —
//! D-0039 — that made every empty-AAD ChaCha20-Poly1305 tag wrong.)
//!
//! Methods: aes-256-gcm and chacha20-ietf-poly1305.  `xchacha20-ietf-poly1305`
//! is not in the official shadowsocks-rust release binaries; it is covered
//! against sing-box in `interop_singbox.rs`.
//!
//! `#[ignore]`d (a missing binary must never read as a pass).  Binaries come
//! from `HOLO_SSRUST_DIR` (holding `ssserver` and `sslocal`) or PATH:
//!
//! ```text
//! cargo test -p holo-ss --test interop_shadowsocks_rust -- --ignored --test-threads=1
//! ```

mod common;
use common::*;
use holo_ss::Method;

const ENV: &str = "HOLO_SSRUST_DIR";

fn a_client_to_real_ssserver(method: Method, payload_len: usize) {
    let echo = spawn_echo();
    let sport = free_port();
    let srv = spawn_proc(
        bin(ENV, "ssserver"),
        &["-s", &format!("127.0.0.1:{sport}"), "-k", PASSWORD, "-m", method.name()],
        "ssserver",
    );
    wait_listening(sport, &srv);
    holo_client_roundtrip(sport, method, echo, payload_len);
}

fn b_real_sslocal_to_holo_server(method: Method, payload_len: usize) {
    let echo = spawn_echo();
    let (sport, targets) = spawn_holo_server(method, echo);
    let lport = free_port();
    let loc = spawn_proc(
        bin(ENV, "sslocal"),
        &[
            "-b",
            &format!("127.0.0.1:{lport}"),
            "-s",
            &format!("127.0.0.1:{sport}"),
            "-k",
            PASSWORD,
            "-m",
            method.name(),
        ],
        "sslocal",
    );
    wait_listening(lport, &loc);
    socks5_roundtrip(lport, echo, payload_len);
    assert_eq!(
        targets.lock().unwrap().clone(),
        vec![format!("127.0.0.1:{echo}")],
        "target decoded by the holo-ss server"
    );
}

macro_rules! interop {
    ($name:ident, $secs:expr, $body:expr) => {
        #[test]
        #[ignore = "R-05: needs shadowsocks-rust ssserver/sslocal (HOLO_SSRUST_DIR or PATH)"]
        fn $name() {
            bounded(stringify!($name), $secs, || $body);
        }
    };
}

interop!(holo_client_to_real_ssserver_aes256gcm, 30, a_client_to_real_ssserver(Method::Aes256Gcm, 64));
interop!(holo_client_to_real_ssserver_chacha20, 30, a_client_to_real_ssserver(Method::ChaCha20IetfPoly1305, 64));
// 70 000 bytes = five payload chunks (MAX_PAYLOAD 0x3FFF): chunk boundaries
// and the per-chunk nonce counter in both directions.
interop!(holo_client_to_real_ssserver_aes256gcm_multichunk, 40, a_client_to_real_ssserver(Method::Aes256Gcm, 70_000));
interop!(holo_client_to_real_ssserver_chacha20_multichunk, 40, a_client_to_real_ssserver(Method::ChaCha20IetfPoly1305, 70_000));
interop!(real_sslocal_to_holo_server_aes256gcm, 30, b_real_sslocal_to_holo_server(Method::Aes256Gcm, 64));
interop!(real_sslocal_to_holo_server_chacha20, 30, b_real_sslocal_to_holo_server(Method::ChaCha20IetfPoly1305, 64));
interop!(real_sslocal_to_holo_server_aes256gcm_multichunk, 40, b_real_sslocal_to_holo_server(Method::Aes256Gcm, 70_000));
interop!(real_sslocal_to_holo_server_chacha20_multichunk, 40, b_real_sslocal_to_holo_server(Method::ChaCha20IetfPoly1305, 70_000));
