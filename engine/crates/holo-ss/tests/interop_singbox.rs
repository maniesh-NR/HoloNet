//! R-05 (proper, sing-box half) — holo-ss against a REAL sing-box, in BOTH
//! directions and for ALL THREE methods, including `xchacha20-ietf-poly1305`
//! (absent from the official shadowsocks-rust release binaries):
//!
//!   A. holo-ss CLIENT -> sing-box `shadowsocks` inbound -> echo target
//!   B. sing-box (`socks` inbound + `shadowsocks` outbound) -> holo-ss SERVER -> echo target
//!
//! The xchacha wire was previously "proven" only against holo-crypto's own
//! AEAD; this is its first independent-peer check.
//!
//! `#[ignore]`d.  Binary from `HOLO_SINGBOX_DIR` (holding `sing-box`) or PATH:
//!
//! ```text
//! cargo test -p holo-ss --test interop_singbox -- --ignored --test-threads=1
//! ```

mod common;
use common::*;
use holo_ss::Method;

const ENV: &str = "HOLO_SINGBOX_DIR";

fn write_cfg(tag: &str, json: &str) -> std::path::PathBuf {
    let p = temp_path(tag, "json");
    std::fs::write(&p, json).unwrap();
    p
}

fn a_client_to_singbox(method: Method, payload_len: usize) {
    let echo = spawn_echo();
    let sport = free_port();
    let cfg = write_cfg(
        "sbsrv",
        &format!(
            r#"{{"log":{{"level":"warn"}},"inbounds":[{{"type":"shadowsocks","listen":"127.0.0.1","listen_port":{sport},"method":"{}","password":"{PASSWORD}"}}],"outbounds":[{{"type":"direct"}}]}}"#,
            method.name()
        ),
    );
    let srv = spawn_proc(bin(ENV, "sing-box"), &["run", "-c", cfg.to_str().unwrap()], "sbsrv");
    wait_listening(sport, &srv);
    holo_client_roundtrip(sport, method, echo, payload_len);
    let _ = std::fs::remove_file(cfg);
}

fn b_singbox_to_holo_server(method: Method, payload_len: usize) {
    let echo = spawn_echo();
    let (sport, targets) = spawn_holo_server(method, echo);
    let lport = free_port();
    let cfg = write_cfg(
        "sbcli",
        &format!(
            r#"{{"log":{{"level":"warn"}},"inbounds":[{{"type":"socks","listen":"127.0.0.1","listen_port":{lport}}}],"outbounds":[{{"type":"shadowsocks","server":"127.0.0.1","server_port":{sport},"method":"{}","password":"{PASSWORD}"}}]}}"#,
            method.name()
        ),
    );
    let loc = spawn_proc(bin(ENV, "sing-box"), &["run", "-c", cfg.to_str().unwrap()], "sbcli");
    wait_listening(lport, &loc);
    socks5_roundtrip(lport, echo, payload_len);
    assert_eq!(
        targets.lock().unwrap().clone(),
        vec![format!("127.0.0.1:{echo}")],
        "target decoded by the holo-ss server"
    );
    let _ = std::fs::remove_file(cfg);
}

macro_rules! interop {
    ($name:ident, $secs:expr, $body:expr) => {
        #[test]
        #[ignore = "R-05: needs sing-box (HOLO_SINGBOX_DIR or PATH)"]
        fn $name() {
            bounded(stringify!($name), $secs, || $body);
        }
    };
}

interop!(holo_client_to_singbox_aes256gcm, 30, a_client_to_singbox(Method::Aes256Gcm, 64));
interop!(holo_client_to_singbox_chacha20, 30, a_client_to_singbox(Method::ChaCha20IetfPoly1305, 64));
interop!(holo_client_to_singbox_xchacha20, 30, a_client_to_singbox(Method::XChaCha20IetfPoly1305, 64));
interop!(holo_client_to_singbox_xchacha20_multichunk, 40, a_client_to_singbox(Method::XChaCha20IetfPoly1305, 70_000));
interop!(singbox_to_holo_server_aes256gcm, 30, b_singbox_to_holo_server(Method::Aes256Gcm, 64));
interop!(singbox_to_holo_server_chacha20, 30, b_singbox_to_holo_server(Method::ChaCha20IetfPoly1305, 64));
interop!(singbox_to_holo_server_xchacha20, 30, b_singbox_to_holo_server(Method::XChaCha20IetfPoly1305, 64));
interop!(singbox_to_holo_server_xchacha20_multichunk, 40, b_singbox_to_holo_server(Method::XChaCha20IetfPoly1305, 70_000));
