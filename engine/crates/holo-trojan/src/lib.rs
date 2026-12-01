#![forbid(unsafe_code)] // D-0008 containment: compile-time-enforced; the ONLY exception is holo-util/src/rand.rs (Windows entropy FFI)

//! holo-trojan — the trojan driver (D-0014, D-0035 RATIFIED): trojan-gfw
//! framing over the S2 `holo-tls` TLS 1.3 client. This is the ONE TLS-based
//! driver the S2 charter delivers wired into `session.connect` (binding
//! condition 1).
//!
//! Wire protocol (trojan-gfw/trojan, "The request section"):
//!
//! ```text
//! hex(SHA224(password)) CRLF
//! ATYP(1) addr port(2, BE) CRLF
//! <raw relayed bytes both directions>
//! ```
//!
//! ATYP/addr/port is the standard SOCKS5 address form (0x01 IPv4, 0x03
//! domain+length, 0x04 IPv6) — the same encoding Shadowsocks uses.
//!
//! Design invariants:
//!
//! - Identity is the SPKI pin (holo-tls `ClientConfig`): the caller MUST
//!   supply the server's SPKI SHA-256; there is deliberately no insecure
//!   mode (fail-closed by charter — pinning REPLACES chain validation).
//! - UDP is refused with a milestone error, matching holo-ss's honest
//!   v0.4 posture (trojan UDP ASSOCIATE is not in S2 scope).
//! - The server sends no success reply; a real trojan server closes the
//!   connection on bad auth, so auth failure surfaces on the first
//!   relayed read (EOF), not at dial time. Documented honestly.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use holo_crypto::sha224;
use holo_proto::{BoxTunnel, Network, TunnelConn};
use holo_tls::client::{Client, ClientConfig, ClientConn};

/// Dial timeout for the TCP + TLS phase (mirrors holo-ss's DIAL_TIMEOUT).
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// The trojan auth digest: `hex(SHA224(password))` (lowercase).
pub fn request_hash_hex(password: &str) -> String {
    sha224::hex(password.as_bytes())
}

/// Parse a `pin_sha256` profile parameter: exactly 64 hex chars = the
/// SHA-256 of the server certificate's SubjectPublicKeyInfo DER (the HoloNet
/// pin convention).  Anything else is refused (fail-closed).
pub fn parse_pin_hex(s: &str) -> Result<[u8; 32], String> {
    let v = holo_util::hex::decode(s.trim()).map_err(|e| format!("trojan: pin_sha256: {e}"))?;
    if v.len() != 32 {
        return Err(format!(
            "trojan: pin_sha256 must be 64 hex chars (SPKI SHA-256), got {}",
            v.len()
        ));
    }
    let mut pin = [0u8; 32];
    pin.copy_from_slice(&v);
    Ok(pin)
}

/// A tunnel target in the SOCKS5 address form the trojan request carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Domain(String, u16),
    Ipv4([u8; 4], u16),
    Ipv6([u8; 16], u16),
}

impl Target {
    /// Parse a `host:port` string (IPv6 in `[..]` form).
    pub fn parse(addr: &str) -> Result<Target, String> {
        let (host, port) = split_host_port(addr)?;
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return Ok(Target::Ipv4(ip.octets(), port));
        }
        if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
            return Ok(Target::Ipv6(ip.octets(), port));
        }
        if host.is_empty() || host.len() > 255 {
            return Err(format!("trojan: bad host {host:?}"));
        }
        Ok(Target::Domain(host.to_string(), port))
    }

    /// SOCKS5 address bytes: ATYP | addr | port (BE) — no CRLF.
    pub fn encode(&self) -> Vec<u8> {
        let atyp = match self {
            Target::Ipv4(_, _) => 0x01u8,
            Target::Domain(_, _) => 0x03,
            Target::Ipv6(_, _) => 0x04,
        };
        let mut v = vec![atyp];
        match self {
            Target::Ipv4(ip, _) => v.extend_from_slice(ip),
            Target::Domain(d, _) => {
                v.push(d.len() as u8);
                v.extend_from_slice(d.as_bytes());
            }
            Target::Ipv6(ip, _) => v.extend_from_slice(ip),
        }
        let port = match self {
            Target::Domain(_, p) | Target::Ipv4(_, p) | Target::Ipv6(_, p) => *p,
        };
        v.extend_from_slice(&port.to_be_bytes());
        v
    }
}

fn split_host_port(addr: &str) -> Result<(String, u16), String> {
    let (host, port) = if let Some(rest) = addr.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("trojan: unclosed [ in {addr:?}"))?;
        let h = &rest[..end];
        let p = rest[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| format!("trojan: no port after [..] in {addr:?}"))?;
        (h.to_string(), p.to_string())
    } else {
        addr.rsplit_once(':')
            .map(|(h, p)| (h.to_string(), p.to_string()))
            .ok_or_else(|| format!("trojan: no port in {addr:?}"))?
    };
    let port: u16 = port
        .parse()
        .map_err(|_| format!("trojan: bad port {port:?}"))?;
    Ok((host, port))
}

/// Produces trojan tunnel connections toward arbitrary targets through one
/// trojan (TLS) server.
pub struct TrojanDialer {
    /// `host:port` of the trojan server.
    pub server: String,
    sni: String,
    pin: [u8; 32],
    auth_hash_hex: String,
}

impl TrojanDialer {
    pub fn new(server: &str, password: &str, sni: &str, pin: [u8; 32]) -> TrojanDialer {
        TrojanDialer {
            server: server.to_string(),
            sni: sni.to_string(),
            pin,
            auth_hash_hex: request_hash_hex(password),
        }
    }
}

impl holo_proto::Dialer for TrojanDialer {
    fn dial(&self, net: Network, addr: &str) -> std::io::Result<BoxTunnel> {
        if net == Network::Udp {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "trojan: UDP relay is a milestone (docs/RESTORE.md v0.4)",
            ));
        }
        let target = Target::parse(addr)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        Ok(Box::new(self.connect_target(&target)?))
    }
}

impl TrojanDialer {
    /// Reachability probe with honest connected-semantics for a pinned TLS
    /// tunnel: full TCP + TLS 1.3 handshake (SPKI pin verified), then a
    /// clean close.  A profile whose server cannot complete the pinned
    /// handshake never reaches "connected".
    pub fn probe(&self) -> Result<(), String> {
        let sock_addr = self
            .server
            .to_socket_addrs()
            .map_err(|e| format!("trojan: cannot resolve {}: {e}", self.server))?
            .next()
            .ok_or_else(|| format!("trojan: unresolvable server {}", self.server))?;
        let stream = TcpStream::connect_timeout(&sock_addr, DIAL_TIMEOUT)
            .map_err(|e| format!("trojan: server {} unreachable: {e}", self.server))?;
        let cfg = ClientConfig::new(self.pin, &self.sni);
        let mut conn = Client::connect(stream, &cfg)
            .map_err(|e| format!("trojan: tls probe failed: {e}"))?;
        let _ = conn.send_close_notify();
        Ok(())
    }

    fn connect_target(&self, target: &Target) -> std::io::Result<TrojanConn> {
        let sock_addr = self
            .server
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "trojan: unresolvable server")
            })?;
        let stream = TcpStream::connect_timeout(&sock_addr, DIAL_TIMEOUT)?;
        let cfg = ClientConfig::new(self.pin, &self.sni);
        let mut conn = Client::connect(stream, &cfg).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                format!("trojan: tls handshake: {e}"),
            )
        })?;
        let mut req = Vec::with_capacity(2 + 56 + 1 + 256 + 2 + 2);
        req.extend_from_slice(self.auth_hash_hex.as_bytes());
        req.extend_from_slice(b"\r\n");
        req.extend_from_slice(&target.encode());
        req.extend_from_slice(b"\r\n");
        let mut off = 0;
        while off < req.len() {
            let n = conn.write(&req[off..]).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::ConnectionAborted, e.to_string())
            })?;
            off += n;
        }
        Ok(TrojanConn { conn })
    }
}

/// An established trojan tunnel connection (TLS application-data channel
/// after the trojan request header).
pub struct TrojanConn {
    conn: ClientConn,
}

impl Read for TrojanConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.conn.read(buf) {
            Ok(n) => Ok(n),
            Err(e) => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                e.to_string(),
            )),
        }
    }
}

impl Write for TrojanConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.conn.write(buf) {
            Ok(n) => Ok(n),
            Err(e) => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                e.to_string(),
            )),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl TunnelConn for TrojanConn {
    fn split_rw(self: Box<Self>) -> (Box<dyn Read + Send>, Box<dyn Write + Send>) {
        let (r, w) = self.conn.split_rw();
        (Box::new(r), Box::new(w))
    }
}

// ===========================================================================
// testserver — LOOPBACK TEST INFRASTRUCTURE (not a production server)
// ===========================================================================

/// A minimal loopback trojan server for cross-crate acceptance tests (the
/// holo-engine integration suite drives it through the full IPC → SOCKS →
/// dialer chain).  Accepts TLS 1.3 via the holo-tls loopback fixture, checks
/// the trojan auth digest in constant time, and relays both directions to
/// the upstream TCP port.  A wrong password just CLOSES the connection (real
/// trojan semantics — no reply, no delay).
pub mod testserver {
    use super::{request_hash_hex, Target};
    use holo_crypto::ct_eq;
    use holo_tls::server::{AppItem, LoopbackServer};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    /// An upstream echo server; returns its bound port.
    pub fn spawn_echo() -> u16 {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ln.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for sock in ln.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = sock;
                    let mut buf = [0u8; 16 * 1024];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 || s.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    /// Spawn the loopback trojan server relaying to `upstream`; returns the
    /// server address.
    pub fn spawn(password: &'static str, upstream: u16) -> std::net::SocketAddr {
        let server = LoopbackServer::bind().unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || loop {
            let mut sess = match server.serve_one() {
                Ok(s) => s,
                Err(_) => return,
            };
            // Read the trojan request (one application record in practice;
            // accumulate defensively until both CRLFs are present).
            let mut buf = Vec::new();
            let (hash, _target) = loop {
                match sess.read_app() {
                    Ok(AppItem::Data(d)) => {
                        buf.extend_from_slice(&d);
                        match parse_request(&buf) {
                            Some(r) => break r,
                            None => continue,
                        }
                    }
                    // requestless close (probe connections close right after
                    // the handshake) or error: abandon THIS connection and
                    // keep accepting
                    _ => break (String::new(), Target::Domain(String::new(), 0)),
                }
            };
            if hash.is_empty() {
                continue;
            }
            let expect = request_hash_hex(password);
            if !ct_eq(hash.as_bytes(), expect.as_bytes()) {
                return; // bad auth: the server just closes (real trojan)
            }
            let up = match TcpStream::connect(("127.0.0.1", upstream)) {
                Ok(s) => s,
                Err(_) => return,
            };
            let (mut srv_r, mut srv_w) = sess.split_rw();
            let mut up_w = match up.try_clone() {
                Ok(s) => s,
                Err(_) => return,
            };
            std::thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                while let Ok(n) = up_w.read(&mut buf) {
                    if n == 0 || srv_w.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
            let mut up_r = up;
            let mut buf = [0u8; 16 * 1024];
            while let Ok(n) = srv_r.read(&mut buf) {
                if n == 0 || up_r.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
        addr
    }

    /// `hex-hash CRLF ATYP addr port CRLF` → ((hash, target), tail).
    /// Truncated/hostile inputs return None — NEVER panic (the server thread
    /// must survive; gate-0005 A2-F3: the old bound `consumed + 3` allowed
    /// indexing one past the end on a request ending at the CR byte, and a
    /// bare ATYP-0x03 byte indexed rest[1] unguarded).
    pub(crate) fn parse_request(buf: &[u8]) -> Option<(String, Target)> {
        let i = buf.windows(2).position(|w| w == b"\r\n")?;
        if i != 56 {
            return None;
        }
        let hash = std::str::from_utf8(&buf[..56]).ok()?.to_string();
        let rest = &buf[i + 2..];
        let (atyp, host_len, consumed) = match rest.first()? {
            0x01 => (1usize, 4usize, 5usize),
            0x04 => (4, 16, 17),
            0x03 => {
                if rest.len() < 2 {
                    return None;
                }
                (3, rest[1] as usize, 2 + rest[1] as usize)
            }
            _ => return None,
        };
        // need rest[consumed..=consumed+3]: port (2) + CRLF (2)
        if rest.len() < consumed + 4 || rest[consumed + 2] != b'\r' || rest[consumed + 3] != b'\n' {
            return None;
        }
        let port = u16::from_be_bytes([rest[consumed], rest[consumed + 1]]);
        let target = match atyp {
            1 => Target::Ipv4(rest[1..5].try_into().unwrap(), port),
            4 => Target::Ipv6(rest[1..17].try_into().unwrap(), port),
            _ => Target::Domain(
                std::str::from_utf8(&rest[2..2 + host_len]).ok()?.to_string(),
                port,
            ),
        };
        Some((hash, target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testserver;
    use holo_proto::Dialer;
    use holo_tls::server::loopback_cert_der;
    use holo_tls::spki;

    const PASSWORD: &str = "correct-horse-battery-staple";
    /// Ground truth computed with Python 3 hashlib.sha224 — quoted, never
    /// derived from the code under test.
    const PASSWORD_SHA224_HEX: &str = "00d7e6898296cf91b1d66c3e8848e5e61a610c014880ce51821d05e9";

    fn correct_pin() -> [u8; 32] {
        spki::spki_pin_sha256(loopback_cert_der()).expect("fixture certificate parses")
    }

    #[test]
    fn auth_hash_matches_python_hashlib() {
        assert_eq!(request_hash_hex(PASSWORD), PASSWORD_SHA224_HEX);
    }

    #[test]
    fn parse_request_truncated_inputs_return_none_never_panic() {
        // gate-0005 A2-F3: every truncated prefix of a valid request must
        // yield None — especially one ending EXACTLY at the final CR byte
        // (the old bound indexed one past the end) and a bare ATYP-0x03
        // byte (the old code read the domain length unguarded).
        let t = Target::parse("example.com:443").unwrap();
        let mut full = request_hash_hex(PASSWORD).into_bytes();
        full.extend_from_slice(b"\r\n");
        full.extend_from_slice(&t.encode());
        full.extend_from_slice(b"\r\n");
        assert!(testserver::parse_request(&full).is_some());
        for n in 0..full.len() {
            assert!(
                testserver::parse_request(&full[..n]).is_none(),
                "prefix of length {n} must not parse"
            );
        }
        // a bare ATYP byte (domain) and a bare ATYP + length byte
        assert!(testserver::parse_request(&full[..58]).is_none()); // ..=CR
        assert!(testserver::parse_request(&[0x68, 0x61, 0x73, 0x68, b'\r', b'\n', 0x03]).is_none());
        assert!(testserver::parse_request(&[0x68, 0x61, 0x73, 0x68, b'\r', b'\n', 0x03, 0x0b]).is_none());
        // unknown ATYP
        assert!(testserver::parse_request(&[
            0x68, 0x61, 0x73, 0x68, b'\r', b'\n', 0x02, 1, 2, 3, 4, 0, 0, b'\r', b'\n'
        ])
        .is_none());
    }

    #[test]
    fn pin_hex_parsing_is_strict() {
        let pin = correct_pin();
        let hex_s = holo_util::hex::encode(&pin);
        assert_eq!(parse_pin_hex(&hex_s).unwrap(), pin);
        assert_eq!(parse_pin_hex(&hex_s.to_uppercase()).unwrap(), pin);
        assert!(parse_pin_hex("").is_err());
        assert!(parse_pin_hex("abcd").is_err());
        assert!(parse_pin_hex(&"g".repeat(64)).is_err());
    }

    #[test]
    fn request_framing_bytes() {
        let t = Target::parse("example.com:443").unwrap();
        assert_eq!(
            t.encode(),
            [vec![0x03, 11], b"example.com".to_vec(), vec![0x01, 0xbb]].concat()
        );
        let t = Target::parse("127.0.0.1:8080").unwrap();
        assert_eq!(t.encode(), vec![0x01u8, 127, 0, 0, 1, 0x1f, 0x90]);
        let t = Target::parse("[::1]:9").unwrap();
        let mut v6 = vec![0x04];
        v6.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&9u16.to_be_bytes());
        assert_eq!(t.encode(), v6);
        assert!(Target::parse("no-port").is_err());
        assert!(Target::parse("[::1]").is_err());
    }

    #[test]
    fn udp_is_milestone_error() {
        let d = TrojanDialer::new("127.0.0.1:1", PASSWORD, "localhost", correct_pin());
        let err = d
            .dial(Network::Udp, "example.com:443")
            .err()
            .expect("udp must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("milestone"));
    }

    #[test]
    fn e2e_trojan_loopback_relay() {
        let echo = testserver::spawn_echo();
        let server = testserver::spawn(PASSWORD, echo);
        let d = TrojanDialer::new(&server.to_string(), PASSWORD, "localhost", correct_pin());
        let mut c = d.dial(Network::Tcp, "127.0.0.1:1").expect("dial");
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        c.write_all(&payload).unwrap();
        c.flush().unwrap();
        let mut got = Vec::with_capacity(payload.len());
        let mut buf = vec![0u8; 16 * 1024];
        while got.len() < payload.len() {
            let n = c.read(&mut buf).expect("read");
            assert!(n > 0, "unexpected EOF mid-echo");
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, payload, "300 KB echo through the trojan tunnel");
    }

    #[test]
    fn probe_handshakes_then_server_keeps_accepting() {
        let echo = testserver::spawn_echo();
        let server = testserver::spawn(PASSWORD, echo);
        let d = TrojanDialer::new(&server.to_string(), PASSWORD, "localhost", correct_pin());
        d.probe().expect("probe: pinned handshake must succeed");
        d.probe().expect("second probe");
        let mut c = d.dial(Network::Tcp, "127.0.0.1:1").expect("dial after probes");
        c.write_all(b"post-probe").unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 256];
        while got.len() < 10 {
            let n = c.read(&mut buf).expect("read after probes");
            assert!(n > 0, "server died after probes");
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&got, b"post-probe");
    }

    #[test]
    fn e2e_wrong_password_refused() {
        let echo = testserver::spawn_echo();
        let server = testserver::spawn(PASSWORD, echo);
        let d = TrojanDialer::new(
            &server.to_string(),
            "wrong-password",
            "localhost",
            correct_pin(),
        );
        let mut c = d.dial(Network::Tcp, "127.0.0.1:1").expect("dial");
        c.write_all(b"hello").unwrap();
        c.flush().unwrap();
        let mut buf = [0u8; 64];
        match c.read(&mut buf) {
            Ok(0) => {}
            Ok(n) => panic!("server relayed {n} bytes after bad auth"),
            Err(_) => {}
        }
    }

    #[test]
    fn e2e_wrong_pin_refused() {
        let echo = testserver::spawn_echo();
        let server = testserver::spawn(PASSWORD, echo);
        let mut pin = correct_pin();
        pin[0] ^= 0xff;
        let d = TrojanDialer::new(&server.to_string(), PASSWORD, "localhost", pin);
        let err = d
            .dial(Network::Tcp, "127.0.0.1:1")
            .err()
            .expect("wrong pin must fail the handshake");
        assert!(err.to_string().contains("tls handshake"), "error: {err}");
    }
}
