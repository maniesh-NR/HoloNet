//! holo-trojan — the Trojan protocol (trojan-gfw) over the from-scratch
//! `holo-tls` TLS 1.3 client: the S2 "TLS-based driver" (binding condition 1).
//!
//! Wire format, after the TLS handshake, client -> server:
//!
//! ```text
//! hex(SHA-224(password))   56 ASCII bytes
//! CRLF
//! CMD                      0x01 CONNECT   (0x03 UDP ASSOCIATE — not supported)
//! ATYP ADDR PORT           SOCKS5 address: 01 ipv4(4) | 03 len domain | 04 ipv6(16), port BE
//! CRLF
//! payload...
//! ```
//!
//! The server sends no reply header; the response stream is the target's
//! bytes.  The server certificate is NOT validated through a CA chain (the
//! charter forbids an X.509 parser): the dialer pins the SHA-256 of the
//! server's SubjectPublicKeyInfo and checks the hostname against the
//! certificate's SANs — both inside `holo-tls`.
//!
//! The request header is sent eagerly (its own TLS record) at dial time, not
//! coalesced with the first payload: server-speaks-first protocols (SSH,
//! SMTP) would otherwise deadlock waiting for a payload that never comes.

use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use holo_proto::{BoxTunnel, Dialer, Network, TunnelConn};
use holo_tls::client::{Client, ClientConfig, ClientError, ClientReader, ClientWriter};

/// TCP connect + TLS handshake budget (cleared once the tunnel is up).
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(8);

/// `hex(SHA-224(password))` — the 56-byte Trojan credential.
pub fn password_hash_hex(password: &str) -> String {
    holo_crypto::sha256::hex224(password.as_bytes())
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("trojan: {msg}"))
}

fn split_host_port(addr: &str) -> io::Result<(&str, u16)> {
    let (host, port) = if let Some(rest) = addr.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').ok_or_else(|| invalid("unterminated [ipv6] literal"))?;
        let port = tail.strip_prefix(':').ok_or_else(|| invalid("missing :port after [ipv6]"))?;
        (h, port)
    } else {
        addr.rsplit_once(':').ok_or_else(|| invalid("target must be host:port"))?
    };
    let port: u16 = port.parse().map_err(|_| invalid("bad port"))?;
    if host.is_empty() {
        return Err(invalid("empty host"));
    }
    Ok((host, port))
}

/// SOCKS5-style `ATYP ADDR PORT` for a `host:port` target.
pub fn encode_target(addr: &str) -> io::Result<Vec<u8>> {
    let (host, port) = split_host_port(addr)?;
    let mut out = Vec::new();
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            out.push(0x01);
            out.extend_from_slice(&a.octets());
        }
        Ok(IpAddr::V6(a)) => {
            out.push(0x04);
            out.extend_from_slice(&a.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(invalid("domain longer than 255 bytes"));
            }
            out.push(0x03);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// The full CONNECT request header for `target`.
pub fn request_header(password: &str, target: &str) -> io::Result<Vec<u8>> {
    let mut h = password_hash_hex(password).into_bytes();
    h.extend_from_slice(b"\r\n");
    h.push(0x01); // CMD = CONNECT
    h.extend_from_slice(&encode_target(target)?);
    h.extend_from_slice(b"\r\n");
    Ok(h)
}

fn tls_err(e: ClientError) -> io::Error {
    match e {
        ClientError::Io(io) => io,
        other => io::Error::new(io::ErrorKind::Other, format!("trojan: TLS: {other}")),
    }
}

/// Dials Trojan tunnels to one server.
pub struct TrojanDialer {
    server: String,
    password: String,
    hostname: String,
    pin: [u8; 32],
}

impl TrojanDialer {
    /// `server` = `host:port` to connect to; `hostname` = the name checked
    /// against the certificate SANs (and sent as SNI); `pin` = SHA-256 of the
    /// server certificate's SubjectPublicKeyInfo DER.
    pub fn new(server: &str, password: &str, hostname: &str, pin: [u8; 32]) -> TrojanDialer {
        TrojanDialer {
            server: server.to_string(),
            password: password.to_string(),
            hostname: hostname.to_string(),
            pin,
        }
    }
}

impl TrojanDialer {
    /// Connect + complete the pinned TLS handshake, then close — used by the
    /// engine so "connected" means the server answered AND its certificate
    /// matched the pin (not merely that TCP accepted).
    pub fn probe(&self) -> io::Result<()> {
        let sa = self
            .server
            .to_socket_addrs()
            .map_err(|e| io::Error::new(e.kind(), format!("trojan: cannot resolve {}: {e}", self.server)))?
            .next()
            .ok_or_else(|| invalid("unresolvable server"))?;
        let stream = TcpStream::connect_timeout(&sa, DIAL_TIMEOUT)?;
        stream.set_read_timeout(Some(DIAL_TIMEOUT))?;
        let cfg = ClientConfig::new(self.pin, &self.hostname);
        let conn = Client::connect(stream, &cfg).map_err(tls_err)?;
        let (_r, mut w) = conn.split().map_err(tls_err)?;
        w.close();
        Ok(())
    }
}

impl Dialer for TrojanDialer {
    fn dial(&self, net: Network, addr: &str) -> io::Result<BoxTunnel> {
        if net == Network::Udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "trojan: UDP ASSOCIATE is not implemented (TCP CONNECT only)",
            ));
        }
        let header = request_header(&self.password, addr)?; // validate before any I/O
        let sa = self
            .server
            .to_socket_addrs()
            .map_err(|e| io::Error::new(e.kind(), format!("trojan: cannot resolve {}: {e}", self.server)))?
            .next()
            .ok_or_else(|| invalid("unresolvable server"))?;
        let stream = TcpStream::connect_timeout(&sa, DIAL_TIMEOUT)?;
        stream.set_nodelay(true).ok();
        // bound the handshake only; a long-lived idle tunnel must not time out
        stream.set_read_timeout(Some(DIAL_TIMEOUT))?;
        let cfg = ClientConfig::new(self.pin, &self.hostname);
        let conn = Client::connect(stream, &cfg).map_err(tls_err)?;
        conn.set_read_timeout(None).map_err(tls_err)?;
        let (r, mut w) = conn.split().map_err(tls_err)?;
        w.write_all(&header)?;
        Ok(Box::new(TrojanConn { r, w }))
    }
}

/// An established Trojan tunnel (request header already sent).
pub struct TrojanConn {
    r: ClientReader,
    w: ClientWriter,
}

impl Read for TrojanConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.r.read(buf)
    }
}

impl Write for TrojanConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.w.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

impl TunnelConn for TrojanConn {
    fn split_rw(self: Box<Self>) -> (Box<dyn Read + Send>, Box<dyn Write + Send>) {
        let TrojanConn { r, w } = *self;
        (Box::new(r), Box::new(w))
    }
}

/// In-process Trojan server on the holo-tls loopback server, for the test
/// suites of this crate and `holo-engine` (NOT a production server: the
/// loopback fixture certificate is public).  It relays request/response
/// traffic to the dialed target — enough for echo targets.
#[doc(hidden)]
pub mod testserver {
    use super::*;
    use holo_tls::server::{AppItem, LoopbackServer, ServerEchoSession};
    use std::sync::{Arc, Mutex};

    /// `(credential hash, target)` of every accepted, authenticated request.
    pub type Seen = Arc<Mutex<Vec<(String, String)>>>;

    /// Parse a Trojan CONNECT request: Some((hash, target, bytes consumed)).
    pub fn parse_request(buf: &[u8]) -> Option<(String, String, usize)> {
        if buf.len() < 56 + 2 + 1 + 1 || &buf[56..58] != b"\r\n" || buf[58] != 0x01 {
            return None;
        }
        let hash = String::from_utf8(buf[..56].to_vec()).ok()?;
        let (target, off) = match buf[59] {
            0x01 if buf.len() >= 60 + 4 + 2 + 2 => {
                let p = u16::from_be_bytes([buf[64], buf[65]]);
                (format!("{}.{}.{}.{}:{p}", buf[60], buf[61], buf[62], buf[63]), 66)
            }
            0x03 => {
                let n = *buf.get(60)? as usize;
                if buf.len() < 61 + n + 2 + 2 {
                    return None;
                }
                let host = String::from_utf8(buf[61..61 + n].to_vec()).ok()?;
                let p = u16::from_be_bytes([buf[61 + n], buf[62 + n]]);
                (format!("{host}:{p}"), 63 + n)
            }
            _ => return None,
        };
        if buf.len() < off + 2 || &buf[off..off + 2] != b"\r\n" {
            return None;
        }
        Some((hash, target, off + 2))
    }

    fn relay(mut sess: ServerEchoSession, want: &str, seen: &Seen) -> io::Result<()> {
        let mut buf = Vec::new();
        let (hash, target, used) = loop {
            match sess.read_app().map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))? {
                AppItem::Data(d) => buf.extend_from_slice(&d),
                AppItem::CloseNotify => return Ok(()), // e.g. the engine's probe
            }
            if let Some(r) = parse_request(&buf) {
                break r;
            }
        };
        if hash != want {
            return Ok(()); // wrong credential: drop silently
        }
        seen.lock().unwrap().push((hash, target.clone()));
        let mut up = TcpStream::connect(&target)?;
        up.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut pending: Vec<u8> = buf[used..].to_vec();
        loop {
            if !pending.is_empty() {
                up.write_all(&pending)?;
                let (mut got, mut rb) = (0usize, [0u8; 16384]);
                while got < pending.len() {
                    let n = up.read(&mut rb)?;
                    if n == 0 {
                        return Ok(());
                    }
                    sess.write_app(&rb[..n]).map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                    got += n;
                }
                pending.clear();
            }
            match sess.read_app() {
                Ok(AppItem::Data(d)) => pending = d,
                Ok(AppItem::CloseNotify) | Err(_) => return Ok(()),
            }
        }
    }

    /// Spawn an accept loop that serves forever; returns (addr, seen).
    pub fn spawn(password: &str) -> io::Result<(std::net::SocketAddr, Seen)> {
        let server = Arc::new(LoopbackServer::bind()?);
        let addr = server.local_addr()?;
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let want = password_hash_hex(password);
        let (srv, seen2) = (server, seen.clone());
        std::thread::spawn(move || loop {
            let Ok(sess) = srv.serve_one() else { continue }; // failed handshake -> next client
            let (want, seen) = (want.clone(), seen2.clone());
            std::thread::spawn(move || {
                let _ = relay(sess, &want, &seen);
            });
        });
        Ok((addr, seen))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use holo_tls::server::loopback_cert_der;
    use holo_tls::spki;
    use std::net::TcpListener;

    #[test]
    fn password_hash_is_sha224_hex_56() {
        // widely used Trojan example credential
        assert_eq!(
            password_hash_hex("password"),
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
        assert_eq!(password_hash_hex("anything").len(), 56);
    }

    #[test]
    fn request_header_domain_ipv4_ipv6() {
        let h = request_header("password", "example.com:443").unwrap();
        let mut want = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n".to_vec();
        want.extend_from_slice(&[0x01, 0x03, 11]);
        want.extend_from_slice(b"example.com");
        want.extend_from_slice(&[0x01, 0xbb]);
        want.extend_from_slice(b"\r\n");
        assert_eq!(h, want);

        let v4 = encode_target("1.2.3.4:80").unwrap();
        assert_eq!(v4, vec![0x01, 1, 2, 3, 4, 0x00, 0x50]);

        let v6 = encode_target("[::1]:443").unwrap();
        let mut want6 = vec![0x04];
        want6.extend_from_slice(&[0u8; 15]);
        want6.push(1);
        want6.extend_from_slice(&[0x01, 0xbb]);
        assert_eq!(v6, want6);
    }

    #[test]
    fn bad_targets_rejected() {
        for t in ["nohostport", "host:99999", ":80", "[::1]443", "[::1:80", ""] {
            assert!(encode_target(t).is_err(), "{t:?} must be rejected");
        }
        let long = format!("{}:80", "a".repeat(256));
        assert!(encode_target(&long).is_err());
    }

    #[test]
    fn udp_is_an_honest_unsupported_error() {
        let d = TrojanDialer::new("127.0.0.1:1", "pw", "localhost", [0u8; 32]);
        let e = d.dial(Network::Udp, "1.1.1.1:53").err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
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

    #[test]
    fn dialer_tunnels_through_in_process_trojan_server() {
        let echo = spawn_echo();
        let (addr, seen) = testserver::spawn("s3cret").unwrap();
        let pin = spki::spki_pin_sha256(loopback_cert_der()).unwrap();
        let d = TrojanDialer::new(&addr.to_string(), "s3cret", "localhost", pin);
        let target = format!("127.0.0.1:{echo}");
        let conn = d.dial(Network::Tcp, &target).expect("dial");

        let (mut r, mut w) = conn.split_rw();
        w.write_all(b"hello trojan").unwrap();
        let mut got = vec![0u8; 12];
        r.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello trojan");

        // multi-record, concurrent halves
        let big: Vec<u8> = (0..120_000usize).map(|i| (i.wrapping_mul(7) % 253) as u8).collect();
        let tx = big.clone();
        let wt = std::thread::spawn(move || {
            w.write_all(&tx).unwrap();
            w
        });
        let mut back = vec![0u8; big.len()];
        r.read_exact(&mut back).unwrap();
        assert_eq!(back, big);
        drop(wt.join().unwrap()); // close_notify
        std::thread::sleep(Duration::from_millis(200));
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen, vec![(password_hash_hex("s3cret"), target)], "server saw the SHA-224 credential and target");
    }

    #[test]
    fn wrong_pin_is_rejected_before_any_credential_is_sent() {
        let (addr, seen) = testserver::spawn("s3cret").unwrap();
        let mut pin = spki::spki_pin_sha256(loopback_cert_der()).unwrap();
        pin[0] ^= 1;
        let d = TrojanDialer::new(&addr.to_string(), "s3cret", "localhost", pin);
        let e = d.dial(Network::Tcp, "127.0.0.1:9").err().expect("pin mismatch must fail");
        assert!(e.to_string().to_lowercase().contains("pin"), "{e}");
        assert!(seen.lock().unwrap().is_empty(), "no credential may reach a server whose pin mismatched");
    }
}
