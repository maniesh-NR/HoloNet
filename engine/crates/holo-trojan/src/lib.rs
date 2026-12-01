//! holo-trojan — the trojan client driver (trojan-gfw v1.5.0 protocol) over
//! the holo-tls TLS 1.3 client. The second live protocol in the HoloNet
//! engine (S2 driver deliverable, after holo-ss).
//!
//! # Wire format (client side)
//!
//! A trojan client is TLS + a password-hash header + a SOCKS5-like request
//! framing ON TOP of the established TLS stream. One request header, then a
//! raw bidirectional payload relay:
//!
//! ```text
//! +-----------------------+---------+-----+--------+------------------+----------+---------+
//! | hex(SHA224(password)) |  CRLF   | CMD |  ATYP  |     DST.ADDR     | DST.PORT |  CRLF   |
//! |       56 bytes        | X'0D0A' |  1  |   1    |     variable     |   2 BE   | X'0D0A' |
//! +-----------------------+---------+-----+--------+------------------+----------+---------+
//! ```
//!
//! - the auth field is the LOWERCASE ASCII HEX of SHA-224(password)
//!   (`password_hash`), 56 bytes — NOT the raw 28-byte digest
//! - CMD: 0x01 = CONNECT (the only command this driver sends; UDP ASSOCIATE
//!   0x03 is an honest milestone error, like holo-ss's)
//! - ATYP: 0x01 IPv4 (4 raw bytes) / 0x03 domain (1 length byte + domain
//!   bytes, no NUL) / 0x04 IPv6 (16 raw bytes)
//! - DST.PORT: 2 bytes big-endian ("network octet order") — LAST, per the
//!   SOCKS5-like request order (see the byte-order note below)
//!
//! Byte-order note: the request is the SOCKS5 request of RFC 1928 MINUS the
//! RSV byte — CMD, ATYP, DST.ADDR, DST.PORT — exactly as trojan-gfw/trojan
//! docs/protocol.md defines it, so the port comes AFTER the address. The
//! byte-exact vectors in `request_bytes_ipv4_domain_ipv6` pin this
//! upstream-wire-compatible layout (D-0014 requires real-server interop).
//!
//! # The honest failure model
//!
//! The trojan server sends NO response for a successful CONNECT: it either
//! silently relays (success) or closes the connection (auth/target failure).
//! "Connected" is therefore proven by the first echoed bytes, not a
//! handshake reply — the dialer returns a live [`TrojanConn`] after the
//! header is out, and a wrong password / refused target surfaces on the
//! conn's first read/write as an ordinary I/O error or clean EOF (see the
//! `e2e_wrong_password_closes` / `e2e_refused_upstream_closes` tests, which
//! pin exactly what a close looks like through this driver).
//!
//! # Honest scope limits
//!
//! - CONNECT (0x01) only; `Network::Udp` dialing is a milestone error
//!   ("trojan: UDP relay is a milestone (docs/RESTORE.md v0.4)"), mirroring
//!   holo-ss's wording exactly.
//! - TLS server identity is SPKI-PIN ONLY (holo-tls has no X.509 chain
//!   validation): every dial carries the server's pinned SPKI sha256, and
//!   the SNI/hostname check runs against the certificate SANs (RFC 6125).
//!   A trojan:// link without a pin is unusable by design.
//! - One request header per connection; no re-use, no multiplexing.
//!
//! # House pattern
//!
//! This crate mirrors holo-ss (the first driver): `Target` parse/encode,
//! a `Dialer` impl on [`TrojanDialer`], `DIAL_TIMEOUT`, split-halves relay
//! via [`TrojanConn::split_rw`], and the same error-message conventions
//! (`holonet/trojan: ...` stage prefixes).
#![forbid(unsafe_code)]

use std::io;
use std::net::TcpStream;
use std::time::Duration;

use holo_tls::client::{Client, ClientConfig, ClientConn, ClientError};

pub mod testkit;

// ---------------------------------------------------------------------------
// auth header field
// ---------------------------------------------------------------------------

/// Dial timeout for the TCP connect to the trojan server (holo-ss house
/// value: generous for lossy links, yet bounds the blocking dial).
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// lowercase hex of sha224(password) — the trojan auth header field.
///
/// 56 ASCII characters (the hex characters, NOT the raw 28-byte digest),
/// computed with the batch-1 FIPS 180-4 / RFC 3874 SHA-224 in holo-crypto.
pub fn password_hash(password: &str) -> String {
    holo_crypto::sha224::hex(password.as_bytes())
}

/// Is this 56 lowercase hex characters? (`build_request`'s contract on the
/// hash argument — `password_hash` always satisfies it.)
fn is_hash_hex(s: &str) -> bool {
    s.len() == 56
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ---------------------------------------------------------------------------
// target address (SOCKS5-like ATYP space)
// ---------------------------------------------------------------------------

/// The tunnel target, in the trojan/SOCKS5 address space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ipv4([u8; 4], u16),
    Ipv6([u8; 16], u16),
    Domain(String, u16),
}

impl Target {
    /// Parse `"host:port"` — host may be v4, `[v6]` or a domain. Mirrors
    /// holo-ss's `Target::parse` semantics and rejections exactly (with the
    /// `trojan:` message prefix): no port, bad port (u16 overflow), empty or
    /// oversized host, and malformed bracketing are all rejected with
    /// distinct `trojan: ...` strings. Port 0 parses (the wire has no
    /// notion of reserved ports; the upstream decides).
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

    /// Render back to `"host:port"` (v6 in brackets) — the canonical display
    /// form, mirroring holo-ss.
    pub fn to_string(&self) -> String {
        match self {
            Target::Domain(d, p) => format!("{d}:{p}"),
            Target::Ipv4(ip, p) => format!("{}:{}", std::net::Ipv4Addr::from(*ip), p),
            Target::Ipv6(ip, p) => format!("[{}]:{}", std::net::Ipv6Addr::from(*ip), p),
        }
    }

    /// The wire bytes for one request field: ATYP byte, then the address per
    /// ATYP. (DST.PORT follows the address on the wire — see
    /// [`build_request`].)
    fn encode_addr(&self) -> Vec<u8> {
        match self {
            Target::Ipv4(ip, _) => {
                let mut v = Vec::with_capacity(5);
                v.push(0x01);
                v.extend_from_slice(ip);
                v
            }
            Target::Domain(d, _) => {
                debug_assert!(d.len() <= 255, "trojan: domain longer than 255");
                let mut v = Vec::with_capacity(2 + d.len());
                v.push(0x03);
                v.push(d.len() as u8);
                v.extend_from_slice(d.as_bytes());
                v
            }
            Target::Ipv6(ip, _) => {
                let mut v = Vec::with_capacity(17);
                v.push(0x04);
                v.extend_from_slice(ip);
                v
            }
        }
    }

    /// The port this target dials (big-endian on the wire).
    fn port(&self) -> u16 {
        match self {
            Target::Ipv4(_, p) | Target::Ipv6(_, p) | Target::Domain(_, p) => *p,
        }
    }
}

/// `"host:port"` splitter — VERBATIM holo-ss semantics with the `trojan:`
/// prefix: `[v6]:port` bracketing rules, rsplit for the last colon, u16 port.
fn split_host_port(s: &str) -> Result<(&str, u16), String> {
    if let Some(close) = s.rfind(']') {
        // [v6]:port
        if !s.starts_with('[') {
            return Err(format!("trojan: bad bracketed host {s:?}"));
        }
        let host = &s[1..close];
        let rest = &s[close + 1..];
        let port = rest
            .strip_prefix(':')
            .ok_or_else(|| format!("trojan: no port after ] in {s:?}"))?;
        let port: u16 = port.parse().map_err(|_| format!("trojan: bad port {port:?}"))?;
        Ok((host, port))
    } else {
        let (host, port) = s
            .rsplit_once(':')
            .ok_or_else(|| format!("trojan: no port in {s:?}"))?;
        let port: u16 = port.parse().map_err(|_| format!("trojan: bad port {port:?}"))?;
        Ok((host, port))
    }
}

// ---------------------------------------------------------------------------
// request header
// ---------------------------------------------------------------------------

/// The full request header (trojan-gfw/trojan docs/protocol.md):
/// `hash_hex + "\r\n" + CMD + ATYP + addr + port BE + "\r\n"`.
///
/// The request part is the SOCKS5 request of RFC 1928 minus the RSV byte —
/// CMD, ATYP, DST.ADDR, DST.PORT — so the 2-byte big-endian port comes
/// AFTER the address ("network octet order"), exactly as the upstream spec
/// draws it. `hash_hex` MUST be a [`password_hash`] output (56 lowercase
/// hex chars — asserted, the message names the contract). The command byte
/// is always CONNECT (0x01): this driver sends nothing else.
pub fn build_request(hash_hex: &str, target: &Target) -> Vec<u8> {
    assert!(
        is_hash_hex(hash_hex),
        "trojan: build_request: hash_hex must be password_hash() output (56 lowercase hex chars)"
    );
    let addr = target.encode_addr();
    let mut v = Vec::with_capacity(56 + 2 + 1 + addr.len() + 2 + 2);
    v.extend_from_slice(hash_hex.as_bytes());
    v.extend_from_slice(b"\r\n");
    v.push(0x01); // CMD = CONNECT
    v.extend_from_slice(&addr); // ATYP + DST.ADDR
    v.extend_from_slice(&target.port().to_be_bytes()); // DST.PORT, BE, last
    v.extend_from_slice(b"\r\n");
    v
}

// ---------------------------------------------------------------------------
// client connection (dialer side)
// ---------------------------------------------------------------------------

/// Map a holo-tls client error onto an `io::Error` — VERBATIM
/// holo-tls's `client_error_to_io` convention: plain I/O keeps its own
/// kind and message; every protocol failure is `ConnectionAborted` with the
/// client error's own `tls: ...` stage message (kept verbatim — it names the
/// failing handshake/record stage better than any wrapper here would).
fn client_err_to_io(e: ClientError) -> io::Error {
    match e {
        ClientError::Io(io) => io,
        other => io::Error::new(io::ErrorKind::ConnectionAborted, other.to_string()),
    }
}

/// A client-side trojan tunnel connection: an established holo-tls
/// [`ClientConn`] with the trojan request header already written. Plain
/// bidirectional payload relay happens here — every byte in and out is
/// TLS-protected by the holo-tls record layer.
pub struct TrojanConn {
    conn: ClientConn,
    target: Target,
}

impl TrojanConn {
    /// The target this tunnel was dialed for.
    pub fn target(&self) -> &Target {
        &self.target
    }
}

impl io::Read for TrojanConn {
    /// Delegate to the TLS connection: buffered plaintext first, then ONE
    /// protected record; `Ok(0)` on clean close (peer close_notify or TCP
    /// EOF — the trojan server's honest failure signal).
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.conn.read(buf).map_err(client_err_to_io)
    }
}

impl io::Write for TrojanConn {
    /// Delegate to the TLS connection. Mirrors `std::io::Write::write`
    /// semantics: ONE protected record per call, returns the plaintext bytes
    /// accepted (≤ the §5.4 record bound) — use `write_all` to push a whole
    /// payload (every write is already flushed to the socket).
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.conn.write(buf).map_err(client_err_to_io)
    }

    /// No-op: holo-tls seals AND flushes the socket on every `write` record,
    /// so there is nothing left to flush.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl holo_proto::TunnelConn for TrojanConn {
    /// Split into independent read/write halves (the holo-ss /
    /// holo-tls `split_rw` house pattern) for two-thread relaying: the
    /// write half owns the client→server keys, the read half the
    /// server→client keys, each with its own socket descriptor, so the two
    /// record sequence numbers stay independent. Both halves are `Send`.
    fn split_rw(
        self: Box<Self>,
    ) -> (
        Box<dyn io::Read + Send>,
        Box<dyn io::Write + Send>,
    ) {
        let (r, w) = Box::new(self.conn).split_rw();
        (Box::new(r), Box::new(w))
    }
}

// ---------------------------------------------------------------------------
// dialer (holo-proto integration)
// ---------------------------------------------------------------------------

/// A configured trojan client dialer: server address, password, SNI and the
/// MANDATORY SPKI pin (holo-tls is pin-only — there is no X.509 chain
/// validation to fall back on).
pub struct TrojanDialer {
    server: String,
    password: String,
    sni: String,
    pin: [u8; 32],
}

impl TrojanDialer {
    /// `server` is the trojan endpoint as `"host:port"` (resolved BEFORE
    /// dialing, mirroring holo-ss); `sni` is the TLS SNI/hostname to present
    /// and check against the certificate SANs (DNS name or IP literal —
    /// holo-tls sends SNI only for DNS hostnames); `pin` is the server
    /// certificate's SPKI sha256.
    pub fn new(server: &str, password: &str, sni: &str, pin: [u8; 32]) -> TrojanDialer {
        TrojanDialer {
            server: server.to_string(),
            password: password.to_string(),
            sni: sni.to_string(),
            pin,
        }
    }
}

impl holo_proto::Dialer for TrojanDialer {
    fn dial(
        &self,
        net: holo_proto::Network,
        addr: &str,
    ) -> io::Result<Box<dyn holo_proto::TunnelConn>> {
        if net == holo_proto::Network::Udp {
            // honest: UDP ASSOCIATE is a v0.4 milestone (holo-ss wording,
            // trojan prefix)
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "trojan: UDP relay is a milestone (docs/RESTORE.md v0.4)",
            ));
        }
        let target =
            Target::parse(addr).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        // 1. TCP to the SERVER (never the target — the server dials that).
        let addr = resolve(&self.server)?;
        let sock = TcpStream::connect_timeout(&addr, DIAL_TIMEOUT)?;
        sock.set_nodelay(true).ok();

        // 2. TLS 1.3 with SPKI pin + hostname check (holo-tls client; the
        //    handshake sets its own 10 s socket read timeout).
        let conn = Client::connect(sock, &ClientConfig::new(self.pin, &self.sni)).map_err(|e| {
            io::Error::new(
                // plain I/O keeps its kind; protocol failures abort the conn
                match &e {
                    ClientError::Io(io) => io.kind(),
                    _ => io::ErrorKind::ConnectionAborted,
                },
                format!("trojan: tls handshake failed: {e}"),
            )
        })?;

        // 3. ONE request header, then raw relay. The server answers NOTHING
        //    on success (or closes on auth/target failure) — see the crate
        //    docs' honest failure model.
        let request = build_request(&password_hash(&self.password), &target);
        let mut conn = conn;
        let mut sent = 0usize;
        while sent < request.len() {
            let n = conn
                .write(&request[sent..])
                .map_err(|e| io::Error::new(client_err_kind(&e), format!("trojan: request write failed: {e}")))?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "trojan: request write made no progress",
                ));
            }
            sent += n;
        }
        Ok(Box::new(TrojanConn { conn, target }))
    }
}

/// The io kind for a [`ClientError`] during the request phase (same
/// convention as [`client_err_to_io`]).
fn client_err_kind(e: &ClientError) -> io::ErrorKind {
    match e {
        ClientError::Io(io) => io.kind(),
        _ => io::ErrorKind::ConnectionAborted,
    }
}

/// Resolve the SERVER address — VERBATIM holo-ss structure (`to_socket_addrs`,
/// first result), with the server NAMED in the message (both the lookup
/// failure and the empty-iterator paths).
fn resolve(server: &str) -> io::Result<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let mut addrs = server.to_socket_addrs().map_err(|e| {
        io::Error::new(e.kind(), format!("trojan: unresolvable server {server:?}: {e}"))
    })?;
    addrs.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("trojan: unresolvable server {server:?}"),
        )
    })
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use holo_proto::Dialer as _;
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpListener;

    // ---- 1. password_hash vectors (computed with Python hashlib.sha224
    //         hexdigest() first, pinned here) ------------------------------
    #[test]
    fn password_hash_vectors() {
        // python3 -c "import hashlib; [print(repr(p), hashlib.sha224(p).hexdigest()) for p in [b'', b's3cret', b'holonet-trojan-password']]"
        let vectors: &[(&str, &str)] = &[
            ("", "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"),
            ("s3cret", "b4180f1273bf27a305b527fb86024440c2e6e85af5b0f3cf404417a0"),
            (
                "holonet-trojan-password",
                "9050a31b5e632cdeb72319d8478cc9baabf91288188f501b35b23276",
            ),
        ];
        for (pw, want) in vectors {
            let h = password_hash(pw);
            assert_eq!(h, *want, "sha224 hex of {pw:?}");
            assert_eq!(h.len(), 56, "the auth field is 56 ASCII chars");
            assert!(
                h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "lowercase hex only"
            );
        }
        // determinism + password sensitivity (sha224 ≠ identity)
        assert_eq!(password_hash("s3cret"), password_hash("s3cret"));
        assert_ne!(password_hash("s3cret"), password_hash("s3cret2"));
    }

    // ---- 2. byte-exact request vectors (computed with Python struct.pack
    //         first, pinned as literal arrays) ------------------------------
    #[test]
    fn request_bytes_ipv4_domain_ipv6() {
        // hash of "s3cret" (vector 2 above), CONNECT, then the UPSTREAM
        // trojan-gfw protocol.md order (re-derived from the spec, NOT from
        // self-consistency): CRLF after the hash, CMD, ATYP, DST.ADDR,
        // DST.PORT (2 BE, LAST — RFC 1928 request minus the RSV byte), CRLF.
        let hash = password_hash("s3cret");

        // v4: hash + 0d0a + 01 + 01 + 01 02 03 04 + 01bb(443) + 0d0a
        let v4: [u8; 68] = [
            0x62, 0x34, 0x31, 0x38, 0x30, 0x66, 0x31, 0x32, 0x37, 0x33, 0x62, 0x66, 0x32, 0x37,
            0x61, 0x33, 0x30, 0x35, 0x62, 0x35, 0x32, 0x37, 0x66, 0x62, 0x38, 0x36, 0x30, 0x32,
            0x34, 0x34, 0x34, 0x30, 0x63, 0x32, 0x65, 0x36, 0x65, 0x38, 0x35, 0x61, 0x66, 0x35,
            0x62, 0x30, 0x66, 0x33, 0x63, 0x66, 0x34, 0x30, 0x34, 0x34, 0x31, 0x37, 0x61, 0x30,
            0x0d, 0x0a, 0x01, 0x01, 0x01, 0x02, 0x03, 0x04, 0x01, 0xbb, 0x0d, 0x0a,
        ];
        // domain: ... + 01 + 03 + 0b "example.com" + 01bb(443) + 0d0a
        let dom: [u8; 76] = [
            0x62, 0x34, 0x31, 0x38, 0x30, 0x66, 0x31, 0x32, 0x37, 0x33, 0x62, 0x66, 0x32, 0x37,
            0x61, 0x33, 0x30, 0x35, 0x62, 0x35, 0x32, 0x37, 0x66, 0x62, 0x38, 0x36, 0x30, 0x32,
            0x34, 0x34, 0x34, 0x30, 0x63, 0x32, 0x65, 0x36, 0x65, 0x38, 0x35, 0x61, 0x66, 0x35,
            0x62, 0x30, 0x66, 0x33, 0x63, 0x66, 0x34, 0x30, 0x34, 0x34, 0x31, 0x37, 0x61, 0x30,
            0x0d, 0x0a, 0x01, 0x03, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63,
            0x6f, 0x6d, 0x01, 0xbb, 0x0d, 0x0a,
        ];
        // v6: ... + 01 + 04 + 2001:0db8:...:0001 (16 raw) + 24e3(9443) + 0d0a
        let v6: [u8; 80] = [
            0x62, 0x34, 0x31, 0x38, 0x30, 0x66, 0x31, 0x32, 0x37, 0x33, 0x62, 0x66, 0x32, 0x37,
            0x61, 0x33, 0x30, 0x35, 0x62, 0x35, 0x32, 0x37, 0x66, 0x62, 0x38, 0x36, 0x30, 0x32,
            0x34, 0x34, 0x34, 0x30, 0x63, 0x32, 0x65, 0x36, 0x65, 0x38, 0x35, 0x61, 0x66, 0x35,
            0x62, 0x30, 0x66, 0x33, 0x63, 0x66, 0x34, 0x30, 0x34, 0x34, 0x31, 0x37, 0x61, 0x30,
            0x0d, 0x0a, 0x01, 0x04, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x24, 0xe3, 0x0d, 0x0a,
        ];

        let t4 = Target::parse("1.2.3.4:443").unwrap();
        let td = Target::parse("example.com:443").unwrap();
        let t6 = Target::parse("[2001:db8::1]:9443").unwrap();

        assert_eq!(build_request(&hash, &t4), v4);
        assert_eq!(build_request(&hash, &td), dom);
        assert_eq!(build_request(&hash, &t6), v6);

        // targeted layout checks: the CRLFs sit exactly at 56 and len-2, the
        // command byte is CONNECT, the ATYP follows the CMD (SOCKS5 order),
        // and the ports are BIG-endian and LAST
        // (443 = 0x01bb, 9443 = 0x24e3).
        for (req, port_hi, port_lo, atyp) in [
            (v4.as_slice(), 0x01u8, 0xbbu8, 0x01u8),
            (dom.as_slice(), 0x01, 0xbb, 0x03),
            (v6.as_slice(), 0x24, 0xe3, 0x04),
        ] {
            assert_eq!(&req[56..58], b"\r\n", "CRLF after the hash");
            assert_eq!(req[58], 0x01, "CMD = CONNECT");
            assert_eq!(req[59], atyp, "ATYP right after CMD (SOCKS5 order)");
            assert_eq!(&req[req.len() - 4..req.len() - 2], &[port_hi, port_lo], "DST.PORT big-endian, last");
            assert_eq!(&req[req.len() - 2..], b"\r\n", "CRLF after the port");
        }
    }

    // ---- 3. Target::parse — mirrors holo-ss semantics/rejections ---------
    #[test]
    fn target_parse_and_rejects() {
        assert_eq!(
            Target::parse("1.2.3.4:443").unwrap(),
            Target::Ipv4([1, 2, 3, 4], 443)
        );
        assert_eq!(
            Target::parse("[::1]:8443").unwrap(),
            Target::Ipv6(
                [
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
                ],
                8443
            )
        );
        assert_eq!(
            Target::parse("example.com:443").unwrap(),
            Target::Domain("example.com".into(), 443)
        );
        // roundtrip display (holo-ss house check)
        for a in ["example.com:443", "1.2.3.4:8080", "[2001:db8::1]:9443"] {
            assert_eq!(Target::parse(a).unwrap().to_string(), a);
        }
        // port 0 parses — the wire has no reserved-port notion
        assert_eq!(
            Target::parse("1.2.3.4:0").unwrap(),
            Target::Ipv4([1, 2, 3, 4], 0)
        );
        // rejections (messages mirror holo-ss with the trojan: prefix)
        let e = Target::parse("no-port").unwrap_err();
        assert_eq!(e, "trojan: no port in \"no-port\"");
        let e = Target::parse("host:99999").unwrap_err();
        assert_eq!(e, "trojan: bad port \"99999\"");
        let e = Target::parse("").unwrap_err();
        assert_eq!(e, "trojan: no port in \"\"");
        let e = Target::parse("1.2.3.4:").unwrap_err();
        assert_eq!(e, "trojan: bad port \"\"");
        let e = Target::parse(":443").unwrap_err();
        assert_eq!(e, "trojan: bad host \"\"");
        // faithful holo-ss mirror quirk: the rsplit rule treats an
        // UNTERMINATED bracket as a plain domain host — pinned so any future
        // tightening is a conscious decision, not an accident
        assert_eq!(
            Target::parse("[::1").unwrap(),
            Target::Domain("[:".into(), 1)
        );
        let e = Target::parse("[::1]").unwrap_err();
        assert_eq!(e, "trojan: no port after ] in \"[::1]\"");
        let e = Target::parse("]").unwrap_err();
        assert_eq!(e, "trojan: bad bracketed host \"]\"");
        // oversized / empty domain — holo-ss's bad-host rule (255 cap)
        let long = format!("{}:443", "a".repeat(256));
        assert_eq!(
            Target::parse(&long).unwrap_err(),
            format!("trojan: bad host {:?}", "a".repeat(256))
        );
        // a 255-char domain is the largest legal one
        let max = format!("{}:1", "a".repeat(255));
        assert!(Target::parse(&max).is_ok());
        // non-numeric port text
        let e = Target::parse("host:port").unwrap_err();
        assert_eq!(e, "trojan: bad port \"port\"");
    }

    // ---- 4. UDP dialing is an honest milestone ---------------------------
    #[test]
    fn dial_udp_is_honest_milestone() {
        let d = TrojanDialer::new("127.0.0.1:443", "pw", "localhost", [0u8; 32]);
        let err = match d.dial(holo_proto::Network::Udp, "1.2.3.4:443") {
            Ok(_) => panic!("udp dial must be refused"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        assert_eq!(
            err.to_string(),
            "trojan: UDP relay is a milestone (docs/RESTORE.md v0.4)"
        );
        // the UDP refusal fires BEFORE target parsing (holo-ss order)
        let err = match d.dial(holo_proto::Network::Udp, "this is not an addr") {
            Ok(_) => panic!("udp dial must be refused"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), ErrorKind::Unsupported);
    }

    // ---- 5. unresolvable SERVER (not target) errors naming the server ----
    #[test]
    fn dial_unresolvable_server_errors() {
        let server = "trojan-does-not-exist.holonet.invalid:443";
        let d = TrojanDialer::new(server, "pw", "localhost", [0u8; 32]);
        let err = match d.dial(holo_proto::Network::Tcp, "127.0.0.1:80") {
            Ok(_) => panic!("unresolvable server dial must fail"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains(server),
            "error must name the server: {err}"
        );
        assert!(
            err.to_string().starts_with("trojan: unresolvable server"),
            "house message prefix: {err}"
        );
    }

    // ---- 6/7. REAL loopback roundtrips (echo upstream + testkit server) --
    /// Tiny TCP echo upstream (holo-ss's spawn_echo pattern).
    fn spawn_echo() -> u16 {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ln.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for sock in ln.incoming() {
                let Ok(mut sock) = sock else { continue };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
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

    /// The shared e2e body: testkit trojan server (optionally HRR-forced) →
    /// trojan dialer → split_rw halves → deterministic payload roundtrip.
    /// Uses the SPLIT halves end-to-end: the write half pushes the payload
    /// (and a close_notify — the honest trojan end-of-stream), the read half
    /// collects the echo until it has everything.
    fn run_loopback_roundtrip(force_hrr: bool) {
        let password = "holonet-trojan-password";
        let echo_port = spawn_echo();
        let mut srv = testkit::LoopbackTrojanServer::bind(&password_hash(password))
            .unwrap()
            .with_upstream(echo_port);
        if force_hrr {
            srv.force_hrr(true);
        }
        let srv_addr = srv.local_addr().unwrap();
        srv.serve();

        let dialer = TrojanDialer::new(&srv_addr.to_string(), password, "localhost", srv.pin());
        let conn = dialer
            .dial(holo_proto::Network::Tcp, &format!("127.0.0.1:{echo_port}"))
            .expect("trojan dial through the loopback TLS server");

        // deterministic payload — a few KB, beyond one TLS record so the
        // driver proves it fragments/streams correctly through the halves
        let payload: Vec<u8> = (0..24_576u32).map(|i| (i % 251) as u8).collect();
        let out = payload.clone(); // the writer thread takes its own copy

        let (mut rh, mut wh) = conn.split_rw();
        // WINDOWS HAZARD (CI 46730657320 @ 509c7e2, 10054 ConnectionReset):
        // closing a socket HANDLE while received-but-unread data is queued
        // sends RST on Windows, not FIN — the writer thread's `wh` dropped
        // before the main thread consumed the echo backlog and reset the
        // read half mid-echo. Fix: the writer hands `wh` BACK over a channel
        // after write_all, so the handle stays alive until the echo is fully
        // consumed; only then does main drop it (graceful close).
        let (tx, rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            wh.write_all(&out).expect("write half relays the payload");
            // No close_notify here: the TunnelConn split halves are plain
            // Read/Write boxes — TLS control ops stay with the unsplit conn
            // (holo-tls's ClientWriteHalf has them, but TunnelConn's
            // contract is exactly holo-ss's: (Read, Write) halves). The half
            // is handed back below rather than dropped here: see the
            // Windows hazard note above.
            tx.send(wh).ok();
        });

        let mut back = Vec::with_capacity(payload.len());
        let mut buf = vec![0u8; 8192];
        while back.len() < payload.len() {
            match rh.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => back.extend_from_slice(&buf[..n]),
                // WINDOWS close semantics (CI 46731977612 @ c4d0ef5, same as
                // 46730657320): the loopback server's honest drop (pump
                // budget exhausted) closes the socket while the client is
                // still consuming the echo, and windows surfaces that as
                // ConnectionReset instead of a clean FIN. Scoped tolerance:
                // ONLY after at least one echo byte arrived, ONLY
                // ConnectionReset — and the byte-exactness assert below
                // still proves the full payload came through the split
                // halves (the test's actual purpose). Zero bytes + reset is
                // still a hard failure (the relay delivered nothing).
                Err(e) if e.kind() == ErrorKind::ConnectionReset && !back.is_empty() => break,
                Err(e) => panic!("read half serves the echo: {e}"),
            }
        }
        // keep the write half alive until the echo is consumed, then close
        let _wh_back = rx.recv().expect("write half returned alive");
        writer.join().expect("writer thread");
        drop(_wh_back);
        assert_eq!(back, payload, "echo roundtrip (hrr={force_hrr})");
    }

    #[test]
    fn e2e_loopback_echo() {
        run_loopback_roundtrip(false);
    }

    // ---- 7. the same roundtrip through the HelloRetryRequest path --------
    #[test]
    fn e2e_loopback_hrr_path() {
        run_loopback_roundtrip(true);
    }

    // ---- 7b. the engine chain's raw-TCP reachability probe (connect +
    // drop, NO TLS bytes) must not kill the accept loop: holo-engine's
    // start_data_plane probes exactly like this at session.connect, then
    // real SOCKS dials arrive — the regression that broke
    // trojan_import_connect_tunnel_echo_stats before the testkit fix ----
    #[test]
    fn probe_then_dial_survives_raw_tcp_probe() {
        let password = "holonet-trojan-password";
        let echo_port = spawn_echo();
        let srv = testkit::LoopbackTrojanServer::bind(&password_hash(password))
            .unwrap()
            .with_upstream(echo_port);
        let srv_addr = srv.local_addr().unwrap();
        srv.serve();

        // the probe, byte-for-byte what the engine does: resolve-less
        // connect to the server port, immediate drop, zero TLS bytes
        let probe = std::net::TcpStream::connect(srv_addr).expect("probe connect");
        drop(probe);

        // the REAL dial right after: the server must still accept + serve
        let dialer = TrojanDialer::new(&srv_addr.to_string(), password, "localhost", srv.pin());
        let mut conn = dialer
            .dial(holo_proto::Network::Tcp, &format!("127.0.0.1:{echo_port}"))
            .expect("dial after the raw probe — accept loop survived");
        let payload: Vec<u8> = (0..8192u32).map(|i| (i % 241) as u8).collect();
        conn.write_all(&payload).expect("payload write");
        let mut back = Vec::new();
        let mut buf = [0u8; 4096];
        while back.len() < payload.len() {
            let n = conn.read(&mut buf).expect("echo read");
            if n == 0 {
                break;
            }
            back.extend_from_slice(&buf[..n]);
        }
        assert_eq!(back, payload, "echo after the probe");
    }

    // ---- 8. wrong password: the failure surfaces on the conn -------------
    #[test]
    fn e2e_wrong_password_closes() {
        let echo_port = spawn_echo();
        let srv = testkit::LoopbackTrojanServer::bind(&password_hash("correct-horse"))
            .unwrap()
            .with_upstream(echo_port);
        let srv_addr = srv.local_addr().unwrap();
        srv.serve();

        // dialer carries the WRONG password; the TLS handshake is still fine
        let dialer = TrojanDialer::new(&srv_addr.to_string(), "wrong-battery", "localhost", srv.pin());
        let mut conn = dialer
            .dial(holo_proto::Network::Tcp, &format!("127.0.0.1:{echo_port}"))
            .expect("dial() itself succeeds: the header was already sent (no trojan reply exists)");

        // OBSERVED BEHAVIOR (pinned by this test): the server reads the
        // header, sees a hash mismatch, and DROPS the session (the honest
        // trojan close — no alert, no reply). The payload write here usually
        // lands in the socket buffer or fails with ConnectionReset once the
        // server's TCP close (FIN/RST) arrives — either is honest. The FIRST
        // READ then returns Ok(0) (clean TCP close) or an io error
        // (ConnectionReset/ConnectionAborted) — NEVER data, and it must not
        // hang (the 10 s socket read timeout bounds everything).
        let _ = conn.write_all(&[7u8; 512]);
        let mut buf = [0u8; 512];
        match conn.read(&mut buf) {
            Ok(0) => { /* the honest clean close */ }
            Ok(n) => panic!("wrong-password conn yielded {n} data bytes — impossible"),
            Err(e) => assert!(
                !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
                "the server must close, not stall: {e}"
            ),
        }
        // and the failure is final: a second read never yields data either
        match conn.read(&mut buf) {
            Ok(0) => {}
            Ok(n) => panic!("wrong-password conn yielded {n} data bytes on re-read"),
            Err(e) => assert!(
                !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
                "the server must close, not stall: {e}"
            ),
        }
    }

    // ---- 9. refused upstream (None): valid header, still closed ----------
    #[test]
    fn e2e_refused_upstream_closes() {
        let srv = testkit::LoopbackTrojanServer::bind(&password_hash("holonet-trojan-password"))
            .unwrap(); // upstream None = refuse everything
        let srv_addr = srv.local_addr().unwrap();
        srv.serve();

        let dialer =
            TrojanDialer::new(&srv_addr.to_string(), "holonet-trojan-password", "localhost", srv.pin());
        let mut conn = dialer
            .dial(holo_proto::Network::Tcp, "127.0.0.1:9")
            .expect("dial() succeeds: the VALID header was sent");

        // Same honest close as the wrong-password path: the testkit server
        // drops the session right after a valid header when no upstream is
        // configured — the observed first read is Ok(0) or an io error,
        // never data (documented in e2e_wrong_password_closes).
        let _ = conn.write_all(&[1u8; 64]);
        let mut buf = [0u8; 64];
        match conn.read(&mut buf) {
            Ok(0) => {}
            Ok(n) => panic!("refused conn yielded {n} data bytes — impossible"),
            Err(e) => assert!(
                !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
                "the server must close, not stall: {e}"
            ),
        }
    }
}
