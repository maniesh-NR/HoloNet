//! Loopback trojan TEST server — shipped test infrastructure (precedent:
//! holo-tls `server.rs` is shipped test infra too).
//!
//! **TEST-ONLY material**; the server relay here is a minimal honest
//! reference peer for driver tests, NOT a production trojan server: no
//! anti-probing, no rate limiting, no UDP ASSOCIATE, no fallback-HTTPS
//! disguise, single-threaded accept loop, and it refuses everything when no
//! upstream is configured.
//!
//! What it DOES honor — the honest trojan contract the driver tests pin:
//!
//! - TLS first (the holo-tls loopback server does the full TLS 1.3
//!   handshake with the fixture certificate; `force_hrr` exercises the
//!   HelloRetryRequest path end to end);
//! - ONE request header read incrementally (a record may carry a partial
//!   header, several headers' worth of bytes, or header + appended payload);
//! - on ANY mismatch (bad hash, wrong command, malformed shape) it stops
//!   reading and DROPS the session — the honest trojan failure mode is a
//!   close, never a reply;
//! - on a valid CONNECT it dials the configured upstream and relays;
//!   a client close_notify half-closes the upstream write side;
//! - with NO upstream configured it closes even after a VALID header (the
//!   `e2e_refused_upstream_closes` honest-failure path).
//!
//! Layout note: this peer parses the same header layout the driver writes —
//! the upstream trojan-gfw protocol.md order: 56 hex + CRLF + CMD + ATYP +
//! addr + DST.PORT (2 BE, LAST; the RFC 1928 request minus the RSV byte).
//! See the crate docs' byte-order note.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

use holo_tls::server::{loopback_cert_der, AppItem, LoopbackServer, ServerEchoSession};

/// A loopback trojan server wrapping the holo-tls TLS loopback server.
/// Bind it, (optionally) configure the upstream port, (optionally) force the
/// HRR path, then `serve()` — every connection is accepted, TLS-handshaken,
/// header-parsed, verified against `valid_hash`, and relayed.
pub struct LoopbackTrojanServer {
    /// The TLS layer. `Arc` so the accept-loop thread can own it after
    /// `serve()` returns (the struct itself stays with the test); flags are
    /// configured before `serve()` via `Arc::get_mut`.
    inner: std::sync::Arc<LoopbackServer>,
    /// The ONLY accepted auth field (56 lowercase hex chars) — a byte-exact
    /// comparison against the header's first 56 bytes.
    valid_hash: String,
    /// Upstream TCP port for valid CONNECTs. `None` = refuse everything
    /// (close after the header) — the honest refusal path.
    upstream_port: Option<u16>,
}

impl LoopbackTrojanServer {
    /// Bind on 127.0.0.1:0 (OS-assigned port) with NO upstream: every valid
    /// header is still refused (close after the header). `valid_hash_hex`
    /// must be a [`crate::password_hash`] output (56 lowercase hex chars) —
    /// the server compares header bytes exactly.
    pub fn bind(valid_hash_hex: &str) -> io::Result<Self> {
        Ok(LoopbackTrojanServer {
            inner: std::sync::Arc::new(LoopbackServer::bind()?),
            valid_hash: valid_hash_hex.to_string(),
            upstream_port: None,
        })
    }

    /// Builder style: relay valid CONNECTs to a TCP upstream on 127.0.0.1.
    pub fn with_upstream(self, port: u16) -> Self {
        LoopbackTrojanServer {
            upstream_port: Some(port),
            ..self
        }
    }

    /// The OS-assigned bind address (for `TrojanDialer::new`).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// The fixture certificate's SPKI sha256 pin — hand this to
    /// `TrojanDialer::new`. Unwrap is fine here: the fixture is a shipped
    /// constant that holo-tls's own tests parse successfully.
    pub fn pin(&self) -> [u8; 32] {
        holo_tls::spki::spki_pin_sha256(loopback_cert_der())
            .expect("loopback fixture SPKI pin parses")
    }

    /// The pin as lowercase hex — the form a `trojan://` link would carry.
    pub fn pin_hex(&self) -> String {
        holo_crypto::to_hex(&self.pin())
    }

    /// Force the TLS HelloRetryRequest path (§4.1.4) — delegate to the
    /// holo-tls loopback server flag. Must be called BEFORE `serve()`; after
    /// the accept thread owns the Arc this panics (loud test-infra misuse
    /// instead of a silently ignored flag).
    pub fn force_hrr(&mut self, on: bool) -> &mut Self {
        std::sync::Arc::get_mut(&mut self.inner)
            .expect("force_hrr must be called before serve()")
            .force_hrr = on;
        self
    }

    /// Spawn the accept loop on a background thread. Each accepted conn:
    /// TLS accept (`LoopbackServer::serve_one`), then the header/relay
    /// protocol below. A TLS-handshake error — in particular the engine
    /// chain's raw-TCP reachability probe, which connects and drops WITHOUT
    /// any TLS bytes — must NOT end the accept loop: the loop keeps
    /// accepting (per-conn failures never panic; the failed handshake's
    /// session is dropped and the next connection is served). Regression:
    /// `probe_then_dial_survives_raw_tcp_probe`.
    pub fn serve(&self) {
        let inner = self.inner.clone();
        let valid_hash = self.valid_hash.clone();
        let upstream_port = self.upstream_port;
        std::thread::spawn(move || loop {
            match inner.serve_one() {
                Ok(sess) => {
                    let vh = valid_hash.clone();
                    std::thread::spawn(move || handle_conn(sess, &vh, upstream_port));
                }
                // Failed TLS handshake (EOF mid-flight from a raw probe or a
                // hostile peer): abandon THIS connection and keep accepting —
                // the honest trojan server behavior the engine's probe
                // relies on. A dead LISTENER would spin here; the testkit
                // listener lives for the whole test, and tests drop the
                // server at the end anyway.
                Err(_) => continue,
            }
        });
    }
}

// ---------------------------------------------------------------------------
// per-connection protocol
// ---------------------------------------------------------------------------

/// Read app items until ONE full request header has accumulated, verify
/// auth, then relay. Any mismatch/malformation/TLS error → return (drop the
/// session — the honest trojan close: no reply, no alert, just a close).
fn handle_conn(mut sess: ServerEchoSession, valid_hash: &str, upstream_port: Option<u16>) {
    // 1. accumulate app bytes until a FULL request header is parsed.
    //    read_app opens one record per call; the incremental parser below
    //    never panics on partial input (NeedMore) and the 10 s socket read
    //    timeout set by serve_one bounds a silent peer.
    let mut buf: Vec<u8> = Vec::new();
    let header_len = loop {
        match sess.read_app() {
            Ok(AppItem::Data(d)) => {
                buf.extend_from_slice(&d);
                match parse_request_header(&buf) {
                    HeaderParse::NeedMore => continue,
                    HeaderParse::Bad => return, // malformed → close
                    HeaderParse::Complete(n) => break n,
                }
            }
            Ok(AppItem::CloseNotify) => return, // closed before any header
            Err(_) => return,                   // TLS/I/O trouble → close
        }
    };

    // 2. AUTH: hash (56 lowercase hex, byte-exact) and command (CONNECT
    //    0x01 only). Any mismatch → stop reading, drop the session.
    if &buf[..56] != valid_hash.as_bytes() {
        return; // wrong password — the honest close
    }
    if buf[58] != 0x01 {
        return; // CONNECT only (UDP ASSOCIATE is a milestone)
    }

    // 3. upstream: None refuses EVERYTHING even after a valid header.
    let mut upstream = match upstream_port {
        Some(p) => match TcpStream::connect(("127.0.0.1", p)) {
            Ok(s) => s,
            Err(_) => return,
        },
        None => return,
    };

    // 4. the trojan protocol allows payload APPENDED to the first packet —
    //    forward any bytes after the header before the relay starts.
    if header_len < buf.len() {
        if upstream.write_all(&buf[header_len..]).is_err() {
            return;
        }
    }

    // 5. relay — a SINGLE-threaded alternating pump (the honest-reference-
    //    peer limitation, stated plainly: `ServerEchoSession` has no split
    //    API — one record-layer state machine — and a production trojan
    //    server pumps both directions concurrently on split halves, which
    //    this peer cannot). One turn:
    //
    //      a. read ONE client record (read_app) and forward it upstream;
    //      b. drain the upstream's reply with a SHORT idle budget (the
    //         upstream socket has a 20 ms read timeout; the drain stops
    //         after 25 consecutive idle polls — 500 ms — and returns to (a),
    //         because a half-duplex upstream may legitimately wait for more
    //         client input before its next byte);
    //
    //    The relay ENDS when the upstream closes its side (Ok(0): by then
    //    everything it wrote has been relayed) or when the client stalls
    //    (read_app surfaces the 10 s socket timeout as an error). Either
    //    way the session is dropped — the honest close, never a hang.
    upstream.set_read_timeout(Some(Duration::from_millis(20))).ok();
    let mut buf = vec![0u8; 16 * 1024];
    let mut idle: u32 = 0;
    loop {
        match sess.read_app() {
            Ok(AppItem::Data(d)) => {
                if upstream.write_all(&d).is_err() {
                    return;
                }
            }
            Ok(AppItem::CloseNotify) => {
                // the client closed its write side: half-close the upstream
                // write side (the honest relay semantics), then drain
                // whatever the upstream still sends back
                let _ = upstream.shutdown(Shutdown::Write);
                loop {
                    match upstream.read(&mut buf) {
                        Ok(0) => return, // upstream done: everything relayed
                        Ok(n) => {
                            if sess.write_app(&buf[..n]).is_err() {
                                return;
                            }
                            idle = 0;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            idle += 1;
                            if idle > 25 {
                                return; // client half-closed, upstream idle — done
                            }
                        }
                        Err(_) => return,
                    }
                }
            }
            Err(_) => return, // client stalled (10 s timeout) / TLS trouble — close
        }
        // drain the upstream reply so far (bounded idle budget)
        idle = 0;
        loop {
            match upstream.read(&mut buf) {
                Ok(0) => return, // upstream closed its side — relay complete
                Ok(n) => {
                    if sess.write_app(&buf[..n]).is_err() {
                        return;
                    }
                    idle = 0;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    idle += 1;
                    if idle > 25 {
                        break; // upstream quiet — go back to the client side
                    }
                }
                Err(_) => return,
            }
        }
    }
}

/// Incremental request-header parser (structural only — the auth comparison
/// happens in [`handle_conn`]). Never panics on partial input.
enum HeaderParse {
    /// Need more app bytes before the shape can be judged.
    NeedMore,
    /// Malformed (bad CRLF placement, unknown ATYP, empty domain) — refuse.
    Bad,
    /// A full header occupies the first `usize` bytes of the buffer.
    Complete(usize),
}

/// Layout (trojan-gfw protocol.md — RFC 1928 request minus the RSV byte):
/// `hash(56) CRLF cmd(1) atyp(1) addr(var) port(2 BE, LAST) CRLF`.
fn parse_request_header(buf: &[u8]) -> HeaderParse {
    if buf.len() < 56 {
        return HeaderParse::NeedMore;
    }
    if buf.len() < 58 {
        return HeaderParse::NeedMore;
    }
    if &buf[56..58] != b"\r\n" {
        return HeaderParse::Bad;
    }
    if buf.len() < 60 {
        return HeaderParse::NeedMore; // need the ATYP at byte 59
    }
    let atyp = buf[59];
    let addr_field_len = match atyp {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            if buf.len() < 61 {
                return HeaderParse::NeedMore; // need the length byte at 60
            }
            let dlen = buf[60] as usize;
            if dlen == 0 {
                return HeaderParse::Bad; // empty domain — holo-ss rejects too
            }
            1 + dlen // the length byte is part of the address field
        }
        _ => return HeaderParse::Bad,
    };
    // ATYP + addr (from byte 60), then DST.PORT (2 BE), then CRLF
    let total = 60 + addr_field_len + 2 + 2;
    if buf.len() < total {
        return HeaderParse::NeedMore;
    }
    if &buf[total - 2..total] != b"\r\n" {
        return HeaderParse::Bad;
    }
    HeaderParse::Complete(total)
}
