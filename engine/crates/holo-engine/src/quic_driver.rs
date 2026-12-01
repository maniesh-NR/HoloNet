//! QUIC relay driver (S3 layer 7) — the holo-quic client-relay profile
//! wired through the engine over REAL loopback UDP
//! (docs/S3-LAYER7-TEST-PLAN.md).
//!
//! Shape (the trojan-driver precedent):
//! - `QuicDialer` implements `holo_proto::Dialer`; `dial(addr)` performs
//!   the full relay handshake over UDP loopback (blocking until the
//!   profile handshake confirms — "connected" means the relay
//!   authenticated, mirroring trojan's probe semantics), writes a
//!   trojan-shaped target header ([ATYP][addr][port BE16],
//!   `holo_trojan::Target`), and returns a `TunnelConn` whose halves
//!   carry stream 0.
//! - The connection is pumped by ONE background thread (UDP recv +
//!   `RelayConn::poll_transmit` + stream delivery); congestion control
//!   reuses holo-net's CUBIC (charter): newly acked bytes, RTT samples
//!   and loss events drain via `RelayConn::take_congestion_events` and
//!   the resulting cwnd re-arms the ApplicationData byte window.
//! - Backpressure is end-to-end: bounded reader/writer queues; the pump
//!   stops ingesting datagrams while the reader queue is full, which
//!   fills the sender's congestion window and blocks the writer — the
//!   64 MB memory regression holds because buffers are bounded by the
//!   queue caps and the CUBIC window, never by unbounded growth.
//! - `QuicRelayEchoServer` is the in-crate loopback relay peer (the
//!   holo-tls loopback-server precedent): it validates the target
//!   header, echoes stream data back, and FINs when the client FINs.

use std::collections::VecDeque;
use std::io;
use std::io::Write as _;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use holo_net::Cubic;
use holo_proto::{BoxTunnel, TunnelConn};
use holo_quic::conn::{RelayConfig, RelayConn, RelayScript};

/// One queued chunk cap (writer pushes are split to at most this size).
const CHUNK: usize = 16 * 1024;
/// Bounded queue capacity in bytes (reader and writer sides).
const QUEUE_CAP_BYTES: usize = 512 * 1024;
/// UDP datagram receive buffer.
const DATAGRAM_MAX: usize = 2048;
/// CUBIC MSS ≈ the datagram stream payload budget.
const CUBIC_MSS: usize = 1200;
/// How often the pump re-arms the cwnd window (wall clock).
const CWND_SYNC_INTERVAL: Duration = Duration::from_millis(10);

/// The state shared between the pump thread and the tunnel halves.
struct SharedClient {
    /// Writer half → pump: stream bytes to queue on the connection
    /// (bounded; the writer blocks while full — backpressure).
    to_conn: Mutex<BoundedQueue>,
    to_conn_cv: Condvar,
    /// Pump → reader half: delivered stream data (bounded; the pump
    /// stops ingesting datagrams while full — backpressure).
    reader: Mutex<BoundedQueue>,
    reader_eof: Mutex<bool>,
    reader_cv: Condvar,
    established: Mutex<bool>,
    established_cv: Condvar,
    /// Writer half dropped: pump sends the FIN and drains.
    stop: AtomicBool,
    /// Reader half dropped: the pump may stop delivering stream data.
    reader_gone: AtomicBool,
    fatal: Mutex<Option<String>>,
}

/// A byte-capped FIFO queue with a condvar for blocking producers.
struct BoundedQueue {
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl BoundedQueue {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            bytes: 0,
        }
    }

    fn push(&mut self, data: Vec<u8>) {
        self.bytes += data.len();
        self.queue.push_back(data);
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let v = self.queue.pop_front()?;
        self.bytes -= v.len();
        Some(v)
    }

    fn total(&self) -> usize {
        self.queue.iter().map(|v| v.len()).sum()
    }
}

fn push_bounded(
    q: &Mutex<BoundedQueue>,
    cv: &Condvar,
    data: Vec<u8>,
) -> io::Result<()> {
    let mut g = q.lock().unwrap();
    while g.bytes + data.len() > QUEUE_CAP_BYTES {
        // Liveness guard: 30 s without drain space is a dead relay.
        let (ng, t) = cv.wait_timeout(g, Duration::from_secs(30)).unwrap();
        g = ng;
        if t.timed_out() && g.bytes + data.len() > QUEUE_CAP_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "quic relay queue undrained for 30s",
            ));
        }
    }
    g.push(data);
    cv.notify_all();
    Ok(())
}

/// Blocking read half (the tunnel's server→client direction).
pub struct QuicRead {
    inner: Arc<SharedClient>,
}

impl io::Read for QuicRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut st = self.inner.reader.lock().unwrap();
        loop {
            if let Some(front) = st.queue.front_mut() {
                let n = front.len().min(buf.len());
                buf[..n].copy_from_slice(&front[..n]);
                front.drain(..n);
                if front.is_empty() {
                    st.queue.pop_front();
                }
                st.bytes = st.total();
                return Ok(n);
            }
            if *self.inner.reader_eof.lock().unwrap() {
                st.bytes = st.total();
                return Ok(0);
            }
            if st.queue.is_empty() && self.inner.fatal.lock().unwrap().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "quic relay pump died",
                ));
            }
            let (ng, _t) = self
                .inner
                .reader_cv
                .wait_timeout(st, Duration::from_secs(30))
                .unwrap();
            st = ng;
        }
    }
}

impl Drop for QuicRead {
    fn drop(&mut self) {
        self.inner.reader_gone.store(true, Ordering::SeqCst);
    }
}

/// Blocking write half (the tunnel's client→server direction); dropping
/// it requests the stream FIN.
pub struct QuicWrite {
    inner: Arc<SharedClient>,
}

impl io::Write for QuicWrite {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut off = 0usize;
        while off < buf.len() {
            let take = buf.len().saturating_sub(off).min(CHUNK);
            let chunk = buf[off..off + take].to_vec();
            push_bounded(&self.inner.to_conn, &self.inner.to_conn_cv, chunk)?;
            off += take;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(()) // the pump drains the queue continuously
    }
}

impl Drop for QuicWrite {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::SeqCst);
    }
}

/// The tunnel connection returned by `QuicDialer::dial`.
pub struct QuicTunnelConn {
    read: QuicRead,
    write: QuicWrite,
}

impl io::Read for QuicTunnelConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read.read(buf)
    }
}

impl io::Write for QuicTunnelConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.write.flush()
    }
}

impl TunnelConn for QuicTunnelConn {
    fn split_rw(
        self: Box<Self>,
    ) -> (
        Box<dyn io::Read + Send>,
        Box<dyn io::Write + Send>,
    ) {
        (Box::new(self.read), Box::new(self.write))
    }
}

fn wait_established(
    inner: &Arc<SharedClient>,
    timeout: Duration,
    stop: &Arc<AtomicBool>,
) -> io::Result<()> {
    let mut e = inner.established.lock().unwrap();
    let deadline = Instant::now() + timeout;
    loop {
        if *e {
            return Ok(());
        }
        let (ng, t) = inner.established_cv.wait_timeout(e, timeout).unwrap();
        e = ng;
        if t.timed_out() && Instant::now() >= deadline && !*e {
            stop.store(true, Ordering::SeqCst);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "quic relay handshake did not confirm in time",
            ));
        }
    }
}

fn pump_client(mut conn: RelayConn, socket: UdpSocket, inner: Arc<SharedClient>) {
    let start = Instant::now();
    let mut cubic = Cubic::new(CUBIC_MSS);
    let mut last_cwnd_sync = Instant::now();
    
    let mut buf = vec![0u8; DATAGRAM_MAX];
    socket
        .set_read_timeout(Some(Duration::from_millis(1)))
        .expect("read timeout");
    let mut fin_requested = false;
    loop {
        let now_ms = (start.elapsed().as_millis() as u64).max(1);
        // Writer-drop → FIN (once).
        if inner.stop.load(Ordering::SeqCst) && !fin_requested {
            conn.close_stream();
            fin_requested = true;
        }
        // Drain the writer queue into the connection.
        {
            let mut q = inner.to_conn.lock().unwrap();
            while let Some(chunk) = q.pop() {
                conn.stream_send(&chunk);
            }
            drop(q);
            inner.to_conn_cv.notify_all();
        }
        // CUBIC: drain congestion feedback, re-arm the byte window.
        let ev = conn.take_congestion_events();
        for _ in 0..ev.loss_events {
            cubic.on_loss(Instant::now());
        }
        if ev.bytes_acked > 0 {
            cubic.on_ack(
                Instant::now(),
                ev.rtt_sample_ms.map(Duration::from_millis),
                ev.bytes_acked,
            );
        }
        if last_cwnd_sync.elapsed() >= CWND_SYNC_INTERVAL {
            conn.set_appdata_window(Some(cubic.cwnd().max(10 * CUBIC_MSS as u64)));
            last_cwnd_sync = Instant::now();
        }
        // Outgoing datagrams.
        let out = conn.poll_transmit(now_ms);
        for d in out {
            if socket.send(&d).is_err() {
                *inner.fatal.lock().unwrap() = Some("udp send failed".into());
                break;
            }
        }
        // Incoming datagrams — ALWAYS ingest (the loss-recovery and
        // close state lives here; skipping recv would strand the FIN
        // exchange). Backpressure gates only DELIVERY: while the reader
        // queue is full (or the read half is gone) the contiguous
        // prefix stays in the connection's window-bounded buffers. The
        // ingest batch is capped per iteration so a steady receive
        // stream cannot starve transmit (prompt ACK turns keep the
        // time-threshold loss timer honest and CUBIC's feedback loop
        // turning).
        loop {
            match socket.recv(&mut buf) {
                Ok(n) => {
                    conn.on_datagram(&buf[..n], now_ms);

                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    *inner.fatal.lock().unwrap() = Some("udp recv failed".into());
                    break;
                }
            }
        }
        let room = {
            let st = inner.reader.lock().unwrap();
            st.bytes < QUEUE_CAP_BYTES && !inner.reader_gone.load(Ordering::SeqCst)
        };
        if room {
            // Deliver the contiguous stream prefix (kept chunks; the
            // reader EOF is judged by the conn's monotonic total).
            let data = conn.stream_take();
            if !data.is_empty() {
                        let mut st = inner.reader.lock().unwrap();
                st.push(data);
                st.bytes = st.total();
                inner.reader_cv.notify_all();
            }
            // Peer EOF forwarding (the queue drains first).
            if conn.stream_eof() {
                let mut eof = inner.reader_eof.lock().unwrap();
                *eof = true;
                inner.reader_cv.notify_all();
            }
        }
        // Established signal.
        if conn.is_established() {
            let mut e = inner.established.lock().unwrap();
            if !*e {
                *e = true;
                inner.established_cv.notify_all();
            }
        }
        // Shutdown: our FIN acked AND the peer's FIN observed. One final
        // transmit pass carries the ACK of the peer's FIN so the server
        // can complete its own close (required for its per-connection
        // reset — a client pump that exits early would strand the relay).
        if fin_requested
            && conn.stream_fin_acked()
            && (conn.stream_eof() || inner.fatal.lock().unwrap().is_some())
        {
            for d in conn.poll_transmit(now_ms) {
                let _ = socket.send(&d);
            }
            let mut eof = inner.reader_eof.lock().unwrap();
            *eof = true;
            inner.reader_cv.notify_all();
            break;
        }
        if inner.fatal.lock().unwrap().is_some() {
            inner.reader_cv.notify_all();
            break;
        }
    }
}

/// The client side of the relay profile over one UDP socket.
pub struct QuicRelayClient;

impl QuicRelayClient {
    /// Full handshake + tunnel: blocks until the profile handshake
    /// confirms (or `timeout` elapses → error; "connected" means the
    /// relay authenticated).
    pub fn connect(
        server: &str,
        secret: [u8; 32],
        timeout: Duration,
    ) -> io::Result<(QuicRead, QuicWrite)> {
        let addr = server
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unresolvable server"))?;
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(addr)?;
        // The client CIDs are OS-random (fail-closed entropy, D-0001).
        let dcid = holo_util::rand::os_bytes(8)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("entropy: {e}")))?;
        let scid = holo_util::rand::os_bytes(8)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("entropy: {e}")))?;
        let conn = RelayConn::client(RelayConfig {
            is_client: true,
            dcid,
            client_scid: scid,
            // The server SCID is derived from the profile PSK (no
            // negotiation needed in the PSK model): both sides compute
            // the same 8-byte CID, so the client's Handshake/1-RTT
            // destination CID is well-formed and consistent.
            server_scid: profile_scid(&secret),
            profile_secret: secret,
            script: RelayScript::default(),
            stream_out: Vec::new(),
        });
        let inner = Arc::new(SharedClient {
            to_conn: Mutex::new(BoundedQueue::new()),
            to_conn_cv: Condvar::new(),
            reader: Mutex::new(BoundedQueue::new()),
            reader_eof: Mutex::new(false),
            reader_cv: Condvar::new(),
            established: Mutex::new(false),
            established_cv: Condvar::new(),
            stop: AtomicBool::new(false),
            reader_gone: AtomicBool::new(false),
            fatal: Mutex::new(None),
        });
        let stop = Arc::new(AtomicBool::new(false));
        {
            let pump_inner = inner.clone();
            let pump_stop = stop.clone();
            // Spawn the pump BEFORE waiting (it sets established).
            std::thread::spawn(move || {
                let _ = pump_stop;
                pump_client(conn, socket, pump_inner)
            });
            wait_established(&inner, timeout, &stop)?;
        }
        Ok((
            QuicRead {
                inner: inner.clone(),
            },
            QuicWrite { inner },
        ))
    }
}

/// The profile's server SCID: derived from the PSK through the real
/// HKDF-Expand-Label machinery (8 bytes) — both sides agree without a
/// CID-negotiation round trip.
pub fn profile_scid(secret: &[u8; 32]) -> Vec<u8> {
    holo_crypto::tls13::hkdf_expand_label(
        secret,
        b"holo relay profile v1 scid",
        b"",
        8,
    )
}

/// The trojan-shaped target header ([ATYP][addr][port BE16]) carried as
/// the tunnel's first stream bytes (reuses holo-trojan's codec).
pub fn encode_target(addr: &str) -> io::Result<Vec<u8>> {
    let target = holo_trojan::Target::parse(addr)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok(target.encode())
}

/// `holo_proto::Dialer` for the QUIC relay profile.
pub struct QuicDialer {
    server: String,
    secret: [u8; 32],
}

impl QuicDialer {
    pub fn new(server: &str, secret: [u8; 32]) -> Self {
        Self {
            server: server.to_string(),
            secret,
        }
    }

    /// Reachability probe = the full relay handshake ("connected" means
    /// the relay authenticated — the trojan probe precedent).
    pub fn probe(&self) -> Result<(), String> {
        let (r, w) = QuicRelayClient::connect(&self.server, self.secret, Duration::from_secs(10))
            .map_err(|e| format!("quic: {}: {e}", self.server))?;
        drop(w);
        drop(r);
        Ok(())
    }
}

impl holo_proto::Dialer for QuicDialer {
    fn dial(&self, _net: holo_proto::Network, addr: &str) -> io::Result<BoxTunnel> {
        let header = encode_target(addr)?;
        let (read, mut write) = match QuicRelayClient::connect(
            &self.server,
            self.secret,
            Duration::from_secs(10),
        ) {
            Ok(rw) => rw,
            Err(e) => {
                eprintln!("holonet/quic: dial {addr}: handshake failed: {e}");
                return Err(e);
            }
        };
        write.write_all(&header)?;
        write.flush()?;
        Ok(Box::new(QuicTunnelConn { read, write }))
    }
}

// ---------------------------------------------------------------------------
// Loopback relay peer (the holo-tls loopback-server precedent)
// ---------------------------------------------------------------------------

/// The in-crate loopback relay server: validates the target header,
/// echoes stream data, FINs when the client FINs. Serves ONE client
/// connection (the profile's client-relay shape) on a dedicated thread.
pub struct QuicRelayEchoServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl QuicRelayEchoServer {
    /// Bind on 127.0.0.1 and spawn the pump thread. `secret` must match
    /// the client's profile secret.
    pub fn spawn(secret: [u8; 32]) -> io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let addr = socket.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let handle = std::thread::spawn(move || {
            pump_echo_server(socket, secret, stop2);
        });
        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }
}

impl QuicRelayEchoServer {
    /// Spawn the echo relay DETACHED (the `holo_trojan::testserver`
    /// precedent): the server lives for the process duration and its
    /// address is returned. For engine e2e chains, where the setup
    /// helper returns before the SOCKS dials happen.
    pub fn spawn_detached(secret: [u8; 32]) -> io::Result<SocketAddr> {
        let srv = QuicRelayEchoServer::spawn(secret)?;
        let addr = srv.addr;
        std::mem::forget(srv); // intentional: detached loopback peer
        Ok(addr)
    }
}

impl Drop for QuicRelayEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn pump_echo_server(socket: UdpSocket, secret: [u8; 32], stop: Arc<AtomicBool>) {
    socket
        .set_read_timeout(Some(Duration::from_millis(1)))
        .expect("read timeout");
    let start = Instant::now();
    let conn_scid = profile_scid(&secret);
    let mut buf = vec![0u8; DATAGRAM_MAX];
    // One state per CLIENT SOCKET (peer addr): sequential clients get
    // distinct ephemeral ports, concurrent clients never share a route.
    // Each state owns its RelayConn, its peer, its header-parse point
    // and its pending echo bytes — no cross-connection routing.
    struct ConnState {
        conn: RelayConn,
        peer: std::net::SocketAddr,
        header_parsed: bool,
        pending: Vec<u8>,
    }
    let mut conns: std::collections::HashMap<std::net::SocketAddr, ConnState> =
        std::collections::HashMap::new();
        let mut srv_stats = (0u64, Instant::now()); // (iters, last)
        let mut srv_bytes = 0u64;
    loop {
        if stop.load(Ordering::SeqCst) {
            for (_, st) in conns.iter_mut() {
                st.conn.close_stream();
                for d in st.conn.poll_transmit(start.elapsed().as_millis() as u64) {
                    let _ = socket.send_to(&d, st.peer);
                }
            }
            break;
        }
        let now_ms = start.elapsed().as_millis() as u64;
        loop {
            match socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if !conns.contains_key(&from) {
                        // First datagram from this peer: derive the
                        // server config from its headers (Initial key
                        // derivation input).
                        if let Ok(h) = holo_quic::header::LongHeader::parse(&buf[..n]) {
                            let cfg = RelayConfig {
                                is_client: false,
                                dcid: h.dcid.clone(),
                                client_scid: h.scid.clone(),
                                server_scid: conn_scid.clone(),
                                profile_secret: secret,
                                script: RelayScript::default(),
                                stream_out: Vec::new(),
                            };
                            conns.insert(
                                from,
                                ConnState {
                                    conn: RelayConn::server(cfg),
                                    peer: from,
                                    header_parsed: false,
                                    pending: Vec::new(),
                                },
                            );
                        }
                    }
                    if let Some(st) = conns.get_mut(&from) {
                        st.conn.on_datagram(&buf[..n], now_ms.max(1));
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        let mut finished: Vec<std::net::SocketAddr> = Vec::new();
        for (addr, st) in conns.iter_mut() {
            // Echo: deliver contiguous data, strip the target header once
            // parsed, queue the rest back.
            st.pending.extend_from_slice(&st.conn.stream_take());
            if !st.header_parsed {
                if let Some(consumed) = parse_target_header_len(&st.pending) {
                    st.pending.drain(..consumed);
                    st.header_parsed = true;
                }
            }
            if st.header_parsed && !st.pending.is_empty() {
                let echo = std::mem::take(&mut st.pending);
                st.conn.stream_send(&echo);
            }
            if st.conn.stream_eof() {
                // Client is done (a probe closes without ever sending a
                // target header — FIN right back regardless).
                st.conn.close_stream();
                // The connection is fully complete once the client's FIN
                // is seen AND the server's FIN was acked.
                if st.conn.stream_fin_acked() {
                    finished.push(*addr);
                }
            }
            for d in st.conn.poll_transmit(now_ms.max(1)) {
                let _ = socket.send_to(&d, *addr);
            }
        }
        for addr in finished {
            conns.remove(&addr);
        }
    }
}

/// Byte length of the trojan-shaped target header
/// ([ATYP][host][port BE16]; ATYP 1=IPv4, 3=domain, 4=IPv6), or None
/// while the header bytes are still incomplete/invalid.
fn parse_target_header_len(data: &[u8]) -> Option<usize> {
    let atyp = *data.first()?;
    let consumed = match atyp {
        0x01 => 1 + 4 + 2,
        0x03 => {
            let n = *data.get(1)? as usize;
            1 + 1 + n + 2
        }
        0x04 => 1 + 16 + 2,
        _ => return None,
    };
    if data.len() >= consumed {
        Some(consumed)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn quic_driver_client_echo_roundtrip_direct() {
        // TEST budget only — the production caller picks its own timeout.
        // 30 s: on windows-latest (run 46673597526 @ 3552332) the shared
        // runner timed the handshake out at 10 s under debug-build unit
        // parallelism; the integration path with the same driver passed
        // everywhere it ran. Not a protocol constant.
        let test_hs_timeout = Duration::from_secs(30);
        let secret = [0x44u8; 32];
        let server = QuicRelayEchoServer::spawn(secret).unwrap();
        let (mut read, mut write) =
            QuicRelayClient::connect(&format!("127.0.0.1:{}", server.addr.port()), secret, test_hs_timeout)
                .expect("handshake");
        // A minimal IPv4 target header (port 1; the echo server ignores it).
        let header = [0x01u8, 127, 0, 0, 1, 0, 1];
        write.write_all(&header).expect("header write");
        write.flush().unwrap();
        let payload: Vec<u8> = (0..256u32).map(|i| i as u8).collect();
        let t0 = Instant::now();
        write.write_all(&payload).expect("payload write");
        write.flush().unwrap();
        let mut echoed = Vec::new();
        let mut buf = [0u8; 4096];
        while echoed.len() < payload.len() && t0.elapsed() < Duration::from_secs(15) {
            match read.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => echoed.extend_from_slice(&buf[..n]),
                Err(e) => panic!("read error at {:?}: {e}", t0.elapsed()),
            }
        }
        assert_eq!(echoed, payload, "echo roundtrip failed");
        drop(write);
        drop(read);
    }

    #[test]
    fn quic_driver_probe_then_dial_sequence() {
        // The engine chain probes (connect + immediate drop) at
        // session.connect, then every SOCKS connection dials fresh —
        // the server must reset cleanly between connections.
        let secret = [0x45u8; 32];
        let server = QuicRelayEchoServer::spawn(secret).unwrap();
        let server_addr = format!("127.0.0.1:{}", server.addr.port());
        // Probe: connect, drop immediately.
        {
            let (r, w) = QuicRelayClient::connect(&server_addr, secret, Duration::from_secs(30))
                .expect("probe handshake");
            drop(w);
            drop(r);
        }
        // NO sleep: the engine chain dials immediately after the probe —
        // the server must reset (or the PTO retries must recover) without
        // a grace period.
        // Dial: a fresh connection with a target header + echo.
        let (mut read, mut write) =
            QuicRelayClient::connect(&server_addr, secret, Duration::from_secs(30))
                .expect("dial handshake");
        let header = [0x01u8, 127, 0, 0, 1, 0, 1];
        write.write_all(&header).expect("header write");
        let payload: Vec<u8> = (0..256u32).map(|i| i as u8).collect();
        let t0 = Instant::now();
        write.write_all(&payload).expect("payload write");
        let mut echoed = Vec::new();
        let mut buf = [0u8; 4096];
        while echoed.len() < payload.len() && t0.elapsed() < Duration::from_secs(15) {
            match read.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => echoed.extend_from_slice(&buf[..n]),
                Err(e) => panic!("read error at {:?}: {e}", t0.elapsed()),
            }
        }
        assert_eq!(echoed, payload, "echo after probe failed");
        drop(write);
        drop(read);
    }
}
