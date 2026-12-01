//! conn — the production QUIC client-relay connection (S3 layer 7).
//!
//! This is the layer-6 endpoint machinery lifted from the `cfg(test)`
//! lossy-link harness into production code (docs/S3-LAYER7-TEST-PLAN.md),
//! transport-agnostic: the caller drives
//! [`RelayConn::on_datagram`] / [`RelayConn::poll_transmit`] and supplies
//! either wall-clock or logical milliseconds. The seeded lossy-link
//! harness (`lossy_link`, test-only) drives the SAME connection code
//! with injected logical time, so the deterministic charter acceptance
//! exercises the production path.
//!
//! Honesty boundary (carried unchanged from the layer-6 harness): the
//! RFC 9001 §5.2 Initial secrets, packet protection (AEAD + header
//! protection), PN windows, CRYPTO/STREAM reassembly, ACK handling and
//! RFC 9002 loss recovery are REAL. The TLS 1.3 handshake is NOT
//! integrated over CRYPTO frames: the Handshake/1-RTT protection
//! secrets are derived from a 32-byte profile pre-shared secret through
//! the real RFC 8446 §7.1 HKDF-Expand-Label machinery
//! (`holo relay profile v1` labels). The CRYPTO "flights" carry derived
//! key-confirmation material of scripted sizes, which is the profile's
//! authentication (PSK model — same trust shape as a Shadowsocks
//! password), NOT an RFC 8446 handshake: a reference QUIC endpoint can
//! decode every packet but would not complete a TLS handshake. Full
//! TLS-in-QUIC remains the named gap (docs/S3-LAYER7-TEST-PLAN.md).
//!
//! Congestion: the caller may bound ApplicationData NEW data by a byte
//! window ([`RelayConn::set_appdata_window`]); the holo-engine driver
//! feeds it from holo-net's CUBIC (the charter's congestion-control
//! reuse). With no window set (the lossy-link harness), new data is
//! bounded per space at the RFC 6928 IW10 initial window, as in layer 6.

use crate::crypto::{parse_crypto_frame, CryptoBuffer};
use crate::frames::{AckFrame, StreamFrame};
use crate::header::{LongHeader, LongPacketType, PnWindow, ShortHeader, VERSION_1};
use crate::loss::{ByteRange, LossEngine, PnSpace, RangeSet};
use crate::varint;
use crate::{Error, Result};
use holo_crypto::quic as qc;
use holo_crypto::{gcm, tls13};

// ---------------------------------------------------------------------------
// Packet protection (build/parse) over holo-crypto primitives — lifted
// verbatim from the layer-6 harness.
// ---------------------------------------------------------------------------

/// Per-space packet-protection state.
pub(crate) struct SpaceKeys {
    key: Vec<u8>,
    iv: [u8; 12],
    hp: Vec<u8>,
    window: PnWindow,
    next_pn: u64,
}

impl SpaceKeys {
    fn new(secret: &[u8]) -> Self {
        let (key, iv, hp) = qc::protection_keys(secret, 16);
        Self {
            key,
            iv,
            hp,
            window: PnWindow::new(),
            next_pn: 0,
        }
    }
}

pub(crate) const DATAGRAM_CAP: usize = 1200;
pub(crate) const AEAD_TAG: usize = 16;
/// In-flight datagram cap for NEW data per space when no byte window is
/// configured (IW10; see the module doc).
pub(crate) const IW10: usize = 10;
pub(crate) const STREAM_ID: u64 = 0;
/// Maximum ACK ranges carried per ACK frame.
pub(crate) const ACK_RANGES: usize = 8;

fn nonce_for(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn_bytes = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_bytes[i];
    }
    nonce
}

/// The unprotected header up to the packet number field, with the first
/// byte's pn-length bits and the long-header Length value completed, so
/// the AEAD AAD is exact (RFC 9001 §5.4.2).
pub(crate) fn header_prefix(
    long: bool,
    packet_type: LongPacketType,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn_len: usize,
    protected_len: usize,
) -> (Vec<u8>, usize) {
    let mut b = Vec::with_capacity(DATAGRAM_CAP);
    let type_bits = if long {
        0xC0 | (((packet_type as u8) & 0x03) << 4)
    } else {
        0x40
    };
    b.push(type_bits | (pn_len as u8 - 1));
    if long {
        b.extend_from_slice(&VERSION_1.to_be_bytes());
        b.push(dcid.len() as u8);
        b.extend_from_slice(dcid);
        b.push(scid.len() as u8);
        b.extend_from_slice(scid);
        if packet_type == LongPacketType::Initial {
            b.push(token.len() as u8);
            b.extend_from_slice(token);
        }
        let length = (pn_len + protected_len + AEAD_TAG) as u64;
        varint::encode(length, &mut b).expect("Length fits a varint");
    } else {
        b.extend_from_slice(dcid);
    }
    let pn_offset = b.len();
    (b, pn_offset)
}

/// Build one protected datagram (RFC 9001 §5.3/§5.4: AEAD over the
/// frames with the header as AAD, then header protection keyed by a
/// sample taken AFTER the packet-number field).
pub(crate) fn build_packet(
    keys: &mut SpaceKeys,
    largest_acked: Option<u64>,
    long: bool,
    packet_type: LongPacketType,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let pn = keys.next_pn;
    let pn_len = qc::packet_number_len(pn, largest_acked);
    // RFC 9001 §5.4.2: the HP sample is 16 bytes starting at
    // pn_offset + 4, so a datagram whose ciphertext is shorter than the
    // sample window carries PADDING (0x00) to keep the sample in range.
    let mut padded = payload.to_vec();
    while padded.len() < 4 {
        padded.push(0x00);
    }
    let payload: &[u8] = &padded;
    let (prefix, pn_offset) =
        header_prefix(long, packet_type, dcid, scid, token, pn_len, payload.len());
    let mut pn_bytes = [0u8; 4];
    let n = qc::encode_packet_number(pn, largest_acked, &mut pn_bytes);
    let mut aad = prefix;
    aad.extend_from_slice(&pn_bytes[..n]);
    let nonce = nonce_for(&keys.iv, pn);
    let ct = gcm::encrypt(&keys.key, &nonce, &aad, payload);
    let mut packet = aad;
    packet.extend_from_slice(&ct);
    let sample_start = pn_offset + 4;
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[sample_start..sample_start + 16]);
    let mask = qc::hp_mask_aes(&keys.hp, &sample);
    qc::apply_header_protection(&mut packet, pn_offset, pn_len, &mask)
        .expect("pn_len 1..=4 and sample within the datagram");
    keys.next_pn += 1;
    packet
}

pub(crate) struct ParsedPacket {
    pub space: PnSpace,
    pub pn: u64,
    pub payload: Vec<u8>,
}

/// Parse and decrypt one datagram (header-protection removal → pn decode
/// through the receive window → AEAD). Fails closed on any protection
/// error (RFC 9001 §5.5).
#[allow(clippy::type_complexity)]
pub(crate) fn parse_packet(
    packet: &[u8],
    recv_keys: &mut [Option<SpaceKeys>; 3],
    short_dcid_len: usize,
) -> Result<ParsedPacket> {
    let first = *packet.first().ok_or(Error::Truncated)?;
    let (long, space) = if first & 0x80 != 0 {
        let header = LongHeader::parse(packet)?;
        let space = match header.packet_type {
            LongPacketType::Initial => PnSpace::Initial,
            LongPacketType::Handshake => PnSpace::Handshake,
            LongPacketType::ZeroRtt | LongPacketType::Retry => {
                return Err(Error::Malformed("packet type out of profile"));
            }
        };
        (true, space)
    } else {
        (false, PnSpace::ApplicationData)
    };
    let idx = match space {
        PnSpace::Initial => 0,
        PnSpace::Handshake => 1,
        PnSpace::ApplicationData => 2,
    };
    let keys = recv_keys[idx].as_mut().ok_or(Error::Truncated)?;
    let pn_offset = if long {
        LongHeader::parse(packet)?.pn_offset
    } else {
        ShortHeader::parse(packet, short_dcid_len)?.pn_offset
    };
    if packet.len() < pn_offset + 4 + 16 {
        return Err(Error::Truncated);
    }
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[pn_offset + 4..pn_offset + 20]);
    let mask = qc::hp_mask_aes(&keys.hp, &sample);
    let mut buf = packet.to_vec();
    let pn_len = qc::remove_header_protection(&mut buf, pn_offset, &mask)
        .ok_or(Error::Malformed("header protection removal failed"))?;
    let mut truncated = 0u64;
    for i in 0..pn_len {
        truncated = (truncated << 8) | buf[pn_offset + i] as u64;
    }
    let pn = keys.window.decode(truncated, (pn_len * 8) as u32);
    let ct_end = if long {
        pn_offset + LongHeader::parse(packet)?.length as usize
    } else {
        buf.len()
    };
    if buf.len() < ct_end {
        return Err(Error::Truncated);
    }
    let nonce = nonce_for(&keys.iv, pn);
    // §5.3: the AAD is the full header INCLUDING the (now unprotected)
    // packet number field.
    let payload = gcm::decrypt(
        &keys.key,
        &nonce,
        &buf[..pn_offset + pn_len],
        &buf[pn_offset + pn_len..ct_end],
    )
        .map_err(|_| Error::Malformed("packet protection failure (AEAD tag mismatch)"))?;
    Ok(ParsedPacket { space, pn, payload })
}

// ---------------------------------------------------------------------------
// Relay profile secrets (the PSK model; see the module honesty boundary).
// ---------------------------------------------------------------------------

/// The scripted CRYPTO flight sizes (bytes). Defaults reproduce the
/// layer-6 pinned multi-packet flights so the deterministic lossy-link
/// acceptance exercises multi-packet reassembly on the production path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayScript {
    pub client_initial: usize,
    pub server_initial: usize,
    pub server_handshake: usize,
    pub client_handshake: usize,
}

impl Default for RelayScript {
    fn default() -> Self {
        Self {
            client_initial: 1800,
            server_initial: 600,
            server_handshake: 2600,
            client_handshake: 80,
        }
    }
}

/// Deterministic CRYPTO flight bytes for one scripted flight: an
/// HKDF-Expand-Label chain over `secret` with the flight's label, in
/// 32-byte blocks (real crypto, deterministic — the layer-6 harness's
/// 0xC1-style filler patterns become derived key-confirmation material).
pub(crate) fn flight_bytes(secret: &[u8; 32], tag: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut i: u64 = 0;
    while out.len() < len {
        let mut ctx = Vec::with_capacity(8);
        ctx.extend_from_slice(&i.to_le_bytes());
        let block = tls13::hkdf_expand_label(secret, tag, &ctx, 32);
        let take = (len - out.len()).min(32);
        out.extend_from_slice(&block[..take]);
        i += 1;
    }
    out
}

const HS_LABEL: &[u8] = b"holo relay profile v1 hs";
const RT_LABEL: &[u8] = b"holo relay profile v1 rt";

/// Derive the three per-space protection secrets for one side of the
/// relay profile (see the module honesty boundary): Initial secrets are
/// the real RFC 9001 §5.2 derivation from the client-chosen DCID;
/// Handshake/1-RTT derive from the profile PSK through the real §5.1
/// HKDF-Expand-Label machinery and are IDENTICAL in both directions
/// (the profile's authentication).
pub fn relay_secrets(
    is_client: bool,
    dcid: &[u8],
    profile_secret: &[u8; 32],
) -> ([Option<Vec<u8>>; 3], [Option<Vec<u8>>; 3]) {
    let init = qc::initial_secret(dcid);
    let client_initial = qc::client_initial_secret(&init);
    let server_initial = qc::server_initial_secret(&init);
    let hs = flight_bytes(profile_secret, HS_LABEL, 32);
    let rt = flight_bytes(profile_secret, RT_LABEL, 32);
    let (own_initial, peer_initial) = if is_client {
        (client_initial, server_initial)
    } else {
        (server_initial, client_initial)
    };
    let send = [
        Some(own_initial),
        Some(hs.clone()),
        Some(rt.clone()),
    ];
    let recv = [Some(peer_initial), Some(hs), Some(rt)];
    (send, recv)
}

// ---------------------------------------------------------------------------
// The relay connection.
// ---------------------------------------------------------------------------

/// Construction parameters for one side of a relay connection.
pub struct RelayConfig {
    pub is_client: bool,
    /// The client-chosen destination CID (the RFC 9001 §5.2 Initial key
    /// derivation input; both sides must agree — the client chose it,
    /// the server learns it from the first packet).
    pub dcid: Vec<u8>,
    pub client_scid: Vec<u8>,
    pub server_scid: Vec<u8>,
    pub profile_secret: [u8; 32],
    pub script: RelayScript,
    /// Bytes queued on stream 0 at construction (the client's workload;
    /// the server normally starts with none).
    pub stream_out: Vec<u8>,
}

impl RelayConfig {
    /// Server-side config with the Initial keys derived lazily from the
    /// first datagram's DCID. `dcid` is unused on this side and ignored.
    pub fn server(profile_secret: [u8; 32], server_scid: Vec<u8>, script: RelayScript) -> Self {
        Self {
            is_client: false,
            dcid: Vec::new(),
            client_scid: Vec::new(),
            server_scid,
            profile_secret,
            script,
            stream_out: Vec::new(),
        }
    }
}

/// The client-relay connection. NOT `Clone` (crypto state); NOT `Sync` —
/// the owner drives it single-threaded (the holo-engine pump thread).
pub struct RelayConn {
    is_client: bool,
    /// The profile pre-shared secret (the Handshake/1-RTT derivation
    /// input and the scripted-flight material; see the module doc).
    profile_secret: [u8; 32],
    dcid: Vec<u8>,
    client_scid: Vec<u8>,
    server_scid: Vec<u8>,
    /// Server only: the client's SCID, learned from the first packet
    /// (outgoing packets target a CID the client advertised).
    peer_client_scid: Option<Vec<u8>>,
    send_keys: [Option<SpaceKeys>; 3],
    recv_keys: [Option<SpaceKeys>; 3],
    engine: LossEngine,
    /// CRYPTO data queued per space: (next offset to send, bytes).
    crypto_out: [(u64, Vec<u8>); 3],
    /// CRYPTO reassembly per space (offsets restart per space, §7.5).
    crypto_rx: [CryptoBuffer; 3],
    /// Stream data queued for sending: (next offset, bytes).
    stream_out: (u64, Vec<u8>),
    /// Stream reassembly (offset-ordered, same algorithm as CRYPTO).
    stream_rx: CryptoBuffer,
    stream_delivered: Vec<u8>,
    /// Monotonic total of everything ever handed to the caller via
    /// `stream_take` or pending in `stream_delivered` — EOF is judged
    /// against this, never against the drainable buffer (an app that
    /// reads the stream must not lose the FIN's EOF).
    stream_delivered_total: u64,
    /// Sender side: FIN requested by the caller; sent once all queued
    /// stream data has left; re-sent (fin-only frame) until acknowledged.
    stream_fin_requested: bool,
    stream_fin_sent: bool,
    stream_fin_offset: u64,
    stream_fin_acked: bool,
    stream_fin_pns: Vec<u64>,
    /// Receiver side: the FIN's end offset, once a fin frame arrived.
    stream_fin_received: Option<u64>,
    /// Received packet numbers per space, for ACK generation.
    received: [RangeSet; 3],
    largest_received: [u64; 3],
    pending_ack: [bool; 3],
    /// Retransmit ranges queued per space: (crypto, stream).
    pending_retransmit: [(Vec<ByteRange>, Vec<ByteRange>); 3],
    probe_pending: [bool; 3],
    /// Datagrams queued directly (e.g. an ACK that must precede a key
    /// discard).
    out_queue: Vec<Vec<u8>>,
    retransmission_counts: [u64; 3],
    handshake_confirmed: bool,
    /// Client only: the Handshake FIN is queued but its keys are kept
    /// until the FIN transcript is acknowledged (§4.1.2/§4.9.2).
    fin_pending_discard: bool,
    /// Client only: packet numbers whose datagrams carried FIN CRYPTO
    /// data.
    fin_pns: Vec<u64>,
    fin_acked: bool,
    /// ApplicationData NEW-data byte window (`None` = IW10 packets; the
    /// holo-engine driver feeds CUBIC's cwnd here, wall-clock driven).
    appdata_window_bytes: Option<u64>,
    /// Congestion-event accumulators since the last
    /// `take_congestion_events` (the driver's CUBIC seam: newly acked
    /// bytes, the freshest RTT sample, and loss-event count).
    cong_bytes_acked: u64,
    cong_rtt_sample_ms: Option<u64>,
    cong_losses: u32,
    script: RelayScript,
}

/// One polling interval's worth of congestion feedback for the driver's
/// CUBIC (holo-net) instance.
#[derive(Debug, Clone, Copy, Default)]
pub struct CongestionEvents {
    pub bytes_acked: u64,
    pub rtt_sample_ms: Option<u64>,
    pub loss_events: u32,
}

impl RelayConn {
    /// Client constructor: all keys derived immediately (the client
    /// chose the DCID) and the client's Initial CRYPTO flight queued.
    pub fn client(cfg: RelayConfig) -> Self {
        debug_assert!(cfg.is_client);
        let (send, recv) = relay_secrets(true, &cfg.dcid, &cfg.profile_secret);
        let script = cfg.script;
        let mut conn = Self {
            is_client: true,
            profile_secret: cfg.profile_secret,
            dcid: cfg.dcid,
            client_scid: cfg.client_scid,
            server_scid: cfg.server_scid,
            peer_client_scid: None,
            send_keys: send.map(|s| s.map(|v| SpaceKeys::new(&v))),
            recv_keys: recv.map(|s| s.map(|v| SpaceKeys::new(&v))),
            engine: LossEngine::new(),
            crypto_out: core::array::from_fn(|_| (0u64, Vec::new())),
            crypto_rx: [CryptoBuffer::new(), CryptoBuffer::new(), CryptoBuffer::new()],
            stream_out: (0, cfg.stream_out),
            stream_rx: CryptoBuffer::with_cap(256 * 1024),
            stream_delivered: Vec::new(),
            stream_delivered_total: 0,
            stream_fin_requested: false,
            stream_fin_sent: false,
            stream_fin_offset: 0,
            stream_fin_acked: false,
            stream_fin_pns: Vec::new(),
            stream_fin_received: None,
            received: Default::default(),
            largest_received: [0; 3],
            pending_ack: [false; 3],
            pending_retransmit: core::array::from_fn(|_| (Vec::new(), Vec::new())),
            probe_pending: [false; 3],
            out_queue: Vec::new(),
            retransmission_counts: [0; 3],
            handshake_confirmed: false,
            fin_pending_discard: false,
            fin_pns: Vec::new(),
            fin_acked: false,
            appdata_window_bytes: None,
            cong_bytes_acked: 0,
            cong_rtt_sample_ms: None,
            cong_losses: 0,
            script,
        };
        // The client's Initial CRYPTO flight (scripted size, derived
        // bytes).
        conn.crypto_out[0] =
            (0, flight_bytes(&cfg.profile_secret, b"holo relay profile v1 c-init", script.client_initial));
        conn
    }

    /// Server constructor: Initial keys are derived lazily from the DCID
    /// in the first received datagram (RFC 9001 §5.2 — the server cannot
    /// know the client-chosen DCID in advance).
    pub fn server(cfg: RelayConfig) -> Self {
        debug_assert!(!cfg.is_client);
        let (mut send, mut recv) = relay_secrets(false, &cfg.dcid, &cfg.profile_secret);
        // Initial keys are derived per-connection from the first packet;
        // leave the Initial slots empty until then.
        send[0] = None;
        recv[0] = None;
        Self {
            is_client: false,
            profile_secret: cfg.profile_secret,
            dcid: cfg.dcid,
            client_scid: cfg.client_scid,
            server_scid: cfg.server_scid,
            peer_client_scid: None,
            send_keys: send.map(|s| s.map(|v| SpaceKeys::new(&v))),
            recv_keys: recv.map(|s| s.map(|v| SpaceKeys::new(&v))),
            engine: LossEngine::new(),
            crypto_out: core::array::from_fn(|_| (0u64, Vec::new())),
            crypto_rx: [CryptoBuffer::new(), CryptoBuffer::new(), CryptoBuffer::new()],
            stream_out: (0, cfg.stream_out),
            stream_rx: CryptoBuffer::with_cap(256 * 1024),
            stream_delivered: Vec::new(),
            stream_delivered_total: 0,
            stream_fin_requested: false,
            stream_fin_sent: false,
            stream_fin_offset: 0,
            stream_fin_acked: false,
            stream_fin_pns: Vec::new(),
            stream_fin_received: None,
            received: Default::default(),
            largest_received: [0; 3],
            pending_ack: [false; 3],
            pending_retransmit: core::array::from_fn(|_| (Vec::new(), Vec::new())),
            probe_pending: [false; 3],
            out_queue: Vec::new(),
            retransmission_counts: [0; 3],
            handshake_confirmed: false,
            fin_pending_discard: false,
            fin_pns: Vec::new(),
            fin_acked: false,
            appdata_window_bytes: None,
            cong_bytes_acked: 0,
            cong_rtt_sample_ms: None,
            cong_losses: 0,
            script: cfg.script,
        }
    }

    /// Bound ApplicationData NEW data by a byte window (the driver feeds
    /// CUBIC's cwnd here). `None` restores the IW10 packet cap.
    pub fn set_appdata_window(&mut self, bytes: Option<u64>) {
        self.appdata_window_bytes = bytes;
    }

    pub fn is_established(&self) -> bool {
        self.handshake_confirmed
    }

    /// The stream FIN has been acknowledged by the peer (sender side).
    pub fn stream_fin_acked(&self) -> bool {
        self.stream_fin_acked
    }

    /// Receiver side: the peer's FIN arrived and the contiguous stream
    /// prefix now covers it — the tunnel read half reports EOF.
    pub fn stream_eof(&self) -> bool {
        self.stream_fin_received
            .map_or(false, |off| self.stream_delivered_total >= off)
    }

    /// Queue bytes on stream 0.
    pub fn stream_send(&mut self, data: &[u8]) {
        self.stream_out.1.extend_from_slice(data);
    }

    /// Drain the contiguous stream prefix delivered so far.
    pub fn stream_take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.stream_delivered)
    }

    /// Request the stream FIN (sent once all queued data has left;
    /// re-sent until acknowledged).
    pub fn close_stream(&mut self) {
        self.stream_fin_requested = true;
    }

    pub fn retransmission_counts(&self) -> [u64; 3] {
        self.retransmission_counts
    }

    /// Unacked, in-flight (ack-eliciting) packet count in `space`
    /// (convergence checks in the harness; window bookkeeping here).
    pub fn unacked_in_flight(&self, space: PnSpace) -> usize {
        self.engine.unacked_in_flight(space)
    }

    /// The connection's smoothed RTT (ms), for driver diagnostics.
    pub fn smoothed_rtt_ms(&self) -> u64 {
        self.engine.smoothed_rtt_ms()
    }



    /// Drain the congestion feedback accumulated since the last call
    /// (the driver feeds CUBIC with it: `on_ack` per byte batch, `on_loss`
    /// per loss event, then re-arms the byte window from `cwnd()`).
    pub fn take_congestion_events(&mut self) -> CongestionEvents {
        CongestionEvents {
            bytes_acked: std::mem::take(&mut self.cong_bytes_acked),
            rtt_sample_ms: self.cong_rtt_sample_ms.take(),
            loss_events: std::mem::take(&mut self.cong_losses),
        }
    }

    /// Ingest one datagram (fail-closed discard on any parse/protection
    /// failure), then run the scripted handshake steps and drain the
    /// stream prefix.
    pub fn on_datagram(&mut self, packet: &[u8], now_ms: u64) {
        // Server: derive the Initial keys from the first datagram's
        // client-chosen DCID (the header fields are unprotected).
        if !self.is_client && self.send_keys[0].is_none() {
            if let Ok(header) = LongHeader::parse(packet) {
                if header.packet_type == LongPacketType::Initial {
                    let secret = self.profile_secret;
                    let (mut send, mut recv) = relay_secrets(false, &header.dcid, &secret);
                    self.send_keys[0] = send[0].take().map(|v| SpaceKeys::new(&v));
                    self.recv_keys[0] = recv[0].take().map(|v| SpaceKeys::new(&v));
                    self.dcid = header.dcid;
                    self.peer_client_scid = Some(header.scid);
                }
            }
        }
        // Short-header packets addressed TO this endpoint carry this
        // endpoint's own advertised CID as the destination CID.
        let short_dcid_len = if self.is_client {
            self.client_scid.len()
        } else {
            self.server_scid.len()
        };
        let parsed = match parse_packet(packet, &mut self.recv_keys, short_dcid_len) {
            Ok(p) => p,
            Err(_) => return, // fail-closed discard
        };
        let idx = Self::space_idx(parsed.space);
        let mut ack_eliciting = false;
        let mut pos = 0usize;
        let payload = parsed.payload;
        while pos < payload.len() {
            match payload[pos] {
                0x00 => pos += 1, // PADDING
                0x01 => {
                    ack_eliciting = true;
                    pos += 1;
                }
                0x02 => match AckFrame::parse(&payload[pos..]) {
                    Ok((frame, used)) => {
                        pos += used;
                        let pns: Vec<u64> = frame
                            .ranges
                            .iter()
                            .flat_map(|&(lo, hi)| (lo..=hi).collect::<Vec<u64>>())
                            .collect();
                        let outcome = self.engine.on_ack(
                            parsed.space,
                            frame.largest_ack,
                            &pns,
                            frame.ack_delay_us / 1000,
                            now_ms,
                        );
                        // Congestion feedback for the driver's CUBIC seam.
                        // (acked_bytes is computed pre-drain in the
                        // engine — the outcome's packets carry empty
                        // ranges by then.)
                        self.cong_bytes_acked += outcome.acked_bytes;
                        if outcome.rtt_sample_ms.is_some() {
                            self.cong_rtt_sample_ms = outcome.rtt_sample_ms;
                        }
                        self.cong_losses += outcome.newly_lost.len() as u32;
                        if !outcome.newly_lost.is_empty() {
                            self.queue_retransmit(parsed.space, &outcome.newly_lost);
                        }
                        if outcome
                            .newly_acked
                            .iter()
                            .any(|p| self.fin_pns.contains(&p.packet_number))
                        {
                            self.fin_acked = true;
                        }
                        if outcome
                            .newly_acked
                            .iter()
                            .any(|p| self.stream_fin_pns.contains(&p.packet_number))
                        {
                            self.stream_fin_acked = true;
                        }
                    }
                    Err(_) => break,
                },
                0x06 => match parse_crypto_frame(&payload[pos..]) {
                    Ok((frame, used)) => {
                        pos += used;
                        ack_eliciting = true;
                        if self.crypto_rx[idx]
                            .push(frame.offset, &frame.data)
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                },
                0x0E | 0x0F => match StreamFrame::parse(&payload[pos..]) {
                    Ok((frame, used)) => {
                        pos += used;
                        ack_eliciting = true;
                        if frame.fin {
                            let end = frame.offset + frame.data.len() as u64;
                            self.stream_fin_received =
                                Some(self.stream_fin_received.unwrap_or(end).max(end));
                        }
                        if self.stream_rx.push(frame.offset, &frame.data).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                },
                _ => break, // unknown frame type: fail-closed
            }
        }
        if ack_eliciting {
            self.received[idx].insert((parsed.pn, parsed.pn + 1));
            self.largest_received[idx] = self.largest_received[idx].max(parsed.pn);
            self.pending_ack[idx] = true;
        }
        // Advance the CRYPTO delivery point so the handshake script
        // sees the contiguous reassembly prefix (§7.5).
        self.crypto_rx[idx].take();
        self.run_script();
        self.drain_stream();
    }

    /// Loss-detection timers + this moment's outgoing datagrams. The
    /// caller sends everything returned over its transport.
    pub fn poll_transmit(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        self.on_timers(now_ms);
        self.take_outgoing(now_ms)
    }

    fn space_idx(space: PnSpace) -> usize {
        match space {
            PnSpace::Initial => 0,
            PnSpace::Handshake => 1,
            PnSpace::ApplicationData => 2,
        }
    }

    fn packet_type(space: PnSpace) -> LongPacketType {
        match space {
            PnSpace::Initial => LongPacketType::Initial,
            _ => LongPacketType::Handshake,
        }
    }

    /// (DCID, SCID) for this endpoint's outgoing packets in `space`.
    fn addressing(&self, space: PnSpace) -> (Vec<u8>, Vec<u8>) {
        if self.is_client {
            let dcid = if space == PnSpace::Initial {
                self.dcid.clone()
            } else {
                self.server_scid.clone()
            };
            (dcid, self.client_scid.clone())
        } else {
            let dcid = if space == PnSpace::Initial {
                // The server's Initial packets carry the CLIENT's SCID.
                self.peer_client_scid.clone().unwrap_or_default()
            } else {
                self.peer_client_scid.clone().unwrap_or_default()
            };
            (dcid, self.server_scid.clone())
        }
    }

    /// Loss-detection timers (RFC 9002 §6.1.2 + §6.2): time-threshold
    /// expiry queues retransmission; PTO expiry backs off and queues a
    /// probe. PTO is never armed for ApplicationData before handshake
    /// confirmation, and never marks packets lost.
    fn on_timers(&mut self, now_ms: u64) {
        for space in [PnSpace::Initial, PnSpace::Handshake, PnSpace::ApplicationData] {
            let idx = Self::space_idx(space);
            if self.send_keys[idx].is_none() {
                continue;
            }
            if let Some(t) = self.engine.loss_time_of(space) {
                if now_ms >= t {
                    let lost = self.engine.on_time_threshold_expired(space, now_ms);
                    self.queue_retransmit(space, &lost);
                }
            }
            let pto_armed = space != PnSpace::ApplicationData || self.handshake_confirmed;
            if pto_armed {
                if let Some(deadline) = self.engine.pto_deadline_ms(space) {
                    if now_ms >= deadline {
                        self.engine.on_pto_expired();
                        let unacked = self.engine.unacked_packets(space);
                        let (crypto, stream) = self.engine.retransmit_ranges(&unacked);
                        self.pending_retransmit[idx].0.extend(crypto);
                        self.pending_retransmit[idx].1.extend(stream);
                        self.probe_pending[idx] = true;
                        // PTO probes resend an unacknowledged FIN.
                        if self.stream_fin_sent
                            && !self.stream_fin_acked
                            && space == PnSpace::ApplicationData
                        {
                            self.stream_fin_requested = true;
                        }
                    }
                }
            }
        }
    }

    fn queue_retransmit(&mut self, space: PnSpace, lost: &[crate::loss::SentPacket]) {
        let idx = Self::space_idx(space);
        let (crypto, stream) = self.engine.retransmit_ranges(lost);
        self.pending_retransmit[idx].0.extend(crypto);
        self.pending_retransmit[idx].1.extend(stream);
        if lost.iter().any(|p| self.stream_fin_pns.contains(&p.packet_number)) {
            self.stream_fin_requested = true;
            self.stream_fin_sent = false;
        }
    }

    fn encode_ack(&self, space: PnSpace, payload: &mut Vec<u8>) {
        let idx = Self::space_idx(space);
        let ranges: Vec<(u64, u64)> = self.received[idx]
            .ranges()
            .iter()
            .rev()
            .take(ACK_RANGES)
            .map(|&(lo, hi)| (lo, hi - 1))
            .collect();
        if ranges.is_empty() {
            return;
        }
        let frame = AckFrame {
            largest_ack: ranges[0].1,
            ack_delay_us: 0,
            ranges,
        };
        frame.encode(payload).expect("ACK ranges well-formed");
    }

    /// Build this moment's outgoing datagrams per space: retransmissions
    /// first (exempt from the congestion window), then new CRYPTO/stream
    /// data (new data bounded by IW10 packets or the configured byte
    /// window), with the pending ACK piggybacked on the first datagram
    /// of the space.
    fn take_outgoing(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = std::mem::take(&mut self.out_queue);
        for space in [PnSpace::Initial, PnSpace::Handshake, PnSpace::ApplicationData] {
            let idx = Self::space_idx(space);
            if self.send_keys[idx].is_none() {
                continue;
            }
            let long = space != PnSpace::ApplicationData;
            let header_overhead = if long { 32 } else { 16 };
            let budget = DATAGRAM_CAP - header_overhead - AEAD_TAG;
            let frame_overhead = if long { 17 } else { 18 };
            let mut ack_to_send = self.pending_ack[idx];
            let mut retrans = std::mem::take(&mut self.pending_retransmit[idx]);
            let mut probe = self.probe_pending[idx];
            loop {
                let mut payload: Vec<u8> = Vec::with_capacity(budget);
                let mut carried_crypto: Vec<ByteRange> = Vec::new();
                let mut carried_stream: Vec<ByteRange> = Vec::new();
                let mut carried_retransmit = false;
                let mut carried_new = false;
                let mut carried_fin = false;
                if ack_to_send {
                    self.encode_ack(space, &mut payload);
                    ack_to_send = false;
                }
                while let Some(range) = retrans.0.first().copied() {
                    let avail = budget
                        .saturating_sub(payload.len())
                        .saturating_sub(frame_overhead);
                    if avail == 0 {
                        break;
                    }
                    retrans.0.remove(0);
                    let take = ((range.1 - range.0) as usize).min(avail);
                    let piece = (range.0, range.0 + take as u64);
                    if range.1 > piece.1 {
                        retrans.0.insert(0, (piece.1, range.1));
                    }
                    payload.push(0x06);
                    varint::encode(piece.0, &mut payload).expect("offset fits a varint");
                    varint::encode(take as u64, &mut payload).expect("length fits a varint");
                    payload.extend_from_slice(
                        &self.crypto_out[idx].1[piece.0 as usize..piece.1 as usize],
                    );
                    carried_crypto.push(piece);
                    carried_retransmit = true;
                }
                if space == PnSpace::ApplicationData {
                    while let Some(range) = retrans.1.first().copied() {
                        let avail = budget
                            .saturating_sub(payload.len())
                            .saturating_sub(frame_overhead);
                        if avail == 0 {
                            break;
                        }
                        retrans.1.remove(0);
                        let take = ((range.1 - range.0) as usize).min(avail);
                        let piece = (range.0, range.0 + take as u64);
                        if range.1 > piece.1 {
                            retrans.1.insert(0, (piece.1, range.1));
                        }
                        let frame = StreamFrame {
                            stream_id: STREAM_ID,
                            offset: piece.0,
                            fin: false,
                            data: self.stream_out.1[piece.0 as usize..piece.1 as usize].to_vec(),
                        };
                        frame.encode(&mut payload).expect("payload budget held");
                        carried_stream.push(piece);
                        carried_retransmit = true;
                    }
                }
                let in_flight = self.engine.unacked_in_flight(space);
                let window_ok = match self.appdata_window_bytes {
                    None => in_flight < IW10,
                    Some(w) => space != PnSpace::ApplicationData
                        || (self.unacked_stream_bytes(space) < w),
                };
                if window_ok && self.crypto_out[idx].0 < self.crypto_out[idx].1.len() as u64 {
                    let offset = self.crypto_out[idx].0;
                    let remaining = &self.crypto_out[idx].1[offset as usize..];
                    let take = remaining
                        .len()
                        .min(budget.saturating_sub(payload.len() + frame_overhead));
                    if take > 0 {
                        payload.push(0x06);
                        varint::encode(offset, &mut payload).expect("offset fits a varint");
                        varint::encode(take as u64, &mut payload)
                            .expect("length fits a varint");
                        payload.extend_from_slice(&remaining[..take]);
                        carried_crypto.push((offset, offset + take as u64));
                        self.crypto_out[idx].0 = offset + take as u64;
                        carried_new = true;
                    }
                }
                let stream_data_pending = self.stream_out.0 < self.stream_out.1.len() as u64;
                if space == PnSpace::ApplicationData
                    && self.handshake_confirmed
                    && window_ok
                    && stream_data_pending
                {
                    let offset = self.stream_out.0;
                    let remaining = &self.stream_out.1[offset as usize..];
                    let take = remaining
                        .len()
                        .min(budget.saturating_sub(payload.len() + frame_overhead));
                    if take > 0 {
                        let end = offset + take as u64;
                        // Attach the FIN to the final data chunk when it
                        // completes the stream this moment.
                        let fin = self.stream_fin_requested
                            && end == self.stream_out.1.len() as u64;
                        let frame = StreamFrame {
                            stream_id: STREAM_ID,
                            offset,
                            fin,
                            data: remaining[..take].to_vec(),
                        };
                        frame.encode(&mut payload).expect("payload budget held");
                        carried_stream.push((offset, end));
                        self.stream_out.0 = end;
                        carried_new = true;
                        if fin {
                            carried_fin = true;
                        }
                    }
                }
                // FIN-only frame: all data has left, the FIN is
                // requested but never carried (or its carrier was lost
                // and only the FIN remains to resend).
                if space == PnSpace::ApplicationData
                    && self.handshake_confirmed
                    && self.stream_fin_requested
                    && !self.stream_fin_sent
                    && !stream_data_pending
                    && budget.saturating_sub(payload.len()) >= 3
                {
                    let frame = StreamFrame {
                        stream_id: STREAM_ID,
                        offset: self.stream_out.1.len() as u64,
                        fin: true,
                        data: Vec::new(),
                    };
                    frame.encode(&mut payload).expect("payload budget held");
                    carried_fin = true;
                }
                if payload.is_empty() {
                    if probe {
                        payload.push(0x01); // PING: ack-eliciting probe
                        probe = false;
                    } else {
                        break;
                    }
                }
                let is_ping_probe = !carried_retransmit && !carried_new && payload[0] == 0x01;
                let ack_eliciting = carried_new || carried_retransmit || is_ping_probe;
                let (dcid, scid) = self.addressing(space);
                let largest_acked = self.engine.largest_acked(space);
                let packet = {
                    let keys = self.send_keys[idx].as_mut().expect("checked above");
                    build_packet(
                        keys,
                        largest_acked,
                        long,
                        Self::packet_type(space),
                        &dcid,
                        &scid,
                        &[],
                        &payload,
                    )
                };
                let pn = self.send_keys[idx]
                    .as_ref()
                    .map_or(0, |k| k.next_pn - 1);
                if carried_retransmit || is_ping_probe {
                    self.retransmission_counts[idx] += 1;
                }
                if carried_fin {
                    self.stream_fin_sent = true;
                    self.stream_fin_offset = self.stream_out.1.len() as u64;
                    self.stream_fin_pns.push(pn);
                }
                if space == PnSpace::Handshake && self.is_client && !carried_crypto.is_empty() {
                    self.fin_pns.push(pn);
                }
                self.engine.on_packet_sent(
                    space,
                    pn,
                    now_ms,
                    ack_eliciting,
                    carried_crypto,
                    carried_stream,
                );
                out.push(packet);
                if !carried_retransmit && !carried_new && !probe && !carried_fin {
                    break;
                }
            }
            // ACK-only datagram: when this space has an ACK pending but
            // no data could be built (the congestion window is closed, or
            // nothing is queued), the ACK still has to LEAVE — piggyback-
            // only ACKs deadlock against the peer's own window (the peer
            // needs our ACK to free its in-flight cap; we need the peer's
            // ACK to reopen ours). ACK frames are not ack-eliciting (RFC
            // 9000 §B: an ACK-only packet does not elicit an ACK), which
            // is exactly the right shape here.
            if ack_to_send {
                let mut payload: Vec<u8> = Vec::new();
                self.encode_ack(space, &mut payload);
                if !payload.is_empty() {
                    let (dcid, scid) = self.addressing(space);
                    let largest_acked = self.engine.largest_acked(space);
                    let packet = {
                        let keys = self.send_keys[idx].as_mut().expect("checked above");
                        build_packet(
                            keys,
                            largest_acked,
                            long,
                            Self::packet_type(space),
                            &dcid,
                            &scid,
                            &[],
                            &payload,
                        )
                    };
                    out.push(packet);
                    ack_to_send = false;
                }
            }
            self.pending_ack[idx] = ack_to_send;
            self.pending_retransmit[idx] = retrans;
            self.probe_pending[idx] = probe;
        }
        out
    }

    /// Bytes of stream data sent and not yet acknowledged in `space`
    /// (the byte-window congestion seam; ranges may overlap across
    /// retransmissions, which is conservative for a cwnd bound).
    fn unacked_stream_bytes(&self, space: PnSpace) -> u64 {
        self.engine
            .unacked_packets(space)
            .iter()
            .map(|p| p.stream_ranges.iter().map(|r| r.1 - r.0).sum::<u64>())
            .sum()
    }

    /// Queue a pure-ACK datagram in `space` (used right before a key
    /// discard so the peer's data is still acknowledged).
    fn queue_ack_only(&mut self, space: PnSpace) {
        let idx = Self::space_idx(space);
        let mut payload = Vec::new();
        self.encode_ack(space, &mut payload);
        if payload.is_empty() {
            return;
        }
        let (dcid, scid) = self.addressing(space);
        let largest_acked = self.engine.largest_acked(space);
        let long = space != PnSpace::ApplicationData;
        let packet = {
            let keys = self.send_keys[idx].as_mut().expect("send keys present");
            build_packet(
                keys,
                largest_acked,
                long,
                Self::packet_type(space),
                &dcid,
                &scid,
                &[],
                &payload,
            )
        };
        self.out_queue.push(packet);
        self.pending_ack[idx] = false;
    }

    /// The scripted profile handshake (module doc): who queues which
    /// flight when, and the key discards. Flight SIZES come from
    /// `RelayScript`; flight BYTES are HKDF-derived (real crypto).
    fn run_script(&mut self) {
        if self.is_client {
            let server_initial_done =
                self.crypto_rx[0].delivered() >= self.script.server_initial as u64;
            let server_handshake_done =
                self.crypto_rx[1].delivered() >= self.script.server_handshake as u64;
            if server_initial_done
                && server_handshake_done
                && self.crypto_out[1].1.is_empty()
            {
                // Ack the server's Initial and Handshake CRYPTO before
                // the key discards: the ACKs must ride packets of their
                // own number spaces.
                if self.pending_ack[0] {
                    self.queue_ack_only(PnSpace::Initial);
                }
                if self.pending_ack[1] {
                    self.queue_ack_only(PnSpace::Handshake);
                }
                self.crypto_out[1] = {
                    let secret = self.profile_secret;
                    (
                        0,
                        flight_bytes(
                            &secret,
                            b"holo relay profile v1 c-hs",
                            self.script.client_handshake,
                        ),
                    )
                };
                self.handshake_confirmed = true;
                self.fin_pending_discard = true;
            }
            // The FIN must actually LEAVE in a Handshake packet before
            // the keys are dropped (take_outgoing skips spaces whose
            // send keys are gone), so the discard waits until the FIN
            // transcript is acknowledged (§4.1.2: keys are discarded
            // once confirmation is established).
            if self.fin_pending_discard && self.fin_acked {
                self.fin_pending_discard = false;
                self.engine.discard_space(PnSpace::Initial);
                self.engine.discard_space(PnSpace::Handshake);
                self.send_keys[0] = None;
                self.recv_keys[0] = None;
                self.send_keys[1] = None;
                self.recv_keys[1] = None;
            }
        } else {
            if self.crypto_out[0].1.is_empty() && self.crypto_rx[0].delivered() > 0 {
                let secret = self.profile_secret;
                self.crypto_out[0] = (
                    0,
                    flight_bytes(
                        &secret,
                        b"holo relay profile v1 s-init",
                        self.script.server_initial,
                    ),
                );
            }
            if self.crypto_out[1].1.is_empty()
                && self.crypto_rx[0].delivered() >= self.script.client_initial as u64
            {
                let secret = self.profile_secret;
                self.crypto_out[1] = (
                    0,
                    flight_bytes(
                        &secret,
                        b"holo relay profile v1 s-hs",
                        self.script.server_handshake,
                    ),
                );
            }
            if !self.handshake_confirmed
                && self.crypto_rx[1].delivered() >= self.script.client_handshake as u64
            {
                if self.pending_ack[0] {
                    self.queue_ack_only(PnSpace::Initial);
                }
                if self.pending_ack[1] {
                    self.queue_ack_only(PnSpace::Handshake);
                }
                self.handshake_confirmed = true;
                self.engine.discard_space(PnSpace::Initial);
                self.engine.discard_space(PnSpace::Handshake);
                self.send_keys[0] = None;
                self.recv_keys[0] = None;
                self.send_keys[1] = None;
                self.recv_keys[1] = None;
            }
        }
    }

    /// Deliver the contiguous stream prefix to `stream_delivered`.
    fn drain_stream(&mut self) {
        let delivered = self.stream_rx.take();
        if !delivered.is_empty() {
            self.stream_delivered_total += delivered.len() as u64;
            self.stream_delivered.extend_from_slice(&delivered);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exchange datagrams between two RelayConns over an in-memory
    /// LOSSLESS link with a logical clock (the lossy-link harness covers
    /// the lossy case; this pins the lossless happy path incl. FIN/EOF).
    fn pump(client: &mut RelayConn, server: &mut RelayConn, now: u64) {
        for d in client.poll_transmit(now) {
            server.on_datagram(&d, now);
        }
        for d in server.poll_transmit(now) {
            client.on_datagram(&d, now);
        }
    }

    #[test]
    fn relay_conn_lossless_echo_and_fin_eof() {
        let secret = [0x11u8; 32];
        let mut client = RelayConn::client(RelayConfig {
            is_client: true,
            dcid: vec![1, 2, 3, 4, 5, 6, 7, 8],
            client_scid: vec![9, 9, 9, 9, 9, 9, 9, 9],
            server_scid: vec![7, 7, 7, 7, 7, 7, 7, 7],
            profile_secret: secret,
            script: RelayScript::default(),
            stream_out: Vec::new(),
        });
        let mut server = RelayConn::server(RelayConfig::server(
            secret,
            vec![7, 7, 7, 7, 7, 7, 7, 7],
            RelayScript::default(),
        ));
        // Establish.
        let mut now = 1u64;
        for _ in 0..200 {
            pump(&mut client, &mut server, now);
            now += 1;
            if client.is_established() && server.is_established() {
                break;
            }
        }
        assert!(client.is_established(), "client did not confirm the handshake");
        assert!(server.is_established(), "server did not confirm the handshake");
        // The client streams data; the server delivers it contiguously.
        // stream_take drains the buffer, so every take must be KEPT.
        let payload: Vec<u8> = (0..64u32).map(|i| (i * 7 % 251) as u8).collect();
        client.stream_send(&payload);
        let mut delivered = Vec::new();
        for _ in 0..100 {
            pump(&mut client, &mut server, now);
            now += 1;
            delivered.extend_from_slice(&server.stream_take());
            if delivered.len() >= payload.len() {
                break;
            }
        }
        assert_eq!(delivered, payload, "stream data must arrive byte-exact");
        assert!(!client.stream_eof());
        assert!(!server.stream_eof());
        // FIN: client closes; the server sees EOF; the FIN is acked.
        client.close_stream();
        let mut fin_acked = false;
        for _ in 0..100 {
            pump(&mut client, &mut server, now);
            now += 1;
            fin_acked |= client.stream_fin_acked();
            if server.stream_eof() && fin_acked {
                break;
            }
        }
        assert!(fin_acked, "the FIN must be acknowledged");
        assert!(server.stream_eof(), "the peer must observe EOF after the FIN");
        // The server echoes everything back then closes; the client sees
        // EOF after receiving the echo.
        server.stream_send(&delivered);
        server.close_stream();
        let mut echoed = Vec::new();
        for _ in 0..200 {
            pump(&mut client, &mut server, now);
            now += 1;
            echoed.extend_from_slice(&client.stream_take());
            if client.stream_eof() {
                break;
            }
        }
        assert_eq!(echoed, payload, "the echo must arrive byte-exact");
        assert!(client.stream_eof(), "the client must observe EOF after the echo FIN");
    }

    #[test]
    fn relay_conn_server_derives_initial_keys_from_first_packet() {
        // The server is constructed WITHOUT any Initial keys; the first
        // client datagram must bring the connection up.
        let secret = [0x22u8; 32];
        let dcid = vec![0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let mut client = RelayConn::client(RelayConfig {
            is_client: true,
            dcid: dcid.clone(),
            client_scid: vec![0xc0, 1, 2, 3, 4, 5, 6, 7],
            server_scid: vec![0xf0, 7, 6, 5, 4, 3, 2, 1],
            profile_secret: secret,
            script: RelayScript::default(),
            stream_out: Vec::new(),
        });
        let mut server = RelayConn::server(RelayConfig::server(
            secret,
            vec![0xf0, 7, 6, 5, 4, 3, 2, 1],
            RelayScript::default(),
        ));
        let mut now = 1u64;
        for _ in 0..200 {
            pump(&mut client, &mut server, now);
            now += 1;
            if client.is_established() && server.is_established() {
                break;
            }
        }
        assert!(
            client.is_established() && server.is_established(),
            "the server must derive Initial keys from the first packet's DCID"
        );
    }
}
