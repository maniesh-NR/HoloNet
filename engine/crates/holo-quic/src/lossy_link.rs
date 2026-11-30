//! The seeded lossy-link harness + the simulated client/server endpoints
//! that exercise loss recovery end-to-end — S3 layer 6, TEST-ONLY
//! (`cfg(test)`; docs/S3-TEST-PLAN.md §Layer 6).
//!
//! Everything in here is deterministic: the lossy link derives its
//! drop/reorder decisions ONLY from the seed (one global LCG stream,
//! consumed chronologically as datagrams are injected — c2s batch first,
//! then s2c, each round), the logical clock advances exactly 1 ms per
//! round, and no wall clock or OS randomness is read anywhere.
//!
//! Honesty boundary (interop-observable framing only): the TLS key
//! schedule is SCRIPTED — holo-tls wiring is layer 7. The Initial keys
//! are the real RFC 9001 §5.2 derivation from the shared DCID; the
//! Handshake/1-RTT packet-protection secrets stand in for the TLS
//! traffic secrets and are derived deterministically from the Initial
//! secret through the same §5.1 HKDF-Expand-Label machinery. The
//! "handshake transcript" is scripted byte patterns, so this harness
//! asserts QUIC transport behavior (loss recovery, reassembly,
//! retransmit-only-unacked), never TLS behavior.
//!
//! In-flight bounding: holo-net's CUBIC is `Instant`-based and cannot be
//! driven by the injected logical clock without breaking the pinned
//! determinism rule, so the harness bounds new in-flight datagrams per
//! packet number space at the RFC 6928 IW10 initial window (CUBIC's
//! starting cwnd); retransmissions are exempt. CUBIC wiring stays with
//! layer 7's real loopback relay, where wall-clock time is available.

use crate::crypto::{parse_crypto_frame, CryptoBuffer};
use crate::frames::{AckFrame, StreamFrame};
use crate::header::{LongHeader, LongPacketType, PnWindow, ShortHeader, VERSION_1};
use crate::loss::{ByteRange, LossEngine, PnSpace, RangeSet};
use crate::varint;
use crate::{Error, Result};
use holo_crypto::quic as qc;
use holo_crypto::{gcm, sha256, tls13};

/// The pinned LCG (docs/S3-TEST-PLAN.md §Layer 6): Knuth MMIX constants,
/// decision value = top 32 bits of the advanced state.
pub struct Lcg {
    state: u64,
}

impl Lcg {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advance the state once and return the decision value (top 32
    /// bits).
    pub fn draw(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.state >> 32
    }
}

/// One datagram's lossy-link decisions (drawn per datagram in send
/// order; two draws: drop first, then reorder).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub drop: bool,
    pub swap_with_next: bool,
}

/// Derive the decision list for `datagram_count` datagrams from the seed
/// ONLY — no feedback from contents, sizes, or timing.
pub fn derive_decisions(seed: u64, datagram_count: usize) -> Vec<Decision> {
    let mut lcg = Lcg::new(seed);
    (0..datagram_count)
        .map(|_| {
            let drop = lcg.draw() % 100 < 10;
            let swap_with_next = lcg.draw() % 100 < 5;
            Decision {
                drop,
                swap_with_next,
            }
        })
        .collect()
}

/// Reorder-window size (pinned: pairwise reorder per 200-datagram
/// window; swaps never cross a window boundary).
const WINDOW: u64 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeliveryTrace {
    direction: Direction,
    /// Per-direction base index of this batch.
    base: u64,
    batch_len: usize,
    /// Original batch indices in delivery order.
    delivered: Vec<usize>,
    /// Original batch indices dropped.
    dropped: Vec<usize>,
}

/// The lossy link: consumes decisions from ONE chronological LCG stream
/// and applies them per direction. A swap decision on datagram i
/// exchanges positions i and i+1 of the delivery sequence as scanned in
/// send order; a dropped datagram is removed wherever it ended up.
struct Link {
    lcg: Lcg,
    counters: [u64; 2],
    trace: Vec<DeliveryTrace>,
    dropped: usize,
    reordered: usize,
}

impl Link {
    fn new(seed: u64) -> Self {
        Self {
            lcg: Lcg::new(seed),
            counters: [0, 0],
            trace: Vec::new(),
            dropped: 0,
            reordered: 0,
        }
    }

    fn deliver(&mut self, direction: Direction, batch: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let dir_idx = match direction {
            Direction::ClientToServer => 0,
            Direction::ServerToClient => 1,
        };
        let n = batch.len();
        let base = self.counters[dir_idx];
        self.counters[dir_idx] += n as u64;
        let mut decisions = Vec::with_capacity(n);
        for _ in 0..n {
            let drop = self.lcg.draw() % 100 < 10;
            let swap_with_next = self.lcg.draw() % 100 < 5;
            decisions.push(Decision {
                drop,
                swap_with_next,
            });
        }
        let mut seq: Vec<usize> = (0..n).collect();
        for i in 0..n {
            if decisions[i].swap_with_next
                && i + 1 < n
                && (base + i as u64) % WINDOW != WINDOW - 1
            {
                seq.swap(i, i + 1);
                self.reordered += 1;
            }
        }
        let dropped: Vec<usize> = (0..n).filter(|&orig| decisions[orig].drop).collect();
        let delivered: Vec<usize> = seq
            .iter()
            .copied()
            .filter(|&orig| !decisions[orig].drop)
            .collect();
        self.dropped += dropped.len();
        self.trace.push(DeliveryTrace {
            direction,
            base,
            batch_len: n,
            delivered: delivered.clone(),
            dropped,
        });
        delivered
            .into_iter()
            .map(|orig| batch[orig].clone())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Packet protection (build/parse) over holo-crypto primitives
// ---------------------------------------------------------------------------

/// Per-space packet-protection state.
struct SpaceKeys {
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

const DATAGRAM_CAP: usize = 1200;
const AEAD_TAG: usize = 16;
/// In-flight datagram cap for NEW data per space (IW10; see module doc).
const IW10: usize = 10;
const STREAM_ID: u64 = 0;
/// Maximum ACK ranges carried per ACK frame.
const ACK_RANGES: usize = 8;
/// Deterministic bound on simulated rounds before the exchange is
/// declared non-convergent (an honest test failure).
const MAX_ROUNDS: u64 = 100_000;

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
fn header_prefix(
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
fn build_packet(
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

struct ParsedPacket {
    space: PnSpace,
    pn: u64,
    payload: Vec<u8>,
}

/// Parse and decrypt one datagram (header-protection removal → pn decode
/// through the receive window → AEAD). Fails closed on any protection
/// error (RFC 9001 §5.5).
#[allow(clippy::type_complexity)]
fn parse_packet(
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
// Simulated endpoints
// ---------------------------------------------------------------------------

/// Scripted "TLS" transcript sizes (see the module honesty boundary) —
/// chosen to force multi-packet CRYPTO flights in every space.
const CLIENT_INITIAL_TRANSCRIPT: usize = 1800;
const SERVER_INITIAL_TRANSCRIPT: usize = 600;
const SERVER_HANDSHAKE_TRANSCRIPT: usize = 2600;
const CLIENT_HANDSHAKE_TRANSCRIPT: usize = 80;
const WORKLOAD_BYTES: usize = 100 * 1024;
const WORKLOAD_PATTERN: u8 = 0xA5;

const CLIENT_DCID: [u8; 8] = 0x8394c8f03e515708u64.to_be_bytes(); // RFC 9001 A.1
const SERVER_SCID: [u8; 8] = 0xf067a5502a4262b5u64.to_be_bytes(); // RFC 9001 A.3
const CLIENT_SCID: [u8; 8] = 0xc001d0c5a17d4b16u64.to_be_bytes();

struct Endpoint {
    is_client: bool,
    send_keys: [Option<SpaceKeys>; 3],
    recv_keys: [Option<SpaceKeys>; 3],
    engine: LossEngine,
    /// CRYPTO data queued per space: (next offset to send, transcript).
    crypto_out: [(u64, Vec<u8>); 3],
    /// CRYPTO reassembly per space (offsets restart per space, §7.5).
    crypto_rx: [CryptoBuffer; 3],
    /// Stream data queued for sending: (next offset, bytes).
    stream_out: (u64, Vec<u8>),
    /// Stream reassembly (offset-ordered, same algorithm as CRYPTO).
    stream_rx: CryptoBuffer,
    stream_delivered: Vec<u8>,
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
    /// until the FIN transcript is acknowledged (§4.1.2/§4.9.2: keys are
    /// discarded only after confirmation is safely established).
    fin_pending_discard: bool,
    /// Client only: packet numbers whose datagrams carried FIN CRYPTO
    /// data (the FIN may be re-sent under new packet numbers, and
    /// `acked_crypto` spans all spaces, so acknowledgment is tracked by
    /// packet number here).
    fin_pns: Vec<u64>,
    fin_acked: bool,
}

impl Endpoint {
    fn new(is_client: bool, initial_secret: &[u8; 32], workload: Vec<u8>) -> Self {
        let client_secret = qc::client_initial_secret(initial_secret);
        let server_secret = qc::server_initial_secret(initial_secret);
        let own_secret = if is_client { &client_secret } else { &server_secret };
        let peer_secret = if is_client { &server_secret } else { &client_secret };
        let own_handshake = tls13::hkdf_expand_label(own_secret, b"sim handshake", b"", 32);
        let own_app = tls13::hkdf_expand_label(own_secret, b"sim 1rtt", b"", 32);
        let peer_handshake = tls13::hkdf_expand_label(peer_secret, b"sim handshake", b"", 32);
        let peer_app = tls13::hkdf_expand_label(peer_secret, b"sim 1rtt", b"", 32);
        let stream_out = if is_client { (0, workload) } else { (0, Vec::new()) };
        Self {
            is_client,
            send_keys: [
                Some(SpaceKeys::new(own_secret)),
                Some(SpaceKeys::new(&own_handshake)),
                Some(SpaceKeys::new(&own_app)),
            ],
            recv_keys: [
                // §5.2: both secrets derive from the shared DCID — Initial
                // packets from the peer are protected with the PEER's
                // client/server initial secret.
                Some(SpaceKeys::new(peer_secret)),
                Some(SpaceKeys::new(&peer_handshake)),
                Some(SpaceKeys::new(&peer_app)),
            ],
            engine: LossEngine::new(),
            crypto_out: core::array::from_fn(|_| (0u64, Vec::new())),
            crypto_rx: [CryptoBuffer::new(), CryptoBuffer::new(), CryptoBuffer::new()],
            stream_out,
            stream_rx: CryptoBuffer::with_cap(256 * 1024),
            stream_delivered: Vec::new(),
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
        }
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
                CLIENT_DCID.to_vec()
            } else {
                SERVER_SCID.to_vec()
            };
            (dcid, CLIENT_SCID.to_vec())
        } else {
            (CLIENT_SCID.to_vec(), SERVER_SCID.to_vec())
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

    /// Build this round's outgoing datagrams per space: retransmissions
    /// first (exempt from the in-flight cap), then new CRYPTO/stream
    /// data (new data capped at IW10), with the pending ACK piggybacked
    /// on the first datagram of the space.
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
                if in_flight < IW10
                    && self.crypto_out[idx].0 < self.crypto_out[idx].1.len() as u64
                {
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
                if space == PnSpace::ApplicationData
                    && self.handshake_confirmed
                    && in_flight < IW10
                    && self.stream_out.0 < self.stream_out.1.len() as u64
                {
                    let offset = self.stream_out.0;
                    let remaining = &self.stream_out.1[offset as usize..];
                    let take = remaining
                        .len()
                        .min(budget.saturating_sub(payload.len() + frame_overhead));
                    if take > 0 {
                        let frame = StreamFrame {
                            stream_id: STREAM_ID,
                            offset,
                            fin: false,
                            data: remaining[..take].to_vec(),
                        };
                        frame.encode(&mut payload).expect("payload budget held");
                        carried_stream.push((offset, offset + take as u64));
                        self.stream_out.0 = offset + take as u64;
                        carried_new = true;
                    }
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
                if !carried_retransmit && !carried_new && !probe {
                    break;
                }
            }
            self.pending_ack[idx] = ack_to_send;
            self.pending_retransmit[idx] = retrans;
            self.probe_pending[idx] = probe;
        }
        out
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

    /// Process delivered datagrams, then run the scripted handshake
    /// steps.
    fn process(&mut self, arrivals: &[Vec<u8>], now_ms: u64) {
        for packet in arrivals {
            let parsed = match parse_packet(packet, &mut self.recv_keys, CLIENT_SCID.len()) {
                Ok(p) => p,
                Err(_) => continue, // fail-closed discard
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
                        }
                        Err(_) => break,
                    },
                    // (ACK handler patched below: A.7 runs loss detection
                    // on every ACK, so newly lost packets must be queued
                    // for retransmission here.)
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
    }

    /// The scripted "TLS" handshake (module doc): who queues which
    /// transcript chunk when, and the key discards.
    fn run_script(&mut self) {
        if self.is_client {
            let server_initial_done =
                self.crypto_rx[0].delivered() >= SERVER_INITIAL_TRANSCRIPT as u64;
            let server_handshake_done =
                self.crypto_rx[1].delivered() >= SERVER_HANDSHAKE_TRANSCRIPT as u64;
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
                self.crypto_out[1] = (0, vec![0xC4; CLIENT_HANDSHAKE_TRANSCRIPT]);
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
                self.crypto_out[0] = (0, vec![0xC2; SERVER_INITIAL_TRANSCRIPT]);
            }
            if self.crypto_out[1].1.is_empty()
                && self.crypto_rx[0].delivered() >= CLIENT_INITIAL_TRANSCRIPT as u64
            {
                self.crypto_out[1] = (0, vec![0xC3; SERVER_HANDSHAKE_TRANSCRIPT]);
            }
            if !self.handshake_confirmed
                && self.crypto_rx[1].delivered() >= CLIENT_HANDSHAKE_TRANSCRIPT as u64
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
            self.stream_delivered.extend_from_slice(&delivered);
        }
    }
}

/// End-to-end outcome of one simulated exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimResult {
    pub rounds: u64,
    pub dropped: usize,
    pub reordered: usize,
    pub client_app_retransmissions: u64,
    pub client_initial_retransmissions: u64,
    pub client_handshake_retransmissions: u64,
    pub server_initial_retransmissions: u64,
    pub server_handshake_retransmissions: u64,
    pub delivered_stream_sha256: [u8; 32],
}

/// Run the full client exchange (handshake + the 100 KB workload) over
/// the seeded lossy link. Deterministic for a fixed seed.
pub fn run_lossy_exchange(seed: u64, workload: &[u8]) -> SimResult {
    assert_eq!(workload.len(), WORKLOAD_BYTES);
    let initial_secret = qc::initial_secret(&CLIENT_DCID);
    let mut client = Endpoint::new(true, &initial_secret, workload.to_vec());
    let mut server = Endpoint::new(false, &initial_secret, Vec::new());
    client.crypto_out[0] = (0, vec![0xC1; CLIENT_INITIAL_TRANSCRIPT]);
    let mut link = Link::new(seed);
    let mut rounds = 0u64;
    for round in 1..=MAX_ROUNDS {
        rounds = round;
        let now = round;
        client.on_timers(now);
        server.on_timers(now);
        let c2s = client.take_outgoing(now);
        let to_server = link.deliver(Direction::ClientToServer, c2s);
        server.process(&to_server, now);
        let s2c = server.take_outgoing(now);
        let to_client = link.deliver(Direction::ServerToClient, s2c);
        client.process(&to_client, now);
        let converged = client.handshake_confirmed
            && server.handshake_confirmed
            && server.stream_delivered.len() == WORKLOAD_BYTES
            && client.engine.unacked_in_flight(PnSpace::ApplicationData) == 0
            && client.engine.unacked_in_flight(PnSpace::Handshake) == 0;
        if converged {
            break;
        }
    }
    assert!(
        client.handshake_confirmed && server.handshake_confirmed,
        "lossy-link exchange did not complete the handshake in {rounds} rounds"
    );
    assert_eq!(
        server.stream_delivered.len(),
        WORKLOAD_BYTES,
        "lossy-link exchange did not deliver the workload in {rounds} rounds"
    );
    SimResult {
        rounds,
        dropped: link.dropped,
        reordered: link.reordered,
        client_app_retransmissions: client.retransmission_counts[2],
        client_initial_retransmissions: client.retransmission_counts[0],
        client_handshake_retransmissions: client.retransmission_counts[1],
        server_initial_retransmissions: server.retransmission_counts[0],
        server_handshake_retransmissions: server.retransmission_counts[1],
        delivered_stream_sha256: sha256::digest(&server.stream_delivered),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Pinned values (docs/S3-TEST-PLAN.md §Layer 6): the LCG stream was
    // independently recomputed in Python (mod-2^64 arithmetic) when the
    // layer-6 plan was drafted — seed 42, first 20 decision values:
    // 0x91778aed 0x39b7f8a5 0x69afc5a5 0xa161c43f 0xae1e2aac 0x06b6f019
    // 0x05921db2 0x27074b2d 0x79557f7c 0x06593f7b 0x5b541b11 0x8765f02d
    // 0xeba3f0c4 0x5396a2e4 0xcbbefa59 0x6410386b 0xc9d01b05 0x1133a8b6
    // 0x6bf6b203 0xb51dac10. Among the first 86 datagrams' DROP
    // decisions the pinned firings are datagrams
    // {6, 15, 41, 44, 49, 62, 64, 82} (1-indexed) and the REORDER
    // firings are datagrams {77, 81}.

    #[test]
    fn lossy_link_lcg_stream_matches_pinned_values() {
        let mut lcg = Lcg::new(42);
        let pinned: [u64; 20] = [
            0x91778aed, 0x39b7f8a5, 0x69afc5a5, 0xa161c43f, 0xae1e2aac, 0x06b6f019,
            0x05921db2, 0x27074b2d, 0x79557f7c, 0x06593f7b, 0x5b541b11, 0x8765f02d,
            0xeba3f0c4, 0x5396a2e4, 0xcbbefa59, 0x6410386b, 0xc9d01b05, 0x1133a8b6,
            0x6bf6b203, 0xb51dac10,
        ];
        for expected in pinned {
            assert_eq!(lcg.draw(), expected, "LCG stream diverged from the pinned values");
        }
        let decisions = derive_decisions(42, 86);
        assert_eq!(decisions.len(), 86);
        let dropped: Vec<usize> = decisions
            .iter()
            .enumerate()
            .filter(|(_, d)| d.drop)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(dropped, vec![5, 14, 40, 43, 48, 61, 63, 81]);
        let swapped: Vec<usize> = decisions
            .iter()
            .enumerate()
            .filter(|(_, d)| d.swap_with_next)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(swapped, vec![76, 80]);
        let other = derive_decisions(43, 86);
        assert_ne!(other[0], decisions[0], "seed 43 diverges at the first decision");
    }

    #[test]
    fn lossy_link_determinism_same_seed_same_decision_list() {
        assert_eq!(derive_decisions(42, 1000), derive_decisions(42, 1000));
        assert_ne!(derive_decisions(42, 1000), derive_decisions(43, 1000));
        // The LINK is content-blind: identical schedules with different
        // datagram contents and lengths produce identical delivery
        // traces.
        let mut a = Link::new(42);
        let mut b = Link::new(42);
        let sizes = [3usize, 1, 4, 1, 5, 9, 2, 6];
        for round in 0..25usize {
            let n = sizes[round % sizes.len()];
            let ca: Vec<Vec<u8>> = (0..n).map(|i| vec![0x11u8; 40 + i]).collect();
            let cb: Vec<Vec<u8>> = (0..n).map(|i| vec![0x22u8; 900 + i * 7]).collect();
            let sa: Vec<Vec<u8>> = (0..n).map(|i| vec![0x33u8; 13 + i]).collect();
            let sb: Vec<Vec<u8>> = (0..n).map(|_| vec![0x44u8; 1200]).collect();
            let ta = a.deliver(Direction::ClientToServer, ca);
            let tb = b.deliver(Direction::ClientToServer, cb);
            assert_eq!(ta.len(), tb.len(), "delivery counts diverged");
            let ta = a.deliver(Direction::ServerToClient, sa);
            let tb = b.deliver(Direction::ServerToClient, sb);
            assert_eq!(ta.len(), tb.len(), "delivery counts diverged");
        }
        assert_eq!(a.trace, b.trace, "same seed must give the same decision list");
        assert!(a.dropped > 0, "the pinned profile must exercise drops");
        assert!(a.reordered > 0, "the pinned profile must exercise reorders");
    }

    #[test]
    fn lossy_link_seed42_100kb_handshake_and_stream() {
        let workload = vec![WORKLOAD_PATTERN; WORKLOAD_BYTES];
        let expected_sha = sha256::digest(&workload);
        let first = run_lossy_exchange(42, &workload);
        assert_eq!(
            first.delivered_stream_sha256, expected_sha,
            "the workload must arrive byte-exact (asserted by content hash)"
        );
        assert!(first.client_handshake_retransmissions <= 3); // 3 x ideal(1)
        assert!(first.server_handshake_retransmissions <= 9); // 3 x ideal(3)
        assert!(first.client_initial_retransmissions <= 6); // 3 x ideal(2)
        assert!(first.server_initial_retransmissions <= 3); // 3 x ideal(1)
        assert!(
            first.client_app_retransmissions <= 258,
            "pinned ceiling: 3 x ideal(86) = 258 retransmissions"
        );
        assert!(first.dropped > 0 && first.reordered > 0);
        // Same seed -> the SAME run (rounds, losses, retransmissions).
        let second = run_lossy_exchange(42, &workload);
        assert_eq!(first, second, "the exchange must be deterministic per seed");
    }
}
