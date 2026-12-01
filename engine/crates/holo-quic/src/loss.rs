//! Loss recovery (RFC 9002 §6 + Appendix A pseudocode) — S3 layer 6.
//!
//! Client-side per-packet-number-space loss tracking transcribed from the
//! RFC 9002 pseudocode, with two charter-pinned adaptations
//! (docs/S3-TEST-PLAN.md §Layer 6):
//!
//! - Time is an INJECTED parameter (logical milliseconds); this engine
//!   never reads a wall clock, which is what makes the time-threshold
//!   rules hermetically testable and every acceptance assertion
//!   deterministic.
//! - Retransmission emits ONLY unacked data: lost packets' byte ranges
//!   are subtracted against everything already acknowledged before they
//!   are handed back to the sender.
//!
//! Boundaries transcribed verbatim from A.10
//! `DetectAndRemoveLostPackets`: a packet is lost when it is unacked,
//! below `largest_acked`, and either `time_sent <= now - loss_delay`
//! (equality ⇒ lost) or `largest_acked >= pn + kPacketThreshold`
//! (equality ⇒ lost), with `loss_delay =
//! max(kTimeThreshold * max(latest_rtt, smoothed_rtt), kGranularity)`.
//! A PTO expiry never marks packets lost (RFC 9002 §6.2).

use std::collections::BTreeMap;

/// Maximum reordering in packets before packet-threshold loss detection
/// considers a packet lost (RFC 9002 §6.1.1: RECOMMENDED 3; "SHOULD NOT
/// use a packet threshold less than 3").
pub const K_PACKET_THRESHOLD: u64 = 3;
/// Time-threshold multiplier numerator/denominator (RFC 9002 §6.1.2:
/// RECOMMENDED 9/8).
pub const K_TIME_THRESHOLD_NUM: u64 = 9;
pub const K_TIME_THRESHOLD_DEN: u64 = 8;
/// Timer granularity in milliseconds (RFC 9002 §6.1.2: RECOMMENDED 1 ms).
pub const K_GRANULARITY_MS: u64 = 1;
/// RTT used before an RTT sample is taken (RFC 9002 A.2/A.4: 333 ms).
pub const K_INITIAL_RTT_MS: u64 = 333;
/// Default max_ack_delay (RFC 9000 §18.2 transport-parameter default:
/// 25 ms), used only for the ApplicationData PTO period (RFC 9002 §6.2.1).
pub const K_MAX_ACK_DELAY_MS: u64 = 25;

/// Packet number spaces (RFC 9002 A.2 `kPacketNumberSpace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PnSpace {
    Initial,
    Handshake,
    ApplicationData,
}

/// An inclusive byte range `[start, end)` (stream or CRYPTO data).
pub type ByteRange = (u64, u64);

/// Sorted, merged set of inclusive-exclusive byte ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSet {
    ranges: Vec<ByteRange>,
}

impl RangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn ranges(&self) -> &[ByteRange] {
        &self.ranges
    }

    /// Insert a range, keeping the set sorted and merged.
    pub fn insert(&mut self, range: ByteRange) {
        if range.0 >= range.1 {
            return;
        }
        let mut merged: Vec<ByteRange> = Vec::with_capacity(self.ranges.len() + 1);
        let (mut start, mut end) = range;
        for &(s, e) in &self.ranges {
            if e < start || s > end {
                merged.push((s, e));
            } else {
                start = start.min(s);
                end = end.max(e);
            }
        }
        merged.push((start, end));
        merged.sort_unstable();
        self.ranges = merged;
    }

    /// True if every byte of `range` is covered.
    pub fn covers(&self, range: ByteRange) -> bool {
        let mut cursor = range.0;
        for &(s, e) in &self.ranges {
            if e <= cursor {
                continue;
            }
            if s > cursor {
                return false;
            }
            cursor = e;
            if cursor >= range.1 {
                return true;
            }
        }
        cursor >= range.1
    }

    /// The portions of `range` NOT covered (ascending).
    pub fn subtract(&self, range: ByteRange) -> Vec<ByteRange> {
        let mut out = Vec::new();
        let mut cursor = range.0;
        for &(s, e) in &self.ranges {
            if e <= cursor {
                continue;
            }
            if s >= range.1 {
                break;
            }
            if s > cursor {
                out.push((cursor, s.min(range.1)));
            }
            cursor = cursor.max(e);
            if cursor >= range.1 {
                return out;
            }
        }
        if cursor < range.1 {
            out.push((cursor, range.1));
        }
        out
    }
}

/// A sent packet's bookkeeping record (RFC 9002 A.1 `sent_packets` entry,
/// extended with the byte ranges it carried so retransmission can emit
/// exactly the unacked data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentPacket {
    pub packet_number: u64,
    /// Logical send time (ms), injected by the caller.
    pub time_sent_ms: u64,
    pub ack_eliciting: bool,
    pub in_flight: bool,
    /// CRYPTO byte ranges this packet carried.
    pub crypto_ranges: Vec<ByteRange>,
    /// Stream byte ranges this packet carried.
    pub stream_ranges: Vec<ByteRange>,
}

#[derive(Debug, Default)]
struct SpaceState {
    sent: BTreeMap<u64, SentPacket>,
    largest_acked: Option<u64>,
    /// When the next time-threshold detection may run (A.10 `loss_time`).
    loss_time: Option<u64>,
    /// Logical time of the most recent ack-eliciting send (A.3
    /// `time_of_last_ack_eliciting_packet`); 0 = none in flight.
    time_of_last_ack_eliciting: u64,
}

impl SpaceState {
    fn new() -> Self {
        Self::default()
    }
}

/// Outcome of an ACK delivery.
#[derive(Debug, Default)]
pub struct AckOutcome {
    pub newly_acked: Vec<SentPacket>,
    pub newly_lost: Vec<SentPacket>,
    /// The RTT sample taken by this ACK, when one was (the caller's
    /// congestion-control seam; None when no sample was taken).
    pub rtt_sample_ms: Option<u64>,
    /// Total CRYPTO + STREAM bytes newly acknowledged by this ACK —
    /// computed BEFORE the per-packet ranges are drained into the
    /// retransmit-only-unacked ledger, so the caller's congestion
    /// control sees the real byte count (the drained `newly_acked`
    /// entries carry empty ranges).
    pub acked_bytes: u64,
}

/// Per-connection loss-recovery state (RFC 9002 A). One instance per
/// endpoint; spaces are independent (RFC 9002 §6: loss detection is
/// separate per packet number space).
#[derive(Debug)]
pub struct LossEngine {
    spaces: [SpaceState; 3],
    latest_rtt_ms: u64,
    smoothed_rtt_ms: u64,
    rttvar_ms: u64,
    min_rtt_ms: u64,
    first_rtt_sample_ms: Option<u64>,
    pto_count: u32,
    /// Byte ranges already acknowledged per data class — the
    /// retransmit-only-unacked ledger.
    acked_crypto: RangeSet,
    acked_stream: RangeSet,
}

impl LossEngine {
    pub fn new() -> Self {
        Self {
            spaces: [SpaceState::new(), SpaceState::new(), SpaceState::new()],
            latest_rtt_ms: 0,
            smoothed_rtt_ms: K_INITIAL_RTT_MS,
            rttvar_ms: K_INITIAL_RTT_MS / 2,
            min_rtt_ms: 0,
            first_rtt_sample_ms: None,
            pto_count: 0,
            acked_crypto: RangeSet::new(),
            acked_stream: RangeSet::new(),
        }
    }

    fn idx(space: PnSpace) -> usize {
        match space {
            PnSpace::Initial => 0,
            PnSpace::Handshake => 1,
            PnSpace::ApplicationData => 2,
        }
    }

    pub fn largest_acked(&self, space: PnSpace) -> Option<u64> {
        self.spaces[Self::idx(space)].largest_acked
    }

    pub fn smoothed_rtt_ms(&self) -> u64 {
        self.smoothed_rtt_ms
    }

    pub fn pto_count(&self) -> u32 {
        self.pto_count
    }

    /// A.5 `OnPacketSent`.
    pub fn on_packet_sent(
        &mut self,
        space: PnSpace,
        packet_number: u64,
        time_sent_ms: u64,
        ack_eliciting: bool,
        crypto_ranges: Vec<ByteRange>,
        stream_ranges: Vec<ByteRange>,
    ) {
        let in_flight = ack_eliciting;
        if in_flight {
            self.spaces[Self::idx(space)].time_of_last_ack_eliciting = time_sent_ms;
        }
        self.spaces[Self::idx(space)].sent.insert(
            packet_number,
            SentPacket {
                packet_number,
                time_sent_ms,
                ack_eliciting,
                in_flight,
                crypto_ranges,
                stream_ranges,
            },
        );
    }

    /// A.7 `OnAckReceived` (minus ECN, which the profile does not use):
    /// update `largest_acked`, move the newly acked out of `sent`,
    /// update RTT per §5.3 when the largest acknowledged is newly acked
    /// with at least one ack-eliciting packet, then run A.10
    /// `DetectAndRemoveLostPackets`.
    pub fn on_ack(
        &mut self,
        space: PnSpace,
        largest_acked: u64,
        acked_pns: &[u64],
        ack_delay_ms: u64,
        now_ms: u64,
    ) -> AckOutcome {
        let i = Self::idx(space);
        let mut outcome = AckOutcome::default();
        if self.spaces[i].largest_acked.map_or(true, |v| largest_acked > v) {
            self.spaces[i].largest_acked = Some(largest_acked);
        }
        let mut largest_newly_acked: Option<(u64, u64, bool)> = None;
        for &pn in acked_pns {
            if let Some(mut sent) = self.spaces[i].sent.remove(&pn) {
                outcome.acked_bytes += sent
                    .crypto_ranges
                    .iter()
                    .map(|r| r.1 - r.0)
                    .sum::<u64>();
                outcome.acked_bytes += sent
                    .stream_ranges
                    .iter()
                    .map(|r| r.1 - r.0)
                    .sum::<u64>();
                for r in sent.crypto_ranges.drain(..) {
                    self.acked_crypto.insert(r);
                }
                for r in sent.stream_ranges.drain(..) {
                    self.acked_stream.insert(r);
                }
                match largest_newly_acked {
                    Some((prev, _, _)) if sent.packet_number <= prev => {}
                    _ => {
                        largest_newly_acked =
                            Some((sent.packet_number, sent.time_sent_ms, sent.ack_eliciting));
                    }
                }
                outcome.newly_acked.push(sent);
            }
        }
        if outcome.newly_acked.is_empty() {
            return outcome;
        }
        let includes_ack_eliciting = outcome
            .newly_acked
            .iter()
            .any(|p| p.ack_eliciting);
        if let Some((_, time_sent, ack_eliciting)) = largest_newly_acked {
            if ack_eliciting && includes_ack_eliciting {
                self.update_rtt(space, now_ms - time_sent, ack_delay_ms, now_ms);
                outcome.rtt_sample_ms = Some(now_ms.saturating_sub(time_sent));
            }
        }
        outcome.newly_lost = self.detect_and_remove_lost(space, now_ms);
        // A.7: reset pto_count unless the client is unsure the server has
        // validated its address — acknowledgments in the Initial space do
        // not reset the PTO backoff (RFC 9002 §6.2.1).
        if space != PnSpace::Initial {
            self.pto_count = 0;
        }
        outcome
    }

    /// §5.3 `UpdateRtt` (integer milliseconds; Initial/Handshake samples
    /// ignore ack_delay per §5.3's peer-delay rule — only
    /// ApplicationData peers may intentionally delay ACKs).
    fn update_rtt(
        &mut self,
        space: PnSpace,
        latest_rtt_ms: u64,
        ack_delay_ms: u64,
        now_ms: u64,
    ) {
        self.latest_rtt_ms = latest_rtt_ms;
        let ack_delay_ms = match space {
            PnSpace::ApplicationData => ack_delay_ms,
            _ => 0,
        };
        self.min_rtt_ms = match self.first_rtt_sample_ms {
            None => latest_rtt_ms,
            Some(_) => self.min_rtt_ms.min(latest_rtt_ms),
        };
        let adjusted_rtt = if latest_rtt_ms >= self.min_rtt_ms + ack_delay_ms {
            latest_rtt_ms - ack_delay_ms
        } else {
            latest_rtt_ms
        };
        match self.first_rtt_sample_ms {
            None => {
                self.smoothed_rtt_ms = adjusted_rtt;
                self.rttvar_ms = adjusted_rtt / 2;
            }
            Some(_) => {
                let var_sample = self
                    .smoothed_rtt_ms
                    .abs_diff(adjusted_rtt);
                self.rttvar_ms = (3 * self.rttvar_ms + var_sample) / 4;
                self.smoothed_rtt_ms = (7 * self.smoothed_rtt_ms + adjusted_rtt) / 8;
            }
        }
        if self.first_rtt_sample_ms.is_none() {
            self.first_rtt_sample_ms = Some(now_ms);
        }
    }

    /// The §6.1.2 loss delay: `max(kTimeThreshold * max(latest_rtt,
    /// smoothed_rtt), kGranularity)` (A.10, integer arithmetic).
    pub fn loss_delay_ms(&self) -> u64 {
        let max_rtt = self.latest_rtt_ms.max(self.smoothed_rtt_ms);
        let delay = max_rtt
            .checked_mul(K_TIME_THRESHOLD_NUM)
            .map(|v| v / K_TIME_THRESHOLD_DEN)
            .unwrap_or(u64::MAX);
        delay.max(K_GRANULARITY_MS)
    }

    /// A.10 `DetectAndRemoveLostPackets`: returns the packets newly
    /// declared lost (and removes them from `sent`, so a repeated ACK
    /// never re-declares them). Boundaries are verbatim: `time_sent <=
    /// lost_send_time` and `largest_acked >= pn + kPacketThreshold`.
    pub fn detect_and_remove_lost(&mut self, space: PnSpace, now_ms: u64) -> Vec<SentPacket> {
        let i = Self::idx(space);
        let largest_acked = match self.spaces[i].largest_acked {
            Some(v) => v,
            None => return Vec::new(), // A.10 asserts largest != infinite
        };
        self.spaces[i].loss_time = None;
        let loss_delay = self.loss_delay_ms();
        let lost_send_time = now_ms.saturating_sub(loss_delay);
        let mut lost = Vec::new();
        let mut loss_time: Option<u64> = None;
        let pns: Vec<u64> = self.spaces[i].sent.keys().copied().collect();
        for pn in pns {
            if pn > largest_acked {
                continue;
            }
            let time_sent = self.spaces[i].sent[&pn].time_sent_ms;
            if time_sent <= lost_send_time || largest_acked >= pn.saturating_add(K_PACKET_THRESHOLD)
            {
                if let Some(sent) = self.spaces[i].sent.remove(&pn) {
                    lost.push(sent);
                }
            } else if loss_time.is_none() {
                loss_time = Some(time_sent.saturating_add(loss_delay));
            }
        }
        self.spaces[i].loss_time = loss_time;
        lost
    }

    /// The earliest per-space time-threshold deadline still pending
    /// (RFC 9002 §6.1.2: "If packets sent prior to the largest
    /// acknowledged packet cannot yet be declared lost, then a timer
    /// SHOULD be set for the remaining time").
    pub fn earliest_loss_time(&self) -> Option<(PnSpace, u64)> {
        let mut best: Option<(PnSpace, u64)> = None;
        for (idx, space) in [
            PnSpace::Initial,
            PnSpace::Handshake,
            PnSpace::ApplicationData,
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(t) = self.spaces[idx].loss_time {
                if best.map_or(true, |(_, bt)| t < bt) {
                    best = Some((space, t));
                }
            }
        }
        best
    }

    /// Time-threshold expiry for `space` (the loss-detection timer, not a
    /// PTO): runs A.10 detection at `now_ms`.
    pub fn on_time_threshold_expired(&mut self, space: PnSpace, now_ms: u64) -> Vec<SentPacket> {
        self.detect_and_remove_lost(space, now_ms)
    }

    /// The PTO period for `space` (RFC 9002 §6.2.1, with the pre-sample
    /// defaults from A.4: smoothed_rtt = kInitialRtt, rttvar =
    /// kInitialRtt/2). `max_ack_delay` applies only to ApplicationData.
    /// Returns None when no ack-eliciting packet is in flight, or when a
    /// time-threshold loss timer is set (§6.2.1: "The PTO timer MUST NOT
    /// be set if a timer is set for time threshold loss detection").
    pub fn pto_deadline_ms(&self, space: PnSpace) -> Option<u64> {
        let i = Self::idx(space);
        if self.spaces[i].loss_time.is_some() {
            return None;
        }
        let last = self.spaces[i].time_of_last_ack_eliciting;
        if last == 0 {
            return None;
        }
        // RFC 9002 §6.2.2 / A.3 `SetLossDetectionTimer`: "If no
        // ack-eliciting packets are in flight, do not arm the timer."
        // `time_of_last_ack_eliciting` deliberately keeps the historical
        // send time after that packet is acknowledged, so the in-flight
        // check must come from the tracker's live `sent` set — a deadline
        // computed from a stale send time would fire PTO with nothing in
        // flight (spurious backoff inflation and empty probes).
        if self.unacked_in_flight(space) == 0 {
            return None;
        }
        let base = self.smoothed_rtt_ms.saturating_add(
            (4 * self.rttvar_ms).max(K_GRANULARITY_MS),
        );
        let base = match space {
            PnSpace::ApplicationData => base.saturating_add(K_MAX_ACK_DELAY_MS),
            _ => base,
        };
        let backoff = base
            .checked_mul(1u64 << self.pto_count.min(20))
            .unwrap_or(u64::MAX);
        Some(last.saturating_add(backoff))
    }

    /// A.9 PTO expiry: increments the backoff and NEVER marks packets
    /// lost (RFC 9002 §6.2: "A PTO timer expiration event does not
    /// indicate packet loss and MUST NOT cause prior unacknowledged
    /// packets to be marked as lost").
    pub fn on_pto_expired(&mut self) {
        self.pto_count = self.pto_count.saturating_add(1);
    }

    /// Retransmission payload for lost packets: each lost packet's
    /// carried ranges minus everything already acknowledged — the
    /// retransmit-only-unacked rule. Returns `(crypto, stream)` ranges,
    /// ascending, merged.
    pub fn retransmit_ranges(&self, lost: &[SentPacket]) -> (Vec<ByteRange>, Vec<ByteRange>) {
        let mut crypto = Vec::new();
        let mut stream = Vec::new();
        for p in lost {
            for r in &p.crypto_ranges {
                crypto.extend(self.acked_crypto.subtract(*r));
            }
            for r in &p.stream_ranges {
                stream.extend(self.acked_stream.subtract(*r));
            }
        }
        crypto.sort_unstable();
        stream.sort_unstable();
        (crypto, stream)
    }

    /// The pending per-space time-threshold deadline (A.10
    /// `loss_time`), if any.
    pub fn loss_time_of(&self, space: PnSpace) -> Option<u64> {
        self.spaces[Self::idx(space)].loss_time
    }

    /// Snapshots of the space's still-unacked packets (send order), for
    /// PTO probe construction.
    pub fn unacked_packets(&self, space: PnSpace) -> Vec<SentPacket> {
        self.spaces[Self::idx(space)].sent.values().cloned().collect()
    }

    /// Count of unacked, in-flight packets in the space (in-flight =
    /// ack-eliciting; RFC 9002 A.1).
    pub fn unacked_in_flight(&self, space: PnSpace) -> usize {
        self.spaces[Self::idx(space)]
            .sent
            .values()
            .filter(|p| p.in_flight)
            .count()
    }

    /// True if `pn` is still unacked in the space (a lost packet leaves
    /// `sent` exactly once — A.10 removes on declare).
    pub fn sent_contains(&self, space: PnSpace, pn: u64) -> bool {
        self.spaces[Self::idx(space)].sent.contains_key(&pn)
    }

    /// True if the CRYPTO byte range has been fully acknowledged (used
    /// by the lossy-link harness to time Handshake key discard after its
    /// FIN transcript is safely acknowledged).
    pub fn acked_crypto_covers(&self, range: ByteRange) -> bool {
        self.acked_crypto.covers(range)
    }

    /// A.11 `OnPacketNumberSpaceDiscarded` (Initial/Handshake key
    /// discard): drop the space's packet state and reset its timers.
    pub fn discard_space(&mut self, space: PnSpace) {
        let i = Self::idx(space);
        self.spaces[i].sent.clear();
        self.spaces[i].loss_time = None;
        self.spaces[i].time_of_last_ack_eliciting = 0;
        self.spaces[i].largest_acked = None;
    }
}

impl Default for LossEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // All times are injected logical milliseconds; no wall clock is read.

    #[test]
    fn loss_recovery_packet_threshold_rfc9002_section611() {
        let mut e = LossEngine::new();
        for pn in 1..=10u64 {
            e.on_packet_sent(PnSpace::Initial, pn, 100, true, Vec::new(), Vec::new());
        }
        // Ack pn 3 at t=110: pn 1 sits 2 below the largest ack (3 < 1 + 3),
        // so nothing is declared yet.
        let out = e.on_ack(PnSpace::Initial, 3, &[3], 0, 110);
        assert!(
            out.newly_lost.is_empty(),
            "pn+2 acked: nothing is at the packet threshold yet"
        );
        // Ack pn 4: largest_acked(4) >= 1 + kPacketThreshold(3) — the
        // equality boundary declares pn 1 lost (RFC 9002 §6.1.1).
        let out = e.on_ack(PnSpace::Initial, 4, &[4], 0, 111);
        assert_eq!(out.newly_lost.len(), 1);
        assert_eq!(out.newly_lost[0].packet_number, 1);
        // pn 2 sits exactly at the pre-threshold boundary (4 < 2 + 3).
        assert!(e.sent_contains(PnSpace::Initial, 2));
        assert!(!e.sent_contains(PnSpace::Initial, 1));
        // A repeated ACK re-declares nothing: lost packets left `sent`
        // exactly once.
        let out = e.on_ack(PnSpace::Initial, 4, &[4], 0, 112);
        assert!(out.newly_lost.is_empty());
        assert!(out.newly_acked.is_empty());
    }

    #[test]
    fn loss_recovery_time_threshold_rfc9002_section612() {
        let mut e = LossEngine::new();
        e.on_packet_sent(PnSpace::ApplicationData, 1, 100, true, Vec::new(), Vec::new());
        e.on_packet_sent(PnSpace::ApplicationData, 2, 102, true, Vec::new(), Vec::new());
        // First RTT sample from pn 2: latest = 118 - 102 = 16 -> smoothed
        // = 16, so loss_delay = max(9/8 * 16, kGranularity) = 18 and
        // lost_send_time = 118 - 18 = 100. pn 1 was sent AT 100 and
        // `time_sent <= lost_send_time` (A.10 verbatim) — the equality
        // boundary declares it lost by the TIME threshold alone
        // (largest_acked 2 < 1 + 3, so §6.1.1 cannot fire).
        let out = e.on_ack(PnSpace::ApplicationData, 2, &[2], 0, 118);
        assert_eq!(out.newly_lost.len(), 1);
        assert_eq!(out.newly_lost[0].packet_number, 1);
        assert_eq!(e.smoothed_rtt_ms(), 16);
        // A repeated ACK re-declares nothing: lost packets left `sent`
        // exactly once.
        let out = e.on_ack(PnSpace::ApplicationData, 2, &[], 0, 118);
        assert!(out.newly_lost.is_empty(), "no new ack, detection does not re-run");
        // Boundary just below: pn 3 (sent 101) survives when
        // lost_send_time = 100 ... but pn 3 is above largest_acked (2),
        // so A.10 skips it entirely until a higher packet is acked.
        e.on_packet_sent(PnSpace::ApplicationData, 3, 101, true, Vec::new(), Vec::new());
        e.on_packet_sent(PnSpace::ApplicationData, 4, 103, true, Vec::new(), Vec::new());
        let out = e.on_ack(PnSpace::ApplicationData, 4, &[4], 0, 119);
        // Sample from pn 4: latest = 119 - 103 = 16 -> smoothed stays 16,
        // loss_delay = 18, lost_send_time = 119 - 18 = 101 — the equality
        // boundary (101 <= 101) declares pn 3 lost by TIME alone
        // (largest_acked 4 < 3 + 3).
        assert_eq!(out.newly_lost.len(), 1);
        assert_eq!(out.newly_lost[0].packet_number, 3);
        assert!(!e.sent_contains(PnSpace::ApplicationData, 3));
        // A packet with NO later acknowledged packet is never
        // time-declared: pn 5 has nothing above it.
        e.on_packet_sent(PnSpace::ApplicationData, 5, 200, true, Vec::new(), Vec::new());
        let lost = e.detect_and_remove_lost(PnSpace::ApplicationData, 400);
        assert!(lost.is_empty(), "largest_acked(4) < 5; time threshold needs a later ack");
        assert!(e.sent_contains(PnSpace::ApplicationData, 5));
    }

    #[test]
    fn loss_recovery_retransmits_only_unacked_data() {
        let mut e = LossEngine::new();
        // Five packets, 600 stream bytes each.
        let ranges: Vec<(u64, Vec<(u64, u64)>)> = (0..5u64)
            .map(|i| (i + 1, vec![(i * 600, (i + 1) * 600)]))
            .collect();
        for (pn, r) in &ranges {
            e.on_packet_sent(PnSpace::ApplicationData, *pn, 100, true, Vec::new(), r.clone());
        }
        // Ack pns 1 and 5: pn 2 crosses the packet threshold (5 >= 2 + 3).
        let out = e.on_ack(PnSpace::ApplicationData, 5, &[1, 5], 0, 110);
        assert_eq!(out.newly_lost.len(), 1);
        assert_eq!(out.newly_lost[0].packet_number, 2);
        let (crypto, stream) = e.retransmit_ranges(&out.newly_lost);
        assert!(crypto.is_empty());
        assert_eq!(stream, vec![(600, 1200)], "exactly pn 2's unacked range");
        // The retransmission is acked; a hypothetical later loss of a
        // packet carrying the SAME range must retransmit nothing. Acking
        // pn 6 (sent 112, acked 113: a 1 ms sample) also declares pns 3
        // and 4 — pn 3 past the packet threshold (6 >= 3 + 3), pn 4 by
        // the time threshold (100 <= 113 - 9).
        e.on_packet_sent(PnSpace::ApplicationData, 6, 112, true, Vec::new(), vec![(600, 1200)]);
        let out = e.on_ack(PnSpace::ApplicationData, 6, &[6], 0, 113);
        assert_eq!(
            out.newly_lost
                .iter()
                .map(|p| p.packet_number)
                .collect::<Vec<_>>(),
            vec![3, 4],
            "acking pn 6 declares pns 3 (packet) and 4 (time)"
        );
        let (crypto, stream) = e.retransmit_ranges(&out.newly_lost);
        assert!(crypto.is_empty());
        assert_eq!(
            stream,
            vec![(1200, 1800), (1800, 2400)],
            "only the never-acked ranges of pns 3 and 4"
        );
        assert!(e.acked_stream.covers((600, 1200)));
        let synthetic = SentPacket {
            packet_number: 999,
            time_sent_ms: 0,
            ack_eliciting: true,
            in_flight: true,
            crypto_ranges: Vec::new(),
            stream_ranges: vec![(600, 1200)],
        };
        let (crypto, stream) = e.retransmit_ranges(&[synthetic]);
        assert!(crypto.is_empty());
        assert!(stream.is_empty(), "acked stream data is never retransmitted");
        // A lost packet leaves `sent` exactly once: pn 2 cannot be
        // re-declared by a later detection pass.
        assert!(!e.sent_contains(PnSpace::ApplicationData, 2));
    }

    // Regression (owner-directed audit, 2026-12-01): the PTO deadline used
    // to stay armed after every ack-eliciting packet had been acknowledged,
    // because `time_of_last_ack_eliciting` keeps the historical send time
    // and nothing re-checked the live in-flight set. RFC 9002 §6.2.2 /
    // A.3 `SetLossDetectionTimer` requires the timer to be DISARMED when
    // no ack-eliciting packet is in flight.
    #[test]
    fn pto_deadline_disarmed_after_all_ack_eliciting_acked() {
        let mut e = LossEngine::new();
        // Fresh pre-sample values: smoothed 333 + max(4 * rttvar 166, 1)
        // = 997 backoff for Initial; the deadline is armed while the
        // ack-eliciting packet is in flight.
        e.on_packet_sent(PnSpace::Initial, 1, 100, true, Vec::new(), Vec::new());
        assert_eq!(e.pto_deadline_ms(PnSpace::Initial), Some(1097));
        // The packet is acknowledged: the deadline MUST disarm even though
        // `time_of_last_ack_eliciting` still records t=100.
        let out = e.on_ack(PnSpace::Initial, 1, &[1], 0, 110);
        assert_eq!(out.newly_acked.len(), 1);
        assert_eq!(e.pto_deadline_ms(PnSpace::Initial), None);
        // Only NON-ack-eliciting traffic outstanding still disarms the
        // timer (A.1: in-flight = ack-eliciting only).
        e.on_packet_sent(PnSpace::Initial, 2, 200, false, Vec::new(), Vec::new());
        assert_eq!(e.pto_deadline_ms(PnSpace::Initial), None);
        // A new ack-eliciting send RE-ARMS the timer from its own send
        // time (disarm is not sticky). The base now uses the RTT sample
        // taken by the ack above (smoothed 10, rttvar 5): 250 + 10 +
        // max(4 * 5, 1) = 280.
        e.on_packet_sent(PnSpace::Initial, 3, 250, true, Vec::new(), Vec::new());
        assert_eq!(e.pto_deadline_ms(PnSpace::Initial), Some(280));
    }

    #[test]
    fn pto_deadline_disarm_is_per_space() {
        let mut e = LossEngine::new();
        // ApplicationData pre-sample base adds max_ack_delay (25):
        // 997 + 25 = 1022.
        e.on_packet_sent(PnSpace::ApplicationData, 1, 100, true, Vec::new(), Vec::new());
        e.on_packet_sent(PnSpace::Handshake, 1, 100, true, Vec::new(), Vec::new());
        assert_eq!(e.pto_deadline_ms(PnSpace::ApplicationData), Some(1122));
        assert_eq!(e.pto_deadline_ms(PnSpace::Handshake), Some(1097));
        // Acking the ApplicationData packet disarms ONLY that space. The
        // RTT estimate is connection-wide (RFC 9002 §5: one estimate per
        // connection), so the Handshake deadline is re-derived from the
        // new sample (smoothed 10 + max(4 * 5, 1) = 30): 100 + 30 = 130.
        let out = e.on_ack(PnSpace::ApplicationData, 1, &[1], 0, 110);
        assert_eq!(out.newly_acked.len(), 1);
        assert_eq!(e.pto_deadline_ms(PnSpace::ApplicationData), None);
        assert_eq!(e.pto_deadline_ms(PnSpace::Handshake), Some(130));
        assert_eq!(e.pto_deadline_ms(PnSpace::Initial), None);
    }

    // Regression (owner-directed audit, 2026-12-01): a duplicate ACK that
    // advances `largest_acked` while acknowledging no newly tracked
    // packet must NOT trigger loss detection (RFC 9002 A.7 runs
    // detection per ACK, but this profile's guard defers detection to
    // the next ACK that newly acknowledges something — the conservative
    // direction: no spurious loss from no-new-information ACKs, while
    // the time-threshold timer and PTO (armed while ack-eliciting
    // packets are in flight) still make progress).
    #[test]
    fn duplicate_ack_does_not_trigger_loss_detection() {
        let mut e = LossEngine::new();
        for pn in 1..=6u64 {
            e.on_packet_sent(PnSpace::ApplicationData, pn, 100, true, Vec::new(), Vec::new());
        }
        // Ack pn 5: newly acked [5]; detection declares pns 1 and 2 by
        // the packet threshold (5 >= pn + 3) and arms the time-threshold
        // timer for pns 3/4 (sent t=100, not yet at the time threshold).
        let out = e.on_ack(PnSpace::ApplicationData, 5, &[5], 0, 110);
        assert_eq!(
            out.newly_lost.iter().map(|p| p.packet_number).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let loss_time = e.loss_time_of(PnSpace::ApplicationData);
        assert!(loss_time.is_some());
        assert!(e.sent_contains(PnSpace::ApplicationData, 3));
        assert!(e.sent_contains(PnSpace::ApplicationData, 4));
        // Ack pn 6 (a real advance): pn 3 crosses the packet threshold.
        let out = e.on_ack(PnSpace::ApplicationData, 6, &[6], 0, 135);
        assert_eq!(
            out.newly_lost.iter().map(|p| p.packet_number).collect::<Vec<_>>(),
            vec![3]
        );
        let loss_time_after = e.loss_time_of(PnSpace::ApplicationData);
        // Now a DUPLICATE ACK framing largest 6 whose ack list contains
        // only already-removed packets: no newly tracked packet, so no
        // loss detection may run — pn 4 (2 below the largest) must not
        // be spuriously declared, and no tracked state changes.
        let out = e.on_ack(PnSpace::ApplicationData, 6, &[6], 0, 140);
        assert!(out.newly_acked.is_empty());
        assert!(out.newly_lost.is_empty(), "duplicate ACK declares nothing");
        assert!(e.sent_contains(PnSpace::ApplicationData, 4));
        assert_eq!(e.loss_time_of(PnSpace::ApplicationData), loss_time_after);
        // A duplicate ACK may also frame the largest without any ack
        // entries at all — same no-op guarantee.
        let out = e.on_ack(PnSpace::ApplicationData, 6, &[], 0, 141);
        assert!(out.newly_lost.is_empty());
        assert!(e.sent_contains(PnSpace::ApplicationData, 4));
    }
}
