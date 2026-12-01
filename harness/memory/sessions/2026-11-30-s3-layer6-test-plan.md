# Session — 2026-11-30 — S3 layer 6 test plan (run 24)

## Objective

Draft the S3 layer 6 detailed test plan (loss recovery + seeded lossy
link) BEFORE implementation, per the binding test-plan-first rule
(gate-0005 A3-C3 / A4-C3).

## Delivered

- `docs/S3-TEST-PLAN.md`: new "Layer 6 detailed plan" section —
  - RFC 9002 pinned: §6.1 (loss = unacked + in flight + sent prior to
    an acked packet AND past a threshold), §6.1.1 kPacketThreshold = 3,
    §6.1.2 kTimeThreshold = 9/8 + kGranularity = 1 ms + loss delay =
    max(9/8 * max(smoothed_rtt, latest_rtt), kGranularity), §6.2 PTO =
    smoothed_rtt + max(4*rttvar, kGranularity) + max_ack_delay with
    kInitialRtt = 333 ms and PTO expiry MUST NOT mark packets lost,
    Appendix A pseudocode (A.2 constants, A.7 OnAckReceived, A.10
    DetectAndRemoveLostPackets). Source: quicwg/base-drafts
    `rfc9002.md` (77,380 bytes, sha256 e8897b05c85abf6728b3002f176
    bbd3b479a6f2e871738d4329ac48427b016ed), fetched via gh api.
  - RFC 9002 publishes NO wire vectors ⇒ byte-exact pinning for this
    layer = the lossy-link LCG stream: MMIX constants
    (6364136223846793005, 1442695040888963407) mod 2^64, decision
    value = x >> 32, drop iff out % 100 < 10, reorder swap with the
    next datagram iff out % 100 < 5 inside the same 200-datagram
    window, one drop + one reorder draw per datagram in chronological
    order; seed-42 first 20 decision values pinned byte-exact,
    independently recomputed in Python (drops fire on draws #4 and
    #11 only; over the first 86 workload datagrams: 8 drops, 2 swaps).
  - Loss engine pinned: injected logical time (no wall clock),
    per-pn-space sent tracking, A.10 boundary semantics verbatim
    (time_sent <= lost_send_time and largest_acked >= pn + 3 both
    inclusive), retransmit ONLY unacked ranges, PTO probes never mark
    packets lost, holo-net CUBIC bounds in-flight.
  - 6 named tests: the 3 charter acceptance names
    (`lossy_link_seed42_100kb_handshake_and_stream`,
    `lossy_link_determinism_same_seed_same_decision_list`,
    `loss_recovery_retransmits_only_unacked_data`) +
    `lossy_link_lcg_stream_matches_pinned_values` +
    `loss_recovery_packet_threshold_rfc9002_section611` +
    `loss_recovery_time_threshold_rfc9002_section612`.
- Memory: STATE run-24 block, PROJECT_MEMORY RUN 24 entry, BACKUPS
  run-24 line, ROADMAP S3 status note.

## Verification

- No code changed; workspace counts stay 244 countable / 230 green /
  13 ignored; `engine/Cargo.lock` version = 3 untouched.
- LCG values recomputed in Python (mod-2^64) independent of any Rust
  code; graph check green (202 nodes / 183 edges).

## Next

Layer 6 implementation: `holo-quic/src/loss.rs` + `cfg(test)`
lossy-link harness, then the 6 tests; counts re-pinned 244→250 /
230→236 at landing. Layer 7 (relay profile through holo-engine) after.
