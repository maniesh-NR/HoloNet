# S3 Test Plan — holo-quic (QUIC v1 client-relay profile)

Status: BINDING — written before S3 implementation begins (run 19), per
the S3 charter amendment (gate-0005 A3-C3) and the gate-0006 A4-C3
pinning. The quantitative values below are PINNED in ROADMAP §S3;
relaxing ANY of them later requires a recorded decision
(harness/memory/DECISIONS.md), never a silent test edit.

## Scope

Client-relay profile ONLY (progress review 0002, Green-R2 rescoping):
no 0-RTT, no connection migration, no qlog, no QUIC v2; congestion
control reuses holo-net's CUBIC. Pure std + holo-crypto/holo-util only
(zero third-party crates, D-0003). Loopback-only networking (D-0002).
Interoperability is chartered as interop-OBSERVABLE FRAMING ONLY:
packets a reference endpoint can decode, tested via captured fixtures —
no live-network interop claim (A3-F13 resolution).

## Pinned quantitative acceptance (from ROADMAP §S3 amendment)

| Quantity | Pinned value |
|---|---|
| Lossy-link RNG | seeded LCG, fixed seed 42 |
| Drop rate | 10% per packet |
| Reorder rate | 5% pairwise, per 200-packet window |
| Workload | 100 KB stream data, uncorrupted end-to-end |
| Retransmission ceiling | ≤ 3× ideal; ideal = ceil(workload / packet-payload) |
| Packet payload budget | 1200-byte UDP payload (ideal packets for 100 KB = ceil(102400/1200) = 86; ceiling = 258) |
| Throughput regression | 8 MB loopback, debug-build floor 0.1 MB/s (calibrated trojan/TLS debug floor; release precision per D-0032 ignored-release precedent) |
| Memory regression | Linux-only, 64 MB relayed, RSS growth < D-0015 8 MB ceiling |

Determinism: the lossy link applies a drop/reorder list derived ONLY
from the seed; same seed → same list → same assertions. No wall-clock
timing or OS randomness in any acceptance assertion.

## Fixture policy

Handshake/short/header-protected packet fixtures are committed hex,
byte-exact, with provenance cited in the test file (RFC 9001 Appendix A
example packets and/or a named reference-capture origin). Decode
assertions pin header form, version, lengths, packet number, SCID/DCID
— no tolerance windows. Fixtures are data, not code.

## Dependency order (each layer lands with its tests before the next starts)

1. **varint** (RFC 9000 §16) + frame codecs (RFC 9000 §19)
2. **packet protection primitives** on holo-crypto: header protection
   (RFC 9001 §5.4: AES / ChaCha20 5-byte mask, sample taken AFTER the
   packet-number field) + packet-number cipher (RFC 9001 §5.4.1)
3. **initial secrets** (RFC 9001 §5.2) via holo-crypto HKDF
4. **headers**: long-header codec (Initial/Handshake; 0-RTT parse-only
   reject), short-header codec, packet-number decode window seeded from
   the FIRST received packet (RFC 9000 §17.1 expected-pn algorithm)
5. **CRYPTO reassembly** by offset (dup/out-of-order safe) + SCID alias
   map (RFC 9000 §5.1.1)
6. **loss recovery** (client-side, RFC 9002 §6) + the seeded lossy-link
   harness
7. **relay profile** wired through holo-engine

## Test inventory (named; each pinned to its layer)

Layer 1 — varint + frames:
- `varint_roundtrip_all_four_length_forms` — 0, 63, 64, 16383, 16384,
  1073741823, 1073741824, 2^62-1 roundtrip; encoded length 1/1/2/2/4/4/8/8
- `varint_rfc9000_section16_examples` — byte-exact: `0x7bbd`→15293,
  `0x9d7f3e7d`→494878333, `0xc2197c5eff14d889`→151288809941948553
  (computed from the RFC's example byte patterns; verified by
  computation at write time)
- `varint_encoder_is_minimal` — for every boundary value the encoder
  emits the shortest declared-length form
- `varint_decode_rejects_truncated` — every prefix shorter than the
  declared length is an error, never a panic
- `varint_decode_allows_declared_length_forms` — the decoder accepts a
  value in any declared-length form (RFC 9000 §16 defines no
  receive-side minimality rule; our encoder stays minimal)
- `frame_stream_roundtrip_with_offset_fin` + `frame_crypto_roundtrip`
  + `frame_unknown_type_rejected` (client-relay profile: unknown frame
  types are a framing error, fail-closed)

Layer 2 — header protection + pn cipher (RFC 9001 vectors, byte-exact):
- `hp_aes128_mask_rfc9001_vectors`
- `hp_chacha20_mask_rfc9001_vectors`
- `sample_is_taken_after_pn_field` (regression pinning the sample
  offset rule)
- `pn_cipher_roundtrip_and_window_seed_first_packet`

Layer 3 — initial secrets:
- `initial_secrets_rfc9001_section52_vectors` (client initial + derived
  keys, byte-exact against RFC 9001 §5.2 test data)

Layer 4 — headers:
- `long_header_initial_fixture_decode_pinned_fields` (fixture, byte-exact)
- `long_header_handshake_fixture_decode_pinned_fields` (fixture)
- `short_header_fixture_decode_pinned_fields` (fixture)
- `version_mismatch_rejected_fail_closed` (non-version-1 → error; VN
  packets out of profile → error)
- `pn_decode_window_seeded_from_first_packet` (largest-pn decode across
  a wrapped pn sequence)

Layer 5 — CRYPTO reassembly + CID aliasing:
- `crypto_reassembly_out_of_order_and_duplicate_offsets`
- `crypto_reassembly_gap_reported_not_delivered`
- `scid_alias_map_new_connection_id`

Layer 6 — loss recovery + pinned lossy link (THE charter acceptance):
- `lossy_link_seed42_100kb_handshake_and_stream` — 10% drop + 5%
  pairwise reorder per 200-packet window over the full exchange; client
  completes the handshake and delivers 100 KB uncorrupted;
  retransmissions ≤ 258 (3× the pinned ideal of 86)
- `lossy_link_determinism_same_seed_same_decision_list`
- `loss_recovery_retransmits_only_unacked_data`

Layer 7 — relay profile (holo-engine integration tests, same pattern as
the SS/Trojan regressions):
- `quic_relay_throughput_8mb_debug_floor` (≥ 0.1 MB/s debug; measured
  baselines recorded in the test when written)
- `quic_relay_memory_bounded_64mb` (Linux-only; growth < 8 MB D-0015)

## Hermeticity and counting rules

- Every layer-1..6 test is hermetic (no network, no filesystem beyond
  in-tree fixtures); layer-7 uses loopback only.
- The static `#[test]` count never drops (D-0037 ledger rule); counts
  move 224 → 230 at this first layer-1 landing (6 new varint tests;
  frame tests follow within layer 1) and are re-pinned in README/STATE
  at each S3 push.
- Ignored set may only grow via a recorded decision (D-0032 precedent).

## Layer 6 detailed plan — loss recovery + seeded lossy link (drafted BEFORE implementation, run 24)

RFC sources pinned before implementation, per the fixture policy:

- RFC 9002 loss detection: §6.1 acknowledgment-based detection (a packet
  is lost iff unacked + in flight + sent prior to an acknowledged packet,
  AND past the packet or time threshold), §6.1.1 (`kPacketThreshold`
  RECOMMENDED 3; "SHOULD NOT use a packet threshold less than 3"),
  §6.1.2 (`kTimeThreshold` = 9/8, `kGranularity` = 1 ms; loss delay =
  `max(kTimeThreshold * max(smoothed_rtt, latest_rtt), kGranularity)`),
  §6.2 PTO (`PTO = smoothed_rtt + max(4*rttvar, kGranularity) +
  max_ack_delay`; `kInitialRtt` = 333 ms; a PTO expiry "MUST NOT cause
  prior unacknowledged packets to be marked as lost"),
  Appendix A pseudocode (A.2 constants of interest, A.7 OnAckReceived,
  A.10 DetectAndRemoveLostPackets).
  Source: `quicwg/base-drafts` `rfc9002.md`, 77,380 bytes,
  sha256 `e8897b05c85abf6728b3002f176bbd3b479a6f2e871738d4329ac48427b016ed`
  (fetched via `gh api`; working copy `/tmp/rfc9002.md` when drafted).
- RFC 9002 publishes NO wire-vector examples (it is a behavioral RFC):
  byte-exact pinning for layer 6 = the LCG stream + derived decision
  list below, independently recomputed in Python (mod-2^64 arithmetic)
  when this plan was drafted; loss-recovery semantics are asserted
  against the transcribed pseudocode rules, not hex fixtures.

### Loss-recovery surface (holo-quic `loss` module)

- Time is an INJECTED parameter (logical monotonic instant passed in);
  the loss engine never reads a wall clock. This is what makes §6.1.2
  hermetically testable and keeps every acceptance assertion
  deterministic (see Determinism above).
- Per-packet-number-space sent-packet tracking (Initial / Handshake /
  ApplicationData); `largest_acked` high-water per space.
- `DetectAndRemoveLostPackets` semantics transcribed from A.10 with the
  exact boundaries: `unacked.time_sent <= lost_send_time` (equality ⇒
  lost) and `largest_acked >= pn + kPacketThreshold` (equality ⇒ lost);
  loss delay floor `kGranularity` = 1 ms; `loss_time` minimum tracking.
- Retransmission emits ONLY the unacked frames/bytes of a lost packet;
  fully acknowledged data is never re-sent; an already-retransmitted
  and since-acked packet is not retransmitted again.
- PTO per §6.2 (`kInitialRtt` 333 ms, `max_ack_delay` from the
  transport parameter); PTO probes are ack-eliciting and never mark
  packets lost.
- Congestion window: holo-net's CUBIC (rescoped charter); the harness
  bounds in-flight bytes by it.

### Seeded lossy-link harness (test-only, `cfg(test)` in holo-quic)

- LCG PINNED: `x_n+1 = (6364136223846793005 * x_n +
  1442695040888963407) mod 2^64` (Knuth MMIX constants), starting from
  the seed; the DECISION VALUE of each draw is `x_n+1 >> 32` (top 32
  bits); the state advances exactly once per decision draw.
- Decision order, per datagram, in send order, both directions in
  chronological order: (1) a DROP draw — drop iff `(out % 100) < 10`;
  (2) a REORDER draw — swap with the NEXT datagram iff `(out % 100) < 5`
  and both datagrams lie inside the same 200-datagram window (swaps
  never cross a window boundary).
- The full decision list is derived ONLY from the seed BEFORE the run
  (precomputed; no feedback from packet contents, sizes, or timing).
- Independently recomputed values (Python) PINNED for the
  implementation to reproduce — seed 42:
  - first 20 decision values:
    `0x91778aed 0x39b7f8a5 0x69afc5a5 0xa161c43f 0xae1e2aac
    0x06b6f019 0x05921db2 0x27074b2d 0x79557f7c 0x06593f7b
    0x5b541b11 0x8765f02d 0xeba3f0c4 0x5396a2e4 0xcbbefa59
    0x6410386b 0xc9d01b05 0x1133a8b6 0x6bf6b203 0xb51dac10`
  - first 20 DROP decisions (out % 100 < 10) fire on draws #4 and #11
    only; no REORDER decision (out % 100 < 5) fires in the first 20.
  - over the first 86 first-transmission datagrams of the 100 KB
    workload (172 draws: one drop + one reorder each): 8 drops and 2
    reorder swaps fire (derived consequence of the pinned stream).
  - seed 43 yields a different stream (its first 3 decision values
    differ from seed 42's).
- Logical clock: the harness advances a deterministic clock in fixed
  1 ms steps per delivery step; RTT samples, time-threshold loss, and
  PTO read it. No wall clock and no OS randomness anywhere in the
  harness.

### Named tests (6; landing raises counts 244 → 250 / 230 → 236, re-pinned when landed)

1. `lossy_link_lcg_stream_matches_pinned_values` — the harness's first
   20 decision values and the drop/reorder decisions above are exact
   against the independently recomputed values.
2. `lossy_determinism_same_seed_same_decision_list` (charter) —
   two derivations with seed 42 produce identical decision lists for
   1000 datagrams; seed 43's list differs; the list does not depend on
   datagram contents (identical list for two different payload sets).
3. `loss_recovery_packet_threshold_rfc9002_section611` — ack of pn N+3
   declares unacked pn N lost; ack of N+2 does NOT; equality holds at
   both boundaries; a repeated ACK re-declares nothing (lost packets
   leave sent state exactly once — no double retransmit).
4. `loss_recovery_time_threshold_rfc9002_section612` — loss delay =
   `max(9/8 * max(smoothed_rtt, latest_rtt), 1 ms)` on the injected
   clock; a packet older than `now - loss_delay` with a later acked
   packet is declared lost; boundary `time_sent == lost_send_time` IS
   lost (A.10 verbatim); a packet with NO later acked packet is never
   time-declared.
5. `loss_recovery_retransmits_only_unacked_data` (charter) — stream
   bytes covered by an ACK are never retransmitted; a lost packet's
   retransmission carries exactly its unacked ranges; a retransmitted
   packet that is subsequently acked is not retransmitted again.
6. `lossy_link_seed42_100kb_handshake_and_stream` (charter) — the full
   client exchange over the seeded lossy link: the handshake completes
   (CRYPTO reassembly + retransmission drive it), then 102400 stream
   bytes are delivered byte-exact (asserted by content hash against
   the input, not by length); ApplicationData-space retransmissions
   ≤ 258 (3× the pinned ideal of 86); Initial- and Handshake-space
   retransmissions each ≤ 3× their own ideal counts (handshake traffic
   is excluded from the 258 ceiling by the pinned table, which scopes
   the ideal to the 100 KB workload).

### Counting and honesty rules for layer 6

- Retransmission counts include only packets whose payloads were sent
  before (first transmissions are never counted as retransmissions);
  the 258 ceiling applies to the 100 KB workload per the pinned table.
- Delivered-workload equality is asserted by content hash.
- Layer 6 is fully hermetic: no network, no timing, no OS randomness.
