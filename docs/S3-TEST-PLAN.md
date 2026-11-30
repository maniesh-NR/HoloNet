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
