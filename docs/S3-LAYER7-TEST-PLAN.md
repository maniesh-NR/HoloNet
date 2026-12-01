# S3 Layer 7 Test Plan — relay profile wired through holo-engine

Status: BINDING — written before layer-7 implementation begins
(execution 4 session, 2026-12-01), per the S3 charter amendment
(gate-0005 A3-C3) and the gate-0006 A4-C3 pinning discipline that made
docs/S3-TEST-PLAN.md binding. Relaxing anything below requires a
recorded DECISIONS.md entry, never a silent test edit.

## Scope (from ROADMAP §S3 + docs/S3-TEST-PLAN.md §Dependency order item 7)

The client-relay PROFILE (client side only at the protocol level; the
in-crate loopback peer plays the relay) wired through `holo-engine`
`session.connect` as a live driver named `quic`, with named end-to-end
tests over REAL loopback UDP — the owner's standing requirement
(2026-12-01): real client-relay integration, not simulation-only
success.

**Disclosed boundary (carried unchanged from the layer-6 honesty
note):** RFC 9001 §5.2 Initial secrets, packet protection (AEAD +
header protection), PN windows, CRYPTO/STREAM reassembly, ACK/loss
recovery are REAL. The TLS 1.3 handshake itself is NOT integrated over
CRYPTO frames; Handshake/1-RTT protection secrets are derived from a
profile pre-shared secret through the real §5.1 HKDF-Expand-Label
machinery (`holo relay profile v1` labels). This is the profile's
authentication (PSK model, same trust shape as an SS password), NOT an
RFC 8446 handshake; a reference QUIC endpoint would decode the packets
but not complete the TLS handshake. Full TLS-in-QUIC stays the named
gap; it is exactly what the hy2/tuic alternates would bring (descope
rule: alternates only if S3 completes on schedule; v1.0 live protocols
remain SS + trojan).

## Deliverables

1. `holo-quic` production connection module (`conn.rs`): the layer-6
   endpoint machinery lifted from the `cfg(test)` harness into
   production code, transport-agnostic — the caller drives
   `on_datagram` / `poll_transmit(now_ms)` and supplies wall or logical
   time. CUBIC (holo-net) bounds ApplicationData NEW data in the real
   (wall-clock) loop; Initial/Handshake flights keep the IW10 cap.
   FIN/EOF: `fin` stream frame + writer-close semantics.
2. Engine driver `quic` in `session.connect` dispatch (default-deny
   dispatch unchanged; honest milestone errors for everything else).
   Profile params (PSK model): `secret` (hex, 32 bytes, fail-closed if
   absent/short), `server`/`port` from the profile. Reachability probe
   = the full QUIC relay handshake itself ("connected" means the relay
   authenticated, mirroring the trojan probe precedent).
3. Named engine e2e tests over REAL loopback UDP (wall clock):
   - `full_chain_ipc_socks_quic_upstream`: import (programmatic
     Params → Profile, the registry path) → connect → SOCKS → tunnel →
     echo → stats → disconnect.
   - `quic_connect_refuses_profiles_without_secret`: fail-closed param
     validation (regression).
   - `performance_throughput_quic_relay_loopback`: 8 MB relayed,
     debug-build floor 0.1 MB/s (the pinned calibration from
     docs/S3-TEST-PLAN.md; release precision per the D-0032
     ignored-release precedent).
   - `memory_stays_bounded_under_quic_relay`: Linux-only, 64 MB
     relayed, RSS growth < D-0015 8 MB ceiling.
4. Determinism rule unchanged: the seed-42 lossy-link acceptance keeps
   running on the SAME production connection code, now via the lifted
   module with injected logical time. Its pinned ceilings (docs/
   S3-TEST-PLAN.md table) hold; observed counter values may shift
   strictly downward from the run-25 baseline because the 2026-12-01
   PTO-disarm fix removed spurious probes.

## Out of scope (unchanged from the charter)

No 0-RTT, no connection migration, no qlog, no QUIC v2, no live-network
interop claim, no networked relay server binary (the loopback relay
peer is the in-crate server, the holo-tls loopback-server precedent).

## Acceptance gate

Layer 7 is acceptance-complete when all four engine tests above are
green locally AND CI-verified (the full matrix), the seed-42 acceptance
still passes, `memory_graph.py check` + `memory_rag.py smoke` are green
over the new named tests, and the S3 test-count charter (~25 tests)
is met or the shortfall is recorded honestly. Then the S3→S4 gate
(record 0009) convenes per WORKFLOW §2 — full panel, live evidence
mechanisms per gate-0008's standing consequence.
