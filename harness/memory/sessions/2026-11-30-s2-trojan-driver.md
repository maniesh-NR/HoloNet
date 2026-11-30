# Session 2026-11-30 — run 13: S2 driver deliverable (trojan over holo-tls wired into session.connect)

Owner instruction: continue the roadmap and push completed stages as pull
requests. Executed owner-input-free S2 work per the D-0036 standing charter.

## Scope executed (S2 binding condition 1 — the driver deliverable)

- **holo-crypto: SHA-224** (FIPS 180-4 §5.3.2 IV + §6.2.2 compression,
  28-byte truncation). The SHA-2 message-schedule/compression round was
  extracted into one shared `sha2_compress` + `sha2_pad` (SHA-256 behavior
  unchanged, all 51 existing KATs green). +2 tests: the four FIPS vectors
  ANDed with the Python-hashlib ground truth, plus a domain-separation pin
  (`sha224(m) != sha256(m)[:28]` — a truncated-SHA-256 trojan hash would
  fail real-server auth silently).
- **holo-tls: split-halves two-thread relay support** (prerequisite: the
  holo-socks pump model needs independent directions):
  - `ClientConn::split_rw() -> (ClientReadHalf, ClientWriteHalf)` — socket
    duplicated via `try_clone`, per-direction key state moved to its half
    (TLS 1.3 keys are unidirectional, §7.2, so the sequences stay exact).
    Read state (read_app/next_app_record) extracted into shared free fns —
    ClientConn::read keeps its fail-alert path; the read half documents
    honestly that a fatal READ error cannot alert (write half owns the
    write keys; the relay teardown is the visible outcome).
  - `ServerEchoSession::split_rw() -> (ServerReadHalf, ServerWriteHalf)`
    for the trojan loopback test server's live two-direction relay.
  - `server::loopback_cert_der()` made `pub` (cross-crate fixture use).
  - No behavior change to existing paths; all 63 holo-tls tests green.
- **NEW CRATE holo-trojan** (driver-level, D-0014/D-0035): trojan-gfw
  framing over holo-tls — request = hex(SHA224(password)) CRLF + SOCKS5
  address (ATYP 0x01/0x03/0x04 + port BE) CRLF, then raw relay. SPKI pin
  REQUIRED (fail-closed; no insecure mode), SNI = `sni` param or server
  host. UDP refused with the honest v0.4 milestone error. `TrojanDialer`
  implements `holo_proto::Dialer`; `TrojanConn` implements
  `holo_proto::TunnelConn` via split_rw. `parse_pin_hex` strict (64 hex).
  +8 named tests: auth hash vs Python hashlib ground truth, strict pin
  parsing, framing bytes (domain/v4/v6), UDP milestone, probe-then-dial,
  300 KB loopback e2e relay, wrong-password refusal (server closes, never
  relays), wrong-pin refusal (handshake aborts).
  `holo-trojan::testserver` = shipped loopback test infrastructure (same
  precedent as `holo-tls::server`): TLS accept + constant-time auth check
  + live bidirectional relay; tolerates probe connections.
- **holo-config**: trojan link importer accepts `pinSHA256=` → `pin_sha256`
  param (same convention hysteria2 already uses). Test extended.
- **holo-engine**: `start_data_plane` now dispatches per driver —
  `shadowsocks` (unchanged) and `trojan` (new) build their dialers and
  share the SOCKS/shaper/session tail. Trojan reachability probe at
  connect = the full pinned TLS handshake itself (`TrojanDialer::probe`,
  clean close) — "connected" means the endpoint authenticated, not that a
  port answered. Missing `pin_sha256` refuses connect with an actionable
  error (fail-closed). +2 named integration tests:
  `full_chain_ipc_socks_trojan_upstream` (import → connect → tunnel →
  echo → stats → disconnect, 300 KB through the trojan tunnel — the
  charter's named end-to-end shape) and
  `trojan_connect_refuses_profiles_without_pin`.

## Defect found + fixed mid-run

- The SS-path plain-TCP probe semantics do NOT transfer to trojan: the
  probe's bare TCP connect poisons a TLS server (consumed as a failed
  handshake). Resolved by making the trojan probe a real pinned TLS
  handshake (honest for this protocol), and the test server tolerant of
  requestless connections.

## Verification

- Workspace local: 206 green / 0 failed / 2 ignored (x25519 release-mode
  iterated, D-0032) — per-crate: config 10, crypto 61, engine 2+8, net 10,
  proto 2, socks 10, ss 13, theme 10, tls 63, trojan 8, util 8,
  holonetd 1.
- Static `#[test]` countable: 210 (was 198).
- Cargo.lock v3 HELD (the v4 rewrite fired once on `cargo test` — caught
  immediately, restored, `cargo check --locked` green after).
- MSRV canary: `cargo +1.77.2 check --workspace` green (toolchain
  reinstalled in a fresh sandbox).
- Zero third-party crates still (lock diff: holo-tls dep edge on
  holo-engine + the holo-trojan package only).
- CI verification rides the run-13 push (per-OS ledger to be reconciled at
  closure; Tests (holo-trojan) step added to ci.yml).

## S2 remaining (before gate 0005)

- R-05 subprocess-oracle interop harness (CI-side; gate-0004 condition).
- Gate 0005 (S2→S3) per WORKFLOW §2.6 once the ledger is reconciled.

## Decisions

- No new D-numbers: everything above executes the existing S2 charter
  (D-0014/D-0035 + gate-0004 conditions). The probe-semantics change is a
  protocol-level necessity documented in the journal, not a charter
  amendment.
