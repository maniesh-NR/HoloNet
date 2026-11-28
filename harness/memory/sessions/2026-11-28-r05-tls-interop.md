# Session journal — 2026-11-28 (claude.ai session, owner-directed; z.ai cron paused): R-05 TLS-layer interop slice

Not a cron-fired run: the owner opened a claude.ai session on the HoloNet
project while the z.ai standing session (job 550825, next firing
2026-11-28 18:00 UTC) was paused. Base = origin/main 93838e1 (run-12
closure). No push credentials in this session: the work is a local branch
`r05-interop-openssl` + patch for the owner to land BEFORE the 18:00 UTC
firing (whose session-start ritual reconciles/rebases onto main).

## Session-start
- Toolchain absent in this sandbox -> `apt` rustc-1.80.1 + cargo-1.80
  (NOT rustc 1.100.0; fine for MSRV 1.77.2, and cargo 1.80 keeps
  `Cargo.lock` at v3 — verified before and after every run).
- Baseline BEFORE changes: workspace **194 passed / 0 failed**, matching
  the run-12 CI-verified ledger. (`rustdoc` absent from the apt packages,
  so doctests could not run here — environmental.)
- `update_memory.py --check` fails on a `--depth 1` clone (anchor commit
  not an ancestor); passes after `git fetch --unshallow`.

## What was built
- `engine/crates/holo-tls/tests/interop_openssl.rs`: generates a throw-away
  RSA-2048 cert (SAN = test hostname), computes the SPKI pin (SHA-256 over
  the SPKI DER via holo-crypto), starts `openssl s_server -tls1_3 -rev`,
  drives `Client::connect`, exchanges app data. 6 tests, all `#[ignore]`
  so a machine without openssl can never count them as passed: AES-128,
  ChaCha20, default server, server-preference AES-256-SHA384, wrong pin,
  wrong hostname. CI: new Linux-only step after "Tests (holo-tls)"
  (macOS ships LibreSSL, Windows has no openssl CLI).
- Client fixes in `client.rs` (D-0038): post-handshake NewSessionTicket
  consumed/validated; 0x1302 no longer offered; new error variant
  `MalformedNewSessionTicket` -> `decode_error`.

## Findings (reproduced against OpenSSL BEFORE fixing)
1. First run: handshake OK but `read` failed with `UnsupportedHandshake(4)`
   — OpenSSL sends NewSessionTicket right after the handshake (`-no_ticket`
   does not suppress it in TLS 1.3).
2. With `-serverpref -ciphersuites TLS_AES_256_GCM_SHA384:...`: handshake
   failed `AeadOpen("gcm: tag mismatch")` — suite 0x1302 selected, SHA-256
   schedule on our side vs SHA-384 on the server's. A default OpenSSL
   server honours the client's order, so the hazard only appears with
   server-preference (common in production).
3. Golden-hash test failed after the offer change; verified the drift is
   exactly the removed `13 02` by reconstructing the old message (re-insert
   + length +2) and matching the OLD pin f20ba9fa…c907 before re-pinning.

## Evidence
- holo-tls lib: 63 -> **70** (+7: ticket ignored / coalesced+extension /
  fragmented across records / empty ticket / bad extensions length /
  KeyUpdate stays unsupported / interleave rejected; 0x1302 e2e converted).
- Interop (`cargo test -p holo-tls --test interop_openssl -- --ignored
  --test-threads=1`): **6/6** green.
- Workspace: **201 passed / 0 failed / 8 ignored** (2 x25519 + 6 interop),
  lock v3 held. Graph check green; `update_memory.py --check` green
  (unshallowed).
- NOT verified / NOT done: GitHub CI for this tree (no push); BACKUPS.md
  line (appended by `backup.sh` at push — the integrator should land via
  `bash harness/scripts/backup.sh "<summary>"`); README/ARCHITECTURE
  test-count citations (README badge still says 120, already stale).
- Expected per-OS ledger once CI runs: unit +7 everywhere -> **201 Linux /
  200 macOS / 200 Windows**; the 6 interop tests run only in the Linux
  interop step (not part of the ledger sum).

## Still open
- S2 trojan driver wired into `session.connect` (binding condition 1) —
  untouched here. R-05 PROPER (holo-ss vs shadowsocks-rust; trojan driver
  vs sing-box) — untouched; GitHub release binaries are reachable from the
  claude.ai sandbox allowlist, so this is feasible.
- KeyUpdate receive (RFC 8446 §4.6.3: a receiver MUST honor it) is still an
  explicit error — rarely sent (after ~2^24 records), but spec-required.
- AES-256-GCM on the wire needs SHA-384 (transcript, HKDF, PSS-SHA384).
- Gate 0005 (S2->S3) not convened.
