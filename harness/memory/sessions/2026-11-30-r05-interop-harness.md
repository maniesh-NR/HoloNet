# Session 2026-11-30 (run 14) — R-05 subprocess-oracle interop harness (the last S2 binding condition)

Owner instruction: continue the roadmap and push completed stages as pull
requests. Executed owner-input-free S2 work per the D-0036 standing charter.

## Scope executed (S2 binding condition — the R-05 interop harness)

- **NEW: `engine/crates/holo-ss/tests/interop.rs`** (R-05, progress-review-0002
  research backlog; D-0002 intact — the oracles are NEVER compiled into the
  workspace, they are pinned release binaries driven over TCP only):
  - Oracles: **shadowsocks-rust v1.25.0** (`ssserver`/`sslocal`) and
    **sing-box v1.14.6** (shadowsocks inbound + outbound), staged under
    `/tmp/oracle/bin` locally and `$RUNNER_TEMP/interop-bin` in CI by the new
    `Interop oracle` workflow job (downloads the pinned release archives,
    sets `HOLO_INTEROP_BIN_DIR`).
  - **Honesty contract encoded in the harness**: every test is `#[ignore]`d
    and runs ONLY in the explicit `cargo test -p holo-ss --test interop --
    --ignored` suite (the default workspace run stays hermetic); when the
    explicit suite runs, a missing `HOLO_INTEROP_BIN_DIR` or oracle binary is
    a HARD FAILURE — wire evidence, never absence of it. Pins are documented
    in the file header; upgrading an oracle = upgrade + re-run + same-change
    pin bump in ci.yml.
  - **Matrix: 10 `#[test]`, all interop.** Both directions (our client →
    oracle server; oracle client → our server) × {chacha20-ietf-poly1305,
    xchacha20-ietf-poly1305, aes-256-gcm} as availability allows
    (shadowsocks-rust release binaries lack `aead-cipher-extra`, so
    xchacha20 is verified against sing-box only), 300 KiB deterministic
    echo roundtrip each. The mac_data regression pin lives in holo-crypto
    (see below), not here.
  - `spawn_our_ss_server` + `serve_conn`/`ServePolicy` = the holo-ss loopback
    SERVER for the oracle-client direction (the anti-probing server path
    finally gets live peers, not just self-tests).

## Defects found + fixed (the harness earned its keep immediately)

- **CRITICAL wire defect (holo-crypto `mac_data`)**: `PAD16[aad.len() % 16..]`
  prepended 16 spurious zero bytes for every EMPTY AAD — and every
  shadowsocks AEAD chunk has empty AAD. Result: chacha20/xchacha20 holo-ss
  was NOT wire-compatible with ANY reference peer, while all 51 existing
  vectors stayed green (the §2.8.2 vector has a 12-byte AAD). Caught live:
  shadowsocks-rust 1.25.0 "decrypt length failed". Fix: pad16 must add ZERO
  bytes when `len % 16 == 0` (`&PAD16[..(16 - len % 16) % 16]`, both AAD and
  ct). +1 test `aead_chacha20poly1305_empty_and_aligned_aad` (empty-AAD and
  16-byte-AAD §2.8.2-derived ciphertexts from an independent Python RFC 8439
  reference; asserts identical ciphertext + distinct tags). **This defect
  means the R-05 harness is NOT bookkeeping — a real shipped interoperability
  bug existed until run 14.**
- **Protocol defect (holo-ss `ClientConn` read-half deadlock)**: reference
  servers send their salt only AFTER the client's first authenticated chunk,
  so the eager read-direction init deadlocked the production dial against
  every oracle. Read-half init is now LAZY on first read (`init_read`,
  master+method carried in `ClientConn`/`ClientReadHalf`;
  `set_read_master` stays as an optional eager override). Documented in-code
  with the R-05 rationale.

## CI (R-05 was CI-side by charter)

- New `Interop oracle (shadowsocks-rust / sing-box)` job in
  `.github/workflows/ci.yml`: all three OSes, stages the pinned binaries,
  runs the explicit `--ignored` suite with `--test-threads=2`; a missing
  oracle is a hard failure (no skip-to-green path).

## Verification

- Workspace default (hermetic): 207 green / 0 failed / 13 ignored (10 interop
  + x25519 release-mode + holo-tls doc) — per-crate: config 10, crypto 62,
  engine 2+8, net 10, proto 2, socks 10, ss 13, theme 10, tls 63, trojan 8,
  util 8, holonetd 1.
- Explicit interop suite against real oracles: 10/10 green (3.07 s) —
  direction A × {ssserver chacha20/aes-256-gcm, sing-box chacha20/xchacha20/
  aes-256-gcm} and direction B × {sslocal chacha20/aes-256-gcm, sing-box
  chacha20/xchacha20/aes-256-gcm}.
- Static `#[test]` countable: 221 (was 210).
- Cargo.lock v3 HELD (no dependency changes; oracles are subprocesses).
- MSRV canary: `cargo +1.77.2 check --workspace` green (one pre-existing
  holo-ss `SaltCache::len` dead-code warning, identical on stable — zero new
  warnings).
- CI-VERIFIED (run-14 push): run 46344515000 @ 9cfd50c — 9/9 SUCCESS
  (Test × 3 OSes, Harness audit, Cross-compile, MSRV 1.77.2, Interop oracle
  × 3 OSes). Interop suite 10/10 on EVERY OS: Linux 3.28 s, macOS 5.89 s,
  Windows 5.49 s. Per-OS visible ledger: 207 Linux / 207 macOS /
  207 Windows (+10 interop each in the interop job).

## S2 remaining

- Gate 0005 (S2→S3) per WORKFLOW §2.6 once the run-14 ledger is reconciled.

## Decisions

- No new D-numbers: R-05 execution was already chartered (progress-review-0002
  backlog, CI-side only). The mac_data fix is a bug fix under the existing
  zero-dependency + vector-ground-truth rules, not a charter amendment.

## CI ledger (run-13 stack @ ab6c266, reconciled before the run-14 push)

- Run 46340313487 @ ab6c266: 6/6 SUCCESS (Test Linux/macOS/Windows, Harness
  audit, Cross-compile, MSRV 1.77.2). Visible test counts recorded by the
  run-13 job output (holo-trojan step green on every OS).
- Per-OS interop numbers reconciled above (10/10 × 3 OSes) — the note below
  predates the run-14 CI completion and is superseded by it.

## CI stabilization during run-14 closure (3 attempts, each evidence-backed)

- Attempt 1 (9fa80f6): Windows interop job failed in the staging step —
  "tar: Cannot connect to D: resolve failed": GNU tar treats the `D:` drive
  prefix of `$RUNNER_TEMP` as a REMOTE HOST.
- Attempt 2 (2a4cf76): `--force-local` fixed Windows but broke macOS —
  bsdtar (libarchive) rejects the flag outright ("Option --force-local is
  not supported"), and Windows STILL failed: the Windows oracle packages
  are `.zip`, which GNU tar cannot read at all ("This does not look like a
  tar archive").
- Attempt 3 (9cfd50c, green): portable staging — `cd "$RUNNER_TEMP"` and
  relative paths (no drive-letter colons reach tar anywhere), zips
  extracted via `python -m zipfile -e` (python preinstalled on all
  runners), tar.xz via plain `tar -xf`.
