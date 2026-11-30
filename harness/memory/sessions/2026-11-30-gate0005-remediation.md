# Session journal — 2026-11-30 — gate-0005 remediation (run 15)

Run: remediation of every binding condition compiled in
`harness/adversarial/verdicts/0005-s2-to-s3-gate.md` (S2→S3 gate HALTED:
1x PROCEED_WITH_CONDITIONS, 3x BLOCK). Delivery: PR #4 commits on
`vibe/s2-trojan-driver-102b70` per the owner's PR-based instruction (same
pattern as runs 13/14; no main-branch backup push attempted — see
BACKUPS.md).

## What was done (condition by condition)

- **A2-C1 (DONE earlier in this run):** `Aes256Gcm` variant removed from
  `holo-tls::AeadAlg`; 0x1302 now falls to the catch-all
  `UnsupportedCipherSuite`; offered lists are `[0x1301, 0x1303]`
  (Hs::new + flight builder + test-only canonical codec); old
  negotiated-0x1302 test replaced by
  `e2e_server_selecting_unoffered_suite_aborts` (1:1 — no count drop);
  deterministic-flight digest re-pinned
  `530a2b24e80bfaccdc817aefbc43a082312b30d6875c104ce22ef6fb0b714e67`.
  holo-tls 63/63 green. Transcript doc updated (0x1302 deliberately not
  offered; RFC 8448 trace tests untouched — they pin the RFC's own bytes).
- **A2-C2 (parser half, A2-F3):** `holo-trojan::parse_request` bounds
  fixed — ATYP 0x03 now guards `rest.len() < 2` before reading `rest[1]`;
  domain length bound changed `consumed + 3` → `consumed + 4` (port 2
  bytes + CRLF must exist); made `pub(crate)` + documented; NEW test
  `parse_request_truncated_inputs_return_none_never_panic` (every strict
  prefix of a valid request → None, bare ATYP cases, unknown ATYP).
  holo-trojan 9/9 green.
- **A2-C2 (threat-model half):** `docs/THREAT-MODEL.md` §B amended to
  match D-0033 (SNI masking CUT; pinning-semantics + fingerprinting
  justification inlined; amendment labeled A2-C2).
- **A3-C1 (inherited holo-crypto tidy, gate-0004 record):** the ~1004
  lines of crate-scope (indented top-level) test fns in
  `holo-crypto/src/lib.rs` (SHA-224 vectors through the RFC 8448 §3
  secret-chain replay) moved INTO the existing `#[cfg(test)] mod tests`;
  no rename, no assertion change, no duplicate fn names (verified by
  name-set intersection before the move). holo-crypto 62 passed /
  2 ignored — same counts as before the move.
- **A3-C2:** NEW `performance_throughput_trojan_tls_loopback` (8 MB
  through SOCKS5 → trojan/TLS tunnel → echo; debug floor 0.1 MB/s —
  measured 0.6 solo / 0.2 under full-suite parallel debug load; software
  TLS dominates in debug; release-mode precision per the D-0032
  ignored-release precedent) and NEW linux-only
  `memory_stays_bounded_under_trojan_tls_relay` (64 MB relayed, RSS
  growth +788 KB observed local, asserted < 8 MB per D-0015), both via a
  shared `setup_trojan_socks` helper. ROADMAP standing text reconciled:
  the "< 2 MB" precedent phrasing corrected to D-0015's 8 MB budget.
- **A3-C3:** S3 charter amended IN ROADMAP BEFORE S3 STARTS: deterministic
  loss/recovery criterion (scripted seeded drop pattern, bounded
  retransmission count, zero timing/randomness flake surface),
  byte-exact fixture decode criterion with provenance, implementation
  dependency order (crypto → pn/header-protection → framing/reassembly →
  loss recovery → relay wiring), throughput/memory acceptance (same
  regression pair pattern, D-0015 ceiling).
- **A3-C4:** the 6 R-05 oracle release artifacts downloaded and their
  sha256 pinned in the `Interop oracle` CI staging step
  (`sha256sum -c` after fetch); staged binary versions verified
  (sslocal `--version` grep 1.25.0; `sing-box version` grep 1.14.6);
  bump policy comment: version bump + hash update + full three-OS re-run
  in ONE change. Digests computed locally from the pinned release URLs
  (gh release download; curl is sandbox-blocked).
- **A1-C1:** README badge + totals corrected to the verified workspace
  run (224 countable test fns; 210 hermetic + 13 ignored on Linux);
  the historical "120/120" narrative explicitly marked HISTORICAL;
  `cargo test` quick-start line updated; `docs/ARCHITECTURE.md` counts
  corrected (holo-ss 7→13 unit, holo-trojan 8→9, holo-engine 2+8→2+10,
  holo-crypto 62→"64 fns: 62 default + 2 release-only"); both ROADMAP
  script citations corrected to their committed paths
  (`harness/scripts/verify/verify_x25519_rfc7748.py`,
  `harness/scripts/verify/rsa_ground_truth.py`) — both verified present.
- **A4-C3:** `harness/memory/graph/memory_graph.py` coverage gate
  hardened: (1) journal identity is now the FULL repo-relative path in a
  session node's `refs` — exactly one SES node per journal (the old
  date-prefix derivation collapsed same-day journals, so run-14's node
  was not required); (2) every `T-*` test node must be the destination of
  at least one `tested_by` edge. Backfilled the graph: NEW
  `SES-2026-11-20g` (the 2026-11-20 cross-validation journal had NO
  session node — a real coverage hole the old gate hid) + 8 missing
  `tested_by` edges for gate-0001-era T-nodes (entropy ×3 → holo-util,
  datadir → holonetd, mem-bounded → holo-engine, ss-probe/salt-replay →
  holo-ss, loopback-refusal → holo-socks; each test verified present
  in-tree before linking) + `GATE-0005` node with `gates S3` /
  `reviewed_in SES-2026-11-30b`. NEGATIVE DEMONSTRATIONS (in-memory,
  files untouched): removing SES-2026-11-30b + its edges → check FAILS
  ("session 2026-11-30-r05-interop-harness.md (no graph node refs …)");
  removing `holo-ss → T-ss-interop-oracle` → check FAILS ("test node
  T-ss-interop-oracle (no tested_by edge …)"); unmodified graph → check
  OK.
- **A4-C4:** `docs/RESTORE.md` gained an explicit status-classification
  table: PRESENT (in-tree, CI-verified) vs ABSENT — historical rebuild
  plan only (holo-quic, holo-provider, system crates) vs PARTIAL
  (frontends/packaging); the holo-tls rebuild bullet annotated HISTORICAL
  (current tree: no 0x1302 per A2-C1, no SNI masking per D-0033); gate
  records must not treat historical build claims as shipped evidence.
- **A4-C2** was already done at record-0005 write time (BACKUPS.md
  run-13/14 reconciliation lines + record blob sha256 quote).

## Verification

- `cargo test --workspace` (debug, Linux): 210 passed / 0 failed /
  13 ignored (2 release-mode crypto stress per D-0032, 10 R-05 interop,
  1 doc guard). Interop explicit suite 10/10 vs real oracles (local,
  oracle binaries already staged in the sandbox from run 14).
- Per-crate source-level `#[test]` counts: 224 total countable
  (holo-config 10, holo-crypto 64, holo-engine 12, holo-net 10,
  holo-proto 2, holo-ss 23 = 13 unit + 10 interop, holo-socks 10,
  holo-theme 10, holo-tls 63, holo-trojan 9, holo-util 10, holonetd 1).
  Test count never dropped (221 → 224; the replaced 0x1302 test is 1:1).
- `memory_graph.py check` OK (183 nodes / 160 edges) +
  `memory_rag.py smoke` OK (507 chunks).
- MSRV: `cargo +1.77.2 check` — green (zero new warnings).

## REMAINS

- Re-launch the three blocking reviewers (A2/A3/A4) as fresh Copilot
  issues citing the remediation commit SHAs (blind, parallel, single-role
  prompts, base = remediation HEAD); aggregate record 0006; the S2→S3
  transition only proceeds on all-non-BLOCK consensus.
- CI verification for this remediation tree rides the run-15 push to
  PR #4 (per-OS ledger to be reconciled in the run-15 closure line).
- PR #6/#11/#12/#13 (verdict draft PRs) + issues #5/#8/#9/#10: verdict
  content is already transcribed verbatim into record 0005; leave
  open/close for the owner after record 0006.
