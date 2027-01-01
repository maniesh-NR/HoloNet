# PROJECT_MEMORY — HoloNet operational state (single compressed source of truth)

Owner protocol (2026-11-19, pstack principles, D-0016; hooks/gate D-0021): this file is the
TOKEN-EFFICIENT OPERATIONAL VIEW — tech-stack rules, active playbook,
verification contracts. The BINDING durable memory stays in
`harness/memory/*` (append-only DECISIONS/LESSONS/BACKUPS, STATE,
ROADMAP, session journals; gate records in `harness/adversarial/verdicts/`,
hash-chained). On any conflict: harness is authoritative; update both.
`update_memory.py` (repo root) appends the git-activity section below;
run at session start; `--check` gates structure/freshness and
`--install-hooks` installs the pre-/post-commit hooks (D-0021).
Zero-noise rule: no raw history dumps beyond that
section — summarize decisions/files/next-steps only.

## Tech Stack & Architecture Rules (invariants)

- GPL-3.0-or-later monorepo. Engine: pure-std Rust, edition 2021,
  **zero third-party crates (D-0002)**, MSRV **1.77.2** (Win7 SP1 /
  macOS 10.15 floor). 11 crates under `engine/crates/` (holo-util,
  -config, -theme, -proto, -engine, -net, -crypto, -ss, -socks,
  holonetctl, holonetd). Frontends: app_flutter (Android), app_kmp
  (macOS), app_qt (Win/Linux); NDJSON JSON-RPC to holonetd
  127.0.0.1:7977; Material You via one verified Rust color engine.
- **Cargo.lock stays `version = 3`** — modern cargo silently rewrites
  v3→v4 and breaks the 1.77.2 CI job; re-check after EVERY cargo run
  and journal it. (Violated by the 0003 run — the v4 rewrite rode to
  origin/main; found + restored to v3 on 2026-11-20 run 3.)
- `unsafe`: forbidden except the chartered S1 Windows entropy FFI in
  `holo-util/src/rand.rs` (D-0008), fail-closed entropy everywhere.
- Honesty rules: no fake success — non-live drivers return milestone
  errors; test counts only ever quoted from tree/CI evidence.
- Hash-anchored records: verify at BLOB level
  (`git show HEAD:<path> | sha256sum`); `harness/**` is LF-pinned.
- Host (owner Windows PC): no Rust/MSVC — verification = static +
  GitHub API (anonymous for conclusions; cached git credential for
  logs: `git credential fill`, GCM_INTERACTIVE=never, never echo
  token). Copilot cloud sandbox available for real Linux execution.
- AGENT MEMORY ACCESS (D-0027/D-0028): do NOT load whole memory files —
  retrieve first: `python harness/memory/graph/memory_rag.py ask
  "<query>" [--json]` (BM25 chunks + graph context); structured lookup:
  `python harness/memory/graph/memory_graph.py query <id|--type:T
  |--status:S> [--rel R]`; both validated in the harness-audit CI job.
  Graph/markdown stay authoritative; RAG is the read layer.

## Current objective

RUN 37 (2027-01-01, cron-fired session, job 593420): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD db2689b (the run-36 closure
backup) verified (run 53015925083 6/6; ledger re-reconciled fresh in
run 37 from that run's own job logs, all byte-size-checked: 217 Linux
/ 216 Windows / 216 macOS incl. the +10 socks-redirect correction on
every OS; "Z test result:" prefix greps; run polled in-window by run
36 — zero unpolled MAIN pushes to run 37). Twenty-fourth stale-tree
restore caught by ls-remote-FIRST (local 93838e1 — the same stale
snapshot for the twenty-first time, remote db2689b strict-ahead →
reset --hard + clean; tree fully clean, NO root-owned strays this
restore; thirty-second toolchain wipe; run-36 PATH lesson held
first-try). Post-fetch: branch set 17 and open-PR set 14 BOTH match
the KNOWN post-run-36 sets — no owner activity; PR #26 unchanged
overnight (still its one FAILED run 52913784822, E0596 'drain' borrow
in holo-tls lib-test — branch campaign's own fix, none pushed,
RECORDED NOT ACTED). Branch tip f790e9f STILL run-less (twenty-fourth
182-run audit) → gate 0009 stays DRAFT; fork merge order + PR #25
remain owner calls; no new D-* (branch owns D-0038..D-0041). No
parallel work (S4 gated behind 0009). Cron chain 593420 → 594242.

RUN 36 (2026-12-31, cron-fired session, job 592390): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD 27d289f (the run-35 closure
backup) verified (run 52811219395 6/6; ledger re-reconciled fresh in
run 36 from that run's own job logs, all byte-size-checked: 217 Linux
/ 216 Windows / 216 macOS incl. the +10 socks-redirect correction on
every OS; "Z test result:" prefix greps; run polled in-window by run
35 — zero unpolled MAIN pushes to run 36). Twenty-third stale-tree
restore caught by ls-remote-FIRST (local 93838e1 — the same stale
snapshot for the twentieth time, remote 27d289f strict-ahead →
reset --hard + clean; the run-35 root-owned strays WERE removable this
time — tree fully clean; thirty-first toolchain wipe; bare cargo NOT
on PATH in fresh non-login shells — PATH prefix fix recorded).
Post-fetch: branch set 17 = KNOWN 16 + NEW s2-keyupdate-receive, open
PRs 14 = KNOWN 13 + NEW #26 ('holo-tls: KeyUpdate receive + §4.6.3
response (stacked on #3)', head 326bee5, base s2-trojan-driver) — the
branch campaign's own S2 continuation; its PR run 52913784822 FAILED
(all 3 Test jobs, error[E0596] 'drain' borrow in holo-tls lib-test;
audit/MSRV/cross green) — RECORDED, NOT ACTED ON (PR-only line, the
branch campaign owns the fix). Branch tip f790e9f STILL run-less
(twenty-third 181-run audit) → gate 0009 stays DRAFT; fork merge order
+ PR #25 remain owner calls; no new D-* (branch owns D-0038..D-0041).
No parallel work (S4 gated behind 0009). Cron chain 592390 → 593420.

RUN 35 (2026-12-30, cron-fired session, job 591171): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD 9f96335 (the run-34 closure
backup) verified (run 52582065281 6/6; ledger re-reconciled fresh in
run 35 from that run's own job logs, all byte-size-checked: 217 Linux
/ 216 Windows / 216 macOS incl. the +10 socks-redirect correction on
every OS; "Z test result:" prefix greps; the run IS the run-34 closure
push itself — zero unpolled pushes to run 36). Twenty-second
stale-tree restore caught by ls-remote-FIRST (local 93838e1 — the same
stale snapshot for the nineteenth time, remote 9f96335 strict-ahead →
reset --hard; two root-owned untracked dirs packaging/ internal/ =
harmless restore strays, left in place; thirtieth toolchain wipe).
Post-fetch branch/tag/PR listing = the KNOWN snapshot-artifact set
(date-checked run 18), not re-recorded as owner activity. Branch tip
f790e9f STILL run-less (twenty-second 179-run audit) → gate 0009
stays DRAFT; fork merge order + PR #25 remain owner calls; no new D-*
(branch owns D-0038..D-0041). No parallel work (S4 gated behind 0009).
Cron chain 591171 → 592390.

RUN 34 (2026-12-29, cron-fired session, job 590088): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD 4fbdc3f (the run-33 closure
backup) verified (run 52355492080 6/6; ledger re-reconciled fresh in
run 34 from that run's own job logs, all byte-size-checked: 217 Linux
/ 216 Windows / 216 macOS incl. the +10 socks-redirect correction on
every OS; "Z test result:" prefix greps; run polled in-window by run
33 — zero unpolled pushes to run 35). Twenty-first stale-tree restore
caught by ls-remote-FIRST (local 93838e1 — the same stale snapshot for
the eighteenth time, remote 4fbdc3f strict-ahead → reset --hard; the
tree came back CLEAN this time, no artifacts; twenty-ninth toolchain
wipe). Post-fetch branch/tag/PR listing = the KNOWN snapshot-artifact
set (date-checked run 18), not re-recorded as owner activity. Branch
tip f790e9f STILL run-less (twenty-first 178-run audit) → gate 0009
stays DRAFT; fork merge order + PR #25 remain owner calls; no new D-*
(branch owns D-0038..D-0041). No parallel work (S4 gated behind 0009).
Cron chain 590088 → 591171.

RUN 33 (2026-12-28, cron-fired session, job 588819): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD 410071e (the run-32 closure
backup) verified (run 52151223897 6/6; ledger re-reconciled fresh in
run 33 from that run's own job logs, all byte-size-checked: 217 Linux
/ 216 macOS / 216 Windows incl. the +10 socks-redirect correction on
every OS; "Z test result:" prefix greps; closure run polled IN-WINDOW
— zero unpolled pushes to run 34). Twentieth stale-tree restore caught
by ls-remote-FIRST (local 93838e1 — the same stale snapshot for the
seventeenth time, remote 410071e strict-ahead → reset --hard + clean
of 66 known-artifact untracked files; twenty-eighth toolchain wipe).
Post-fetch branch/tag/PR listing = the KNOWN snapshot-artifact set
(date-checked run 18), not re-recorded as owner activity. Branch tip
f790e9f STILL run-less (twentieth 177-run audit) → gate 0009 stays
DRAFT; fork merge order + PR #25 remain owner calls; no new D-*
(branch owns D-0038..D-0041). No parallel work (S4 gated behind 0009).
Cron chain 588819 → 590088.

RUN 32 (2026-12-27, cron-fired session, job 587890): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD 291a882 (the run-31 closure
backup) verified (run 51987235254 6/6; ledger re-reconciled fresh in
run 32 from that run's own job logs, all byte-size-checked: 217 Linux
/ 216 macOS / 216 Windows incl. the +10 socks-redirect correction on
every OS; "Z test result:" prefix greps). Nineteenth stale-tree
restore caught by ls-remote-FIRST (local 93838e1 — the same stale
snapshot for the sixteenth time, remote 291a882 strict-ahead →
reset --hard, no quarantine; twenty-seventh toolchain wipe). Post-fetch
branch/tag/PR listing = the KNOWN snapshot-artifact set (date-checked
run 18), not re-recorded as owner activity. Branch tip f790e9f STILL
run-less (nineteenth 176-run audit) → gate 0009 stays DRAFT; fork
merge order + PR #25 remain owner calls; no new D-* (branch owns
D-0038..D-0041). No parallel work (S4 gated behind 0009). Cron chain
587890 → 588819.

RUN 31 (2026-12-26, cron-fired session, job 586920): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD 2c9a7bc (the run-30 closure
backup) verified (run 51827067262 6/6; ledger re-reconciled fresh in
run 31 from that run's own job logs, all byte-size-checked: 217 Linux
/ 216 macOS / 216 Windows incl. the +10 socks-redirect correction on
every OS; "Z test result:" prefix greps). Eighteenth stale-tree
restore caught by ls-remote-FIRST (local 93838e1 — the same stale
snapshot for the fifteenth time, remote 2c9a7bc strict-ahead →
reset --hard, no quarantine; twenty-sixth toolchain wipe). Post-fetch
branch/tag/PR listing = the KNOWN snapshot-artifact set (date-checked
run 18), not re-recorded as owner activity. Branch tip f790e9f STILL
run-less (eighteenth 175-run audit) → gate 0009 stays DRAFT; fork
merge order + PR #25 remain owner calls; no new D-* (branch owns
D-0038..D-0041). No parallel work (S4 gated behind 0009). Cron chain
586920 → 587890.

RUN 19 (2026-12-14, cron-fired session, job 573702): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD 166ebd4 (the run-18 closure
backup) verified (run 49144924312 6/6; ledger re-reconciled fresh in
run 19 from that run's own job logs: 217 Linux / 216 macOS / 216
Windows incl. the +10 socks-redirect correction on every OS; "Z test
result:" prefix greps). Sixth stale-tree restore caught by
ls-remote-FIRST (local 93838e1 — the same stale snapshot for the third
time, remote 166ebd4 strict-ahead → reset --hard, no quarantine;
fourteenth toolchain wipe). Post-fetch branch/tag listing = the KNOWN
snapshot-artifact set (date-checked run 18), not re-recorded as owner
activity. Branch tip f790e9f STILL run-less (sixth 163-run audit) →
gate 0009 stays DRAFT; fork merge order + PR #25 remain owner calls;
no new D-* (branch owns D-0038..D-0041). No parallel work (S4 gated
behind 0009). Cron chain 573702 → 574956.

RUN 18 (2026-12-13, cron-fired session, job 572682): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD f3ff478 (the run-17
completion backup) verified with a FRESH CI run over the completion
commit itself (run 49008730756 6/6; ledger re-reconciled fresh from
that run's own job logs: 217 Linux / 216 macOS / 216 Windows incl.
the +10 socks-redirect correction on every OS; "Z test result:" prefix
greps; the local 217/0/3 baseline runs holo-socks inline, tying the
redirect math to the tree). Fifth stale-tree restore caught by
ls-remote-FIRST (local 93838e1 — the same stale snapshot run 17
caught, remote f3ff478 strict-ahead → reset --hard, no quarantine;
thirteenth toolchain wipe). Snapshot-artifact trap recorded: the
post-fetch "new" v0.3.2 tag family + release/* ui/* exec-2026-12-01
copilot/* branches date-checked BEFORE recording as owner activity —
they predate the session (v0.3.2-android published 2026-11-30). Branch
tip f790e9f STILL run-less (fifth 162-run audit) → gate 0009 stays
DRAFT; fork merge order + PR #25 remain owner calls; no new D-*
(branch owns D-0038..D-0041). No parallel work (S4 gated behind 0009).
Cron chain 572682 → 573702.

RUN 17 (2026-12-12, cron-fired session, job 571589): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD 0a772f1 (the run-16 closure
backup) re-verified (run 48844870815 6/6; ledger re-reconciled fresh
from that run's own job logs: 217 Linux / 216 macOS / 216 Windows incl.
the +10 socks-redirect correction on every OS; "Z test result:" prefix
greps; code identity vs 64bdbcfd is memory-only). Fourth stale-tree
restore caught by ls-remote-FIRST (local 93838e1, remote 0a772f1
strict-ahead → reset --hard, no quarantine; twelfth toolchain wipe).
Branch tip f790e9f STILL run-less (fourth 160-run audit) → gate 0009
stays DRAFT; fork merge order + PR #25 remain owner calls; no new D-*
(branch owns D-0038..D-0041). No parallel work (S4 gated behind 0009).
Cron chain 571589 → 572682.

RUN 16 (2026-12-12, cron-fired session, job 570276): CI-VERIFIED
MAINTENANCE, no engine changes — main HEAD 64bdbcfd (the run-15 closure
backup) re-verified (run 48614464293 6/6; ledger re-reconciled fresh
from that run's own job logs: 217 Linux / 216 macOS / 216 Windows incl.
the +10 socks-redirect correction on every OS; "Z test result:" prefix
greps; code identity vs f172e46 is memory-only). Third stale-tree
restore caught by ls-remote-FIRST (local 93838e1, remote 64bdbcfd
strict-ahead → reset --hard, no quarantine). Branch tip f790e9f STILL
run-less (third 159-run audit) → gate 0009 stays DRAFT; fork merge
order + PR #25 remain owner calls; no new D-* (branch owns
D-0038..D-0041). No parallel work (S4 gated behind 0009). Cron chain
570276 → 571589.

Background (run 13):

RUN 13 (2026-12-02, cron-fired session, job 550825): **S2 DRIVER
DELIVERABLE LIVE ON MAIN** — the holo-trojan crate (sha224 password
hash, upstream port-LAST request framing per trojan-gfw protocol.md,
pinned TLS via holo-tls, split-halves relay, shipped loopback testkit)
wired into session.connect (pin fail-closed, honest network milestone,
driver-prefixed probe) with the named e2e
trojan_import_connect_tunnel_echo_stats + the no-pin refusal test.
Local 217/0/3, lock v3 --locked verified; sha224/split/pin stage-1
pushed as 91db369 (CI 46716745505 green). BRANCH CAMPAIGN DISCOVERED
(vibe/s2-trojan-driver-102b70 = exec-2026-12-01; PRs #2/#3/#4/#17-#20/
#25; runs 13-26 journals; D-0038..D-0041 there): R-05 DONE, S2 driver
delivered independently, gate 0005 BLOCK -> remediation -> 0006/0007
BLOCK -> **0008 PROCEED — S2->S3 AUTHORITY RESTORED**, S3 layers 1-7
landed after it (holo-quic, incl. the owner-directed PTO/loss audits),
gate 0009 prompts staged pending green CI. Branch CI was RED (layer-7
delivery): root-caused as parallel RSS/throughput measurement
pollution (SS +70192KB with trojan+QUIC concurrent; solo-green), fixed
on the branch as f790e9f (RELAY_BENCH serialization, assertions
unchanged; 30 s TEST quic handshake budget). Gate records 0005-0008
copied VERBATIM to main's verdicts; chain verified client-side
(0004 = 55f3f989... -> 0005 9450950d... -> 0006 48215547... -> 0007
598bc7fc...). OPEN OWNER DECISION (GAP-main-branch-fork): merge order
between the two driver lines; the branch owns D-0038..D-0041 so main
recorded NO new D-* this run; gate 0009 + S4 wait on it; PR #25
(release/v0.3.2, HoloNet-SA-0002) rides the same decision. Cron chain:
549467 -> 550825 -> replacement (see BACKUPS).

## Verification contracts (how "done" is proven)

- Full matrix green on push: ubuntu/macos/1.77.2/cross-check/
  harness-audit green; windows REQUIRED-green since S1 item 0
  (D-0018 — the expected-red window is CLOSED). Verified green:
  run 44728988531 @ 937554f (2026-11-20; earlier 44703200189 @
  f433de4, 44700103379 @ d9e137e). Per-OS ledger for the CURRENT
  tree (db2689b, run-37-verified from run 53015925083's logs): 217
  Linux / 216 macOS / 216 Windows — visible sums 207/206/206 PLUS the
  redirected holo-socks 10 per OS (its result line never reaches job
  stdout; job green + the step's grep gate prove it; +10 re-verified
  from the tree); log lines carry "Z test result:" timestamp prefixes
  — reconcile before summing; 1 Linux-only SS RSS test is the per-OS
  delta; 3 ignored per OS.
- Memory regression budget: RSS growth < 8 MB over 64 MB relayed
  (D-0015; local reference +88–376 KB; runner variance absorbed).
- 89→99 `#[test]` countable: `grep -rn "#\[test\]" engine/crates
  --include="*.rs" | wc -l` → 124 countable (120 runnable Linux incl.
  run-10's +5 CFB +3 tls13 +9 bignum +6 x25519; 2 x25519 iterated tests
  are #[ignore], release-mode-only per D-0032; macOS/Windows expected
  119 each, socks reconciliation as always). Local 120-green; stage-1
  tree CI-VERIFIED (45488934917 @ d6c37a0 SUCCESS); stage-2 (x25519) CI
  rides the next push.
- Every run ends: `bash harness/scripts/backup.sh "<summary>"`
  (WORKFLOW §1.2; push = completion). Gate records quote SHA-256 in
  the BACKUPS.md line; next record number = 0004 (S1→S2 gate,
  sequence-numbered per WORKFLOW §2.6).

## Active playbook / todo

1. [owner] ~~D-0009/D-0013: advisory + signed v0.3.1~~ DECIDED run 7
   (D-0025, option (a)) AND EXECUTED (SA-0001 + GHSA-8h6m-w5qj-cq9g +
   v0.3.1 cut + drafts deleted).
2. [owner] ~~S5 credentials model~~ DECIDED run 7 (D-0026: embedded
   with recorded risk-acceptance; D-0001 amended for S5 operational
   creds; test fixtures stay synthetic).
3. [owner] ~~Confirm D-0014~~ RATIFIED 2026-11-26 (D-0035: confirmed
   unchanged — descope rule owner-ratified; same decision also records
   PAT rotation declined this round (old token kept, residual accepted)
   and CVE polling delegated to the executor). AMENDED same day
   (D-0036): the daily poll MERGED into the standing 18:00 UTC
   autonomous session (job 549467 — poll + owner-input-free roadmap +
   per-stage backups + parallel agents + mandatory pre-close next-day
   task refresh); S2 holo-tls is the open stage.
4. [dev] ~~S1 item 0~~ DONE 2026-11-20 (D-0018; ledger 76/75/75;
   expected-red window closed).
5. [dev] ~~S1 rest per amended charter: salt-replay cache, off-loopback
   refusal~~ DONE 2026-11-20 run 4 (A2-C1 SaltCache cap-1024 FIFO +
   A3-C4 loopback-only bind w/ HOLONET_PROXY_LISTEN_ANY override; +7
   named tests, local 83-green); ~~ProbeGuard decay, CSPRNG slow-close,
   close-vs-hang uniformity~~ DONE 2026-11-20 run 5 (D-0023: cap 1024
   stalest-eviction + full-jitter ceiling 2 s + auth read deadline 10 s;
   +3 named tests, local 86-green; lock-across-sleep defect fixed);
   remaining: ~~XChaCha standard switch (waits on D-0009/D-0013)~~
   DONE 2026-11-21 run 8 (D-0029 — standard 24-byte-counter wire +
   draft vectors; the zero-IV mislabel retired),
   ~~BLAKE2s (BLAKE2b cut unless justified)~~ DONE 2026-11-21 run 9
   (RFC 7693; SIGMA dual-sourced; Appendix B trace + Appendix E
   self-test + 16 KATs; +5 tests, local 97-green),
   X25519 (1M-vector execution mode decided first), AES-CFB,
   ExpandLabel, bignum/RSA. Rand-split
   enforcement DONE 2026-11-20 run 6 (D-0024).
6. [dev] ~~A4-C2 harness-audit~~ DONE 2026-11-19 (full-tree integrity
   audit, D-0017); ~~A4-C3 backup.sh guards~~ DONE (rebase/unmerged
   refusal + WARN durability, negative-tested).
7. [research→charter] R-01..R-15 / C-01..C-15 backlog in ROADMAP.

## Key facts snapshot (2026-11-20, run 6)

- Run 6 (S1a closing: rand-split, D-0024): local suite **87 green**
  (rustc 1.100.0 reinstalled via rustup — the recycle wiped ~/.cargo
  again; baseline 86/86 re-verified BEFORE changes); static 89;
  Cargo.lock v3 HELD post-run. Weak PRNG behind rand::nosec
  (doc-hidden), ALL re-export paths closed (incl. the crate-root
  `pub use rand::{bytes, fill}` — found by the run's call-site map;
  leaving it would have defeated a module-only split), named audit
  test CI-enforces the two-entry allowlist (definition + holo-config
  profile IDs); both negative paths demonstrated live (planted scratch
  violation → audit FAIL with file:line; old root call → E0425).
  **CI-VERIFIED: run 44728988531 @ 937554f all-green (6/6 jobs) —
  per-OS ledger 87 Linux / 86 macOS / 86 Windows** (visible sums
  77/76/76 + the redirected holo-socks 10, reconciled; README +
  ARCHITECTURE citations updated).
- Run 5 (S1 hardening second pass): local suite **86 green**
  (baseline 83/83 re-verified before changes); push LANDED; CI
  44700103379 + 44703200189 all-green (ledger 86/85/85).
- Run 5 PUSH LANDED (owner PAT via env-var credential helper only):
  origin/main ef19a6f..f433de4; CI all-green 6/6 on BOTH pushes
  (44700103379 @ d9e137e = the 83-tree; 44703200189 @ f433de4 = the
  86-tree, ledger 86/85/85); the v4 lockfile regression's CI failure
  @ ef19a6f confirmed the canary logic.
- SHIPPED run 5: holo-net ProbeGuard cap (A1-F8) + holo-ss full-jitter
  slow-close w/ explicit ceiling (A3-C10) + holo-ss auth read deadline
  (A2-F6) — named tests green; ROADMAP + THREAT-MODEL §C annotated
  with honest residuals; D-0023 records all three decisions. serve_conn
  gained a ServePolicy param (all call sites updated). ProbeGuard-lock
  -across-sleep serialization defect found by inspection and fixed.
- Gate 0001 PASSED (S0→S1); progress review 0002 PASSED (4×
  PROCEED_WITH_CONDITIONS); cross-validation 0003 PASSED (4× PWC, 0
  BLOCK; A2-C1/A3-C4 closed run 4, the three remaining server-path
  items closed run 5). Next record: 0004 = the S1→S2 gate.
- Known shipped-plane gaps (chartered in S1, post-run-6): xchacha
  mislabel (owner decision first); crypto primitives
  BLAKE2s/X25519/AES-CFB/ExpandLabel/bignum-RSA not yet landed
  (S1b/S1c). Rand-split CLOSED run 6 (D-0024).
- Release surface (run 7): v0.3.1 family PUBLIC (4 per-OS + main with
  signed manifest + SA-0001), v0.3.0 (src), v0.2.0-linux (kept,
  unaffected), empty v0.2.0. All 7 phantom per-OS DRAFTS deleted
  (D-0025); GHSA-8h6m-w5qj-cq9g published, CVE requested — still
  unassigned as of the 2026-11-26 poll (cve_id null); daily automated
  poll scheduled (D-0035).
- Hygiene: `SaltCache::len` unused outside tests (run-4 artifact,
  warning only, recorded in the run-5 journal).
- Run 14 (2026-12-10, job 558452): CI-VERIFIED MAINTENANCE, no engine
  changes — main HEAD 07ab5df re-verified (run 46736759388 6/6; ledger
  217/216/216 RE-RECONCILED from job logs; "Z test result:" prefix
  grep). Sandbox-start anomaly: restored tree was a run-12-era
  snapshot → quarantined, fresh-cloned (trust the remote, ls-remote
  FIRST). Branch tip f790e9f has NO CI run (all 156 runs searched;
  ci.yml is healthy: [main] filter + pull_request, NO
  workflow_dispatch; the sync simply produced no run) → gate 0009
  deferral recorded, stays DRAFT. CVE poll null; PR #25 untouched;
  cron 558452 → 569008.
- Run 15 (2026-12-11, job 569024): CI-VERIFIED MAINTENANCE, no engine
  changes — main HEAD f172e46 re-verified (run 48374424390 6/6;
  ledger 217/216/216 re-reconciled from that run's own job logs; the
  +10 socks-redirect mechanism identified at CI-step level and
  re-verified from the tree: cargo test -p holo-socks = 10). Second
  stale-tree restore caught by ls-remote-FIRST (local 93838e1, remote
  f172e46 strict-ahead → ff-only, no quarantine). f790e9f STILL no CI
  run (158-run audit) → gate 0009 stays DRAFT. L-display-mask lesson:
  eaten-display cuts both ways (byte-verify before recording AND
  before fixing); SES-2026-12-10's stored artifact corrected at byte
  level. CVE null; PR #25 untouched; cron 569024 → 570276.
- Run 16 (2026-12-12, job 570276): CI-VERIFIED MAINTENANCE, no engine
  changes — main HEAD 64bdbcfd re-verified (run 48614464293 6/6;
  ledger 217/216/216 re-reconciled fresh from that run's own job
  logs). THIRD stale-tree restore caught by ls-remote-FIRST (local
  93838e1, remote 64bdbcfd strict-ahead → reset --hard, no
  quarantine; eleventh toolchain wipe). f790e9f STILL no CI run
  (third audit, 159 runs) → gate 0009 stays DRAFT. Tooling note: job-
  logs 302 + python urllib auth-forwarding 401 — re-request Location
  without auth. CVE null; PR #25 untouched; cron 570276 → 571589.

- Run 17 (2026-12-12, job 571589): CI-VERIFIED MAINTENANCE, no engine
  changes — main HEAD 0a772f1 re-verified (run 48844870815 6/6;
  ledger 217/216/216 re-reconciled fresh from that run's own job
  logs). FOURTH stale-tree restore caught by ls-remote-FIRST (local
  93838e1, remote 0a772f1 strict-ahead → reset --hard, no quarantine;
  twelfth toolchain wipe). f790e9f STILL no CI run (fourth audit,
  160 runs) → gate 0009 stays DRAFT. CVE null; PR #25 untouched; cron
  571589 → 572682.

## Recent Progress & Git Activity

```text
### Commit: db2689b - backup: backup: run 36: CVE null; 27d289f CI 52811219395 6/6 ledger 217/216/216; f790e9f no run 23rd; PR #26 recorded; 0009 DRAFT; cron 592390->593420 --allow-untracked (maniesh-NR, 2026-12-31)
### Commit: 27d289f - backup: run 35: CVE null; 9f96335 CI 52582065281 6/6 ledger 217/216/216 re-reconciled; f790e9f no run 22nd audit; 0009 DRAFT; cron 591171->592390 (maniesh-NR, 2026-12-30)
### Commit: 9f96335 - backup: backup: run 34: CVE null; 4fbdc3f CI 52355492080 6/6 ledger 217/216/216 re-reconciled; f790e9f no run 21st audit; 0009 DRAFT; cron 590088->591171 --allow-untracked (maniesh-NR, 2026-12-29)
```
