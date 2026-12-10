# Session journal — 2026-12-10 UTC (run 15, cron-fired 2026-12-11 02:00
# +08:00, job 569024): CI-VERIFIED MAINTENANCE — f172e46 RE-VERIFIED,
# f790e9f STILL RUN-LESS, GATE 0009 DEFERRAL RE-CONFIRMED

Fired by job 569024 (D-0036 standing session; chain 550825 → 558452 →
569008 → 569024). First session fired by the run-14 correction job.
No engine changes this session — the roadmap's next actionable stage
(S4) is gated behind gate 0009, which stays owner-blocked (below), so
NO parallel-agent work was spun up (mandated-flow item 4's "only if"
condition not met; recorded here per zero-noise honesty).

## CVE poll (D-0035/D-0036)

cve_id STILL null — repo-scoped authenticated endpoint
GHSA-8h6m-w5qj-cq9g (published, severity medium). Report line only, no
backfill. PR #25 (release/v0.3.2, HoloNet-SA-0002) checked: open,
unmerged, mergeable_state clean, head 9b4098a, title still carries
"CI gate; do not merge" — owner call, untouched.

## Session-start ritual (runbook 0/0b)

- The runbook's ls-remote-FIRST rule caught a STALE TREE again (second
  occurrence — this is now a pattern, not an anomaly): local HEAD was
  93838e1 (run-12 closure) while origin/main was at f172e46 (the run-14
  correction tip; remote 11 commits ahead, local HEAD a strict
  ancestor — 0 ahead / 11 behind, zero strays in the working tree).
  Unlike run 14 the local .git DID contain the remote objects after
  fetch (no fresh clone needed): `git merge --ff-only origin/main`
  fast-forwarded cleanly to f172e46, tree clean.
- Toolchain absent (TENTH recycle wipe) → rustup per runbook step 2,
  FOREGROUND → cargo/rustc 1.100.1. Git identity already configured
  (D-0006 maniesh-NR) — verified, not re-set.
- Baseline BEFORE any change: **217 passed / 0 failed / 3 ignored**,
  Cargo.lock v3, working tree clean — matches the run-14 CI-verified
  ledger exactly.

## CI verification (the brief's item (a) + the f790e9f question)

Main HEAD — CI-VERIFIED with a FRESH ledger reconciliation from the
run's own job logs (not inherited):

- Run **48374424390 @ f172e46: 6/6 SUCCESS** (Cross-compile, MSRV
  1.77.2, Test ×3 OS, Harness audit). This is the run-14 correction
  push's run, created 2026-12-09 — found by DIRECT authenticated runs
  query with CLIENT-side sha match over the unfiltered list (158 runs
  now; LESSONS runs 10/11 rule).
- Per-OS ledger reconciled FROM THE JOB LOGS: ubuntu 207 visible +10
  socks redirected = **217**; macos 206 (+10) = **216**; windows 206
  (+10) = **216**; 3 ignored each. Log lines carry "Z test result:"
  timestamp prefixes (naive `^test result:` greps fake an empty
  ledger).
- THE SOCKS +10 EXPLAINED AT MECHANISM LEVEL (new detail, verified
  this session): the CI test job runs PER-PACKAGE steps (holo-crypto,
  -util, -config, -theme, -proto, -ss, -tls, -trojan, -socks,
  -engine ×2, holonetctl+d). The holo-socks step redirects ALL output
  into socks-test.log (`cargo test -p holo-socks -- --nocapture
  --test-threads=1 > socks-test.log 2>&1 || true`), so its result
  line NEVER reaches job stdout; the step's `grep -q "test result:
  ok"` gate fails the job if the redirected suite fails — job green
  ⇒ socks green, but the COUNT must be supplied separately. The +10
  was independently re-verified from the tree this session: local
  `cargo test -p holo-socks` = 10 passed / 0 failed. Every future
  ledger reconciliation must add the +10 per OS (a naive
  total-ledger grep undercounts by 10 everywhere).
- Attribution note for the three "ok. 10 passed" lines visible per OS
  log: holo-theme lib (10), a holo-net-style suite (10), and
  holo-trojan (10 — password_hash_vectors, e2e_wrong_password_closes,
  request framing, e2e_loopback_echo/hrr, probe_then_dial_survives).
  Only the socks suite is redirected; trojan output is visible.

Branch tip f790e9f — **STILL NO CI RUN** (unchanged disposition):

- Client-side sha match over ALL 158 workflow runs (2 pages, 100 each)
  → zero runs with head_sha f790e9f. The +2 runs since run 14's audit
  are the run-14 main pushes themselves (21482f1 → 48373015559,
  f172e46 → 48374424390, both 6/6). No owner remedy has been applied
  (none authorized): no fresh branch push, no workflow_dispatch, no
  verification branch+PR.
- Consequence UNCHANGED: gate 0009's CI precondition (a green run over
  the gate base = branch tip) remains UNMET, and the staged A4 item
  ("verify main untouched at 93838e1") would still force the fork
  adjudication — gate 0009 NOT convened, stays DRAFT. The deferral is
  re-confirmed in the graph (GAP-main-branch-fork summary refreshed)
  + SES-2026-12-11 node + this journal. Owner remedies surfaced
  (again, NOT acted on): any fresh push to the branch fires
  pull_request sync runs; add workflow_dispatch to ci.yml; authorize
  a verification branch+PR (head = f790e9f, base = an ancestor
  branch).

## Owner-decision gate (GAP-main-branch-fork)

No PR merges, no line rewrites, no decision renumbering (main recorded
NO new D-* — the branch owns D-0038..D-0041). PR #25 untouched. The
delivery-discipline reconciliation (branch BACKUPS.md run-26 line vs
the cron line's backup.sh-to-main) remains part of the fork decision
surface — owner's call, unchanged.

## Graph housekeeping (this session's edits) — AND A NEW TOOLING LESSON

- Byte-verification (python ord() dumps, the od -c discipline) of the
  graph summaries before editing turned up a TWO-SIDED artifact trap:
  the GAP-main-branch-fork summary DISPLAYS "ain]" but its STORED bytes
  are healthy ("…healthy — [main] filter + pull_request…", 0x5b 0x6d
  0x61) — the display pipeline eats "[m" from the STORED text too. But
  the SES-2026-12-10 summary STORES the literal bytes `'ain]'`
  (0x27 61 69 6e 5d 27) — a real artifact that run 14's correction
  MISSED, because display cannot distinguish healthy-[main]-rendered-as
  -ain] from genuinely-stored-ain]. Corollary 3 of L-push-no-run
  ("byte-verify before recording") cuts both ways: the same eaten
  rendering can FAKE corruption in healthy stored text AND MASK real
  corruption in stored text. Recorded as a new LESSONS entry
  (L-display-mask; node + prose) — this session's own first graph-edit
  attempt was fail-closed by an anchor assert built from a display
  rendering, which is exactly what forced the byte check.
- +SES-2026-12-11 (session node; cites SES-2026-12-10, affects
  GAP-main-branch-fork) and +L-display-mask (lesson; learned_in
  SES-2026-12-11).
- GAP-main-branch-fork summary REFRESHED at fact level only (its stored
  text was already byte-healthy): main line now CI-verified at f172e46
  (run 48374424390, 158-run audit context), branch tip f790e9f still
  run-less after TWO audits (156 runs in run 14, 158 in run 15 — the
  +2 are the run-14 main pushes), 0009 deferral re-confirmed.
- SES-2026-12-10 summary CORRECTED at byte level: the stored "on.push
  .branches is the mangled scalar 'ain]'" clause replaced with the
  healthy fact (on.push.branches [main] + pull_request, NO
  workflow_dispatch; the rendering was an output artifact, retracted in
  the same session's correction).
- memory_graph.py check + memory_rag.py smoke re-run green after the
  edits (184+2 nodes / 149+3 edges).

## Cron chain (D-0036 step 6)

Replacement created BEFORE any deletion and verified via get (name /
kind cron / expr "0 0 18 * * ?" / tz UTC / priority 10 / next_run
2026-12-11T18:00:00Z): **569024 → 570276**. The new brief carries the
run-15 outcome: f172e46 CI verification with the per-package + socks-
redirect ledger mechanism, the 158-run f790e9f audit result, the
second stale-tree restore, and the unchanged owner-decision surface.
Old job 569024 deleted AFTER the closure backup push (mandated order).
BACKUPS line for this run rides the closure push; its CI is verified
via direct query with client-side sha match before the final report.

## Stage records

Graph: +2 nodes (SES-2026-12-11, L-display-mask), +3 edges (SES-cites
-SES10, SES-affects-GAP, L-learned_in-SES); GAP + SES-10 summaries
refreshed/corrected as above; check + RAG smoke green. LESSONS.md: +1
entry (L-display-mask — the two-sided [m-display trap; byte-verify is
the only discriminator). STATE.md: run-15 header block; run-14 demoted
to prior state. PROJECT_MEMORY.md: run-15 snapshot bullet; Current
objective refreshed; the Verification-contracts per-OS ledger line
corrected to the current 217/216/216 reality (it still showed run-6's
87/86/86). No engine changes — workspace re-verified green before
backup (217/0/3, lock v3).
