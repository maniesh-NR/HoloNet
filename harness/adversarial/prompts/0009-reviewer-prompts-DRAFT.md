# Gate 0009 (S3→S4) reviewer prompts — DRAFT (panel not yet convened)

Status: DRAFT — staged by run 26 (execution 4) BEFORE CI verification of
the layer-7 push (run-14 precedent: prompts may be staged early; the panel
convenes ONLY after the CI run over the gate base completes, per
WORKFLOW §2 and the gate-0008 standing consequence). The gate base is the
branch tip that carries the CI-verified layer-7 work. This file is NOT the
record; the record will be `harness/adversarial/verdicts/0009-s3-to-s4-gate.md`.

Panel: FULL (A1 Reliability Skeptic, A2 Security Red, A3 Strategy Adversary,
A4 Process Auditor) per gate-0008's standing consequence — a new-stage gate
requires the full panel through mechanisms that can supply live evidence
(reviewer agents hold sandbox tool access: cargo, git, the API via the
orchestrator-supplied labeled output for anything host-bound; D-0038's
labeling rule applies to orchestrator-provided evidence).

Blindness: reviewers receive ONLY their own prompt + the evidence pack;
no cross-reviewer visibility; verdicts land verbatim in the record.

## Common evidence pack (same for all four)

- Base: exec-2026-12-01 / PR #4 head 0230829 (CI run 46673248972 — verdict
  to be filled in at convening; a FAILED run BLOCKS convening).
- ROADMAP §S3 (charter + pinned quantitative acceptance via
  docs/S3-TEST-PLAN.md + docs/S3-LAYER7-TEST-PLAN.md) and §S4 (the next
  stage's charter under assessment).
- The S3 completion claim to attack: layers 1-7 landed (varint, packet
  protection, initial secrets, headers+PN window, CRYPTO reassembly + SCID
  alias, RFC 9002 loss recovery + seeded lossy-link acceptance on the
  PRODUCTION conn, relay profile through holo-engine with 4 named e2e over
  real loopback UDP); holo-quic 25 tests; the PSK-model boundary (NOT an
  RFC 8446 handshake) is DISCLOSED in conn.rs + docs/S3-LAYER7-TEST-PLAN.md.
- Known disclosed residuals: no live-network interop claim (charter:
  interop-observable framing only, fixtures); TLS-in-QUIC not integrated;
  the lossy-link acceptance counters may differ from run-25's observed
  values (PTO-disarm fix removed spurious probes; ceilings unchanged).

## A1 — Reliability Skeptic

Verify the S3 completion claims MECHANICALLY: run `cargo test -p holo-quic`
and the four engine quic e2e tests (the two long ones may be spot-checked
solo); recompute the static test counts quoted in the run-26 journal
(261 countable; 25 in holo-quic); check the seed-42 acceptance assertions
still pin ceilings (≤3× ideal) and determinism; verify the local-vs-CI
throughput claim is honestly labeled (local 0.11 MB/s vs floor 0.1; CI
authoritative); report any claim not reproducible from the tree. Verdict:
PROCEED / PROCEED_WITH_CONDITIONS / BLOCK + findings.

## A2 — Security Red

Attack the QUIC relay profile's security posture: the PSK model (32-byte
profile secret derives Handshake/1-RTT protection secrets + the server
SCID) — same trust shape as an SS password, disclosed as NOT an RFC 8446
handshake; verify fail-closed entropy paths (client CIDs via os_bytes;
secret param validation — exactly 64 hex chars); the Initial-key derivation
(RFC 9001 §5.2 real; server derives lazily from the first datagram's DCID —
check anti-amplification implications are honestly scoped for a loopback
profile); header protection/AEAD usage (RFC 9001 §5.4 sample-after-PN,
AAD construction incl. the unprotected PN); zero unsafe; no secret material
committed (the e2e tests use synthetic secrets); the disclosed boundary's
user-safety framing (a user importing a "quic" profile must not believe it
interops with real QUIC servers — check the milestone-error/honesty
surface). Verdict format as A1.

## A3 — Strategy Adversary

Assess (a) S3's completion against its charter acceptance (all bullets
demonstrably met?) and (b) the S4 charter's readiness (ROADMAP §S4: Clash
YAML, V2Ray/sing-box JSON, WireGuard/AmneziaWG INI, base64 subscriptions;
~30 tests; importers round-trip into the flat driver parameter registry and
feed a live driver end-to-end where that driver exists). Check sequencing:
is anything S3-chartered still missing (the descope rule's alternates hy2/
tuic are named ALTERNATES only if S3 completes on schedule — assess whether
S3's completion claim supports or defers them); is the PSK-profile boundary
consistent with the descope rule (v1.0 live protocols = SS + trojan — the
QUIC profile is a TRANSPORT, not a named v1.0 live protocol — verify the
ROADMAP wording supports this); verify the stage-gate rule was followed
(S4 code must NOT have started pre-gate). Verdict format as A1.

## A4 — Process Auditor

Audit the gate process itself: the 0005→0008 chain + this gate's staging
(this DRAFT file, the run-14 precedent, the gate-0008 standing consequence
"FULL panel for new-stage gates"); the PR-based delivery discipline (owner
directive 2026-12-01: feature branches, no main commits, no PR merges
without authorization — verify main is untouched at 93838e1 and the line
lands only via authorized merge); BACKUPS.md run-26 line honesty (branch
push labeled as such); the lock-v3 restore; the graph/journal coverage
(check + smoke green over the new nodes); CI verification rules (direct
authenticated query, sha matched client-side, per-OS ledger reconciliation
incl. socks +10 and the Linux-only memory test). Rubber-stamp risk
assessment (D-0038/D-0039 dissent rules apply). Verdict format as A1.
