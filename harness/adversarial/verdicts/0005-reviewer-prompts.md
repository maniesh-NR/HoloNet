# Record 0005 (S2→S3 gate) — reviewer prompts (verbatim archive)

STATUS (honest, full launch history): the panel was NOT convened by the
first two mechanisms attempted from the run-14 sandbox session.
Both failed at launch on 2026-11-30:
- 4 × Copilot coding-agent reviewer tasks (A1–A4, blind, parallel,
  base_ref vibe/s2-trojan-driver-102b70 @ 70f76fd) → API 401 Unauthorized
  (connector lacks coding-agent permission; NOT worked around).
- Copilot PR review on #4 → accepted ("requested") then returned:
  "unable to review ... insufficient remaining quota".
The first section below is byte-faithful to what WAS STAGED for those
failed launches (kept as part of the honest launch history). The panel
WAS subsequently convened by the third mechanism — see the STATUS UPDATE
section mid-file, which archives the verbatim issue bodies that were
actually sent. Verdicts came from real agents and are transcribed in
0005-s2-to-s3-gate.md.

---

## prompt-A1

Task ID: GATE-0005-A1. You are reviewer A1 (Reliability Skeptic) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005).

YOUR ATTACKS (standing panel definition): claims vs evidence; test meaningfulness; milestone honesty; baseline trustworthiness. Independently re-verify at least: (1) the claimed CI runs (46344515000 @ 9cfd50c, 46345305290 @ 70f76fd — 9/9 jobs each) via the GitHub API; (2) a local cargo test --workspace in engine/ (expect 207 passed / 0 failed / 13 ignored) and the explicit interop suite if feasible; (3) the 221 static #[test] count; (4) that the RFC/NIST vectors cited are genuinely in-tree and meaningful (RFC 8448 in holo-tls, RFC 8439 in holo-crypto incl. the new empty-AAD pin, RFC 7748, SP 800-38A); (5) that the S2 DONE annotations in memory are not claim rot (per-crate counts in README/docs/ARCHITECTURE.md vs the tree).

WHERE TO LOOK: harness/memory/ROADMAP.md (S2 section, S3 charter), harness/memory/STATE.md, PROJECT_MEMORY.md, harness/memory/sessions/2026-11-30-s2-trojan-driver.md and 2026-11-30-r05-interop-harness.md (the claims under review), harness/adversarial/verdicts/0004-S2-gate.md (the S1→S2 gate's binding conditions C1–C4 — verify each was executed), engine/crates/*, .github/workflows/ci.yml.

CONTEXT: HoloNet (https://github.com/maniesh-NR/HoloNet) is a GPL-3.0
pure-std Rust monorepo (engine/ workspace, ZERO third-party crates, MSRV
1.77.2, #![forbid(unsafe_code)] with documented exceptions). You are
reviewing branch vibe/s2-trojan-driver-102b70 (HEAD 70f76fd), which claims
stage S2 COMPLETE. S2 deliverables claimed: a from-scratch TLS 1.3 client
(holo-tls: record layer, handshake, RFC 8448 traces byte-exact, full
key schedule, SPKI pinning over the full SPKI span, RFC 6125 hostname
rules, loopback test server, split_rw two-thread relay halves); SHA-224
(shared SHA-2 compression) in holo-crypto; NEW crate holo-trojan
(trojan-gfw framing over holo-tls, hex(SHA224(password)) auth, SPKI pin
REQUIRED fail-closed, UDP honestly refused, shipped loopback testserver);
trojan link import (pinSHA256); holo-engine session.connect dispatches ss
+ trojan through a shared SOCKS/shaper tail (trojan probe = full pinned
TLS handshake; missing pin refuses connect); R-05 subprocess-oracle
interop harness (holo-ss/tests/interop.rs, 10 #[ignore]d tests vs pinned
shadowsocks-rust v1.25.0 + sing-box v1.14.6 binaries as subprocesses,
both directions x chacha20/xchacha20/aes-256-gcm, missing oracle = hard
failure) which CAUGHT AND FIXED a real shipped defect (holo-crypto
mac_data prepended 16 zero bytes for empty AAD = every shadowsocks AEAD
chunk; fixed + pinned by aead_chacha20poly1305_empty_and_aligned_aad);
holo-ss ClientConn read-half init made lazy (reference servers send the
salt only after the client's first authenticated chunk). Claimed
verification: hermetic workspace 207 passed / 0 failed / 13 ignored;
interop suite 10/10 on Linux, macOS, Windows (runs 46344515000 @ 9cfd50c
and 46345305290 @ 70f76fd, 9/9 jobs each, all green); 221 static #[test]
countable; Cargo.lock version = 3 held; MSRV 1.77.2 check green.

The S2->S3 gate asks TWO questions: (a) is the completed S2 work
trustworthy; (b) is the S3 charter (harness/memory/ROADMAP.md, section
"S3") ready to start?

RULES: RESEARCH-ONLY review. You may run read-only verification commands
(cargo test, cargo check, grep, python) — you may install the Rust
toolchain for that purpose. You must NOT modify any source file. Your
ONLY write is the DELIVERABLE below. Do NOT read other reviewers'
branches, PRs, or verdict files — this is a BLIND review; file your
verdict before any aggregation exists. Time-box: ~15 minutes of compute.

DELIVERABLE: create EXACTLY ONE new file,
harness/adversarial/verdicts/draft-0005-A<YOUR-NUMBER>.md, containing
your full evidence report and then the verdict block EXACTLY in this
format as the LAST section:

AGENT: <A#> <role>
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>

Findings without evidence are worthless; approval without evidence is a
failed review; a BLOCK without concrete grounds is also a failed review.
Commit the file on a new branch and open a DRAFT pull request (title
prefix "gate-0005-A<YOUR-NUMBER>"). Never echo, store, or commit any
credential; if you query the GitHub API unauthenticated, read-only
endpoints are sufficient.


## prompt-A2

Task ID: GATE-0005-A2. You are reviewer A2 (Security Red) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005).

YOUR ATTACKS (standing panel definition): threat model; crypto plan and risks; entropy/key handling; secret hygiene; user safety of shipped behavior. Focus areas for S2: the from-scratch TLS 1.3 client (holo-tls) — record layer bounds, alert handling, transcript integrity, downgrade protection, SPKI pinning (full SPKI span incl. tag+len; RFC 6125 hostname rules; is pinning truly FAIL-CLOSED everywhere — trojan dialer, engine probe, missing-pin refusal); the trojan framing (timing side channels in the password-hash compare? is the constant-time claim real in holo-trojan/testserver); key/nonce reuse across split_rw halves; the mac_data fix in holo-crypto (is pad16 now correct for ALL length classes? is the new pin test sound); holo-ss lazy read-half init (can an attacker force the read half to be used uninitialized? salt handling); secret hygiene across memory/journals (no tokens/keys in tracked files); THREAT-MODEL.md consistency with what actually shipped.

WHERE TO LOOK: engine/crates/holo-tls/src/*, engine/crates/holo-trojan/src/*, engine/crates/holo-crypto/src/lib.rs (mac_data + the new pin test), engine/crates/holo-ss/src/lib.rs (ClientConn/init_read), harness/THREAT-MODEL.md if present, harness/memory/DECISIONS.md (D-0030..D-0037).

CONTEXT: HoloNet (https://github.com/maniesh-NR/HoloNet) is a GPL-3.0
pure-std Rust monorepo (engine/ workspace, ZERO third-party crates, MSRV
1.77.2, #![forbid(unsafe_code)] with documented exceptions). You are
reviewing branch vibe/s2-trojan-driver-102b70 (HEAD 70f76fd), which claims
stage S2 COMPLETE. S2 deliverables claimed: a from-scratch TLS 1.3 client
(holo-tls: record layer, handshake, RFC 8448 traces byte-exact, full
key schedule, SPKI pinning over the full SPKI span, RFC 6125 hostname
rules, loopback test server, split_rw two-thread relay halves); SHA-224
(shared SHA-2 compression) in holo-crypto; NEW crate holo-trojan
(trojan-gfw framing over holo-tls, hex(SHA224(password)) auth, SPKI pin
REQUIRED fail-closed, UDP honestly refused, shipped loopback testserver);
trojan link import (pinSHA256); holo-engine session.connect dispatches ss
+ trojan through a shared SOCKS/shaper tail (trojan probe = full pinned
TLS handshake; missing pin refuses connect); R-05 subprocess-oracle
interop harness (holo-ss/tests/interop.rs, 10 #[ignore]d tests vs pinned
shadowsocks-rust v1.25.0 + sing-box v1.14.6 binaries as subprocesses,
both directions x chacha20/xchacha20/aes-256-gcm, missing oracle = hard
failure) which CAUGHT AND FIXED a real shipped defect (holo-crypto
mac_data prepended 16 zero bytes for empty AAD = every shadowsocks AEAD
chunk; fixed + pinned by aead_chacha20poly1305_empty_and_aligned_aad);
holo-ss ClientConn read-half init made lazy (reference servers send the
salt only after the client's first authenticated chunk). Claimed
verification: hermetic workspace 207 passed / 0 failed / 13 ignored;
interop suite 10/10 on Linux, macOS, Windows (runs 46344515000 @ 9cfd50c
and 46345305290 @ 70f76fd, 9/9 jobs each, all green); 221 static #[test]
countable; Cargo.lock version = 3 held; MSRV 1.77.2 check green.

The S2->S3 gate asks TWO questions: (a) is the completed S2 work
trustworthy; (b) is the S3 charter (harness/memory/ROADMAP.md, section
"S3") ready to start?

RULES: RESEARCH-ONLY review. You may run read-only verification commands
(cargo test, cargo check, grep, python) — you may install the Rust
toolchain for that purpose. You must NOT modify any source file. Your
ONLY write is the DELIVERABLE below. Do NOT read other reviewers'
branches, PRs, or verdict files — this is a BLIND review; file your
verdict before any aggregation exists. Time-box: ~15 minutes of compute.

DELIVERABLE: create EXACTLY ONE new file,
harness/adversarial/verdicts/draft-0005-A<YOUR-NUMBER>.md, containing
your full evidence report and then the verdict block EXACTLY in this
format as the LAST section:

AGENT: <A#> <role>
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>

Findings without evidence are worthless; approval without evidence is a
failed review; a BLOCK without concrete grounds is also a failed review.
Commit the file on a new branch and open a DRAFT pull request (title
prefix "gate-0005-A<YOUR-NUMBER>"). Never echo, store, or commit any
credential; if you query the GitHub API unauthenticated, read-only
endpoints are sufficient.


## prompt-A3

Task ID: GATE-0005-A3. You are reviewer A3 (Strategy Adversary) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005).

YOUR ATTACKS (standing panel definition): roadmap sequencing and dependencies; scope realism; descope rules; acceptance-criteria measurability. Focus: (1) does the S2 evidence actually satisfy EVERY acceptance criterion and binding condition in the S2 charter AND the carried conditions from gate 0004 (0004-S2-gate.md C1–C4) and earlier records — check each one mechanically; (2) is the S3 charter (ROADMAP §S3) measurable, dependency-ordered, and consistent with the descope rule; (3) has anything material been descoped silently (compare S2 charter text vs what shipped — e.g. UDP relay status, server-side story, SNI masking resolution D-0033/D-0034); (4) R-05: was it executed per its CI-side-only charter and is the oracle pinning strategy upgrade-safe.

WHERE TO LOOK: harness/memory/ROADMAP.md (S2 charter + DONE annotations + S3 charter + descope rule + research backlog), harness/adversarial/verdicts/0004-S2-gate.md, harness/memory/DECISIONS.md, PROJECT_MEMORY.md, the two 2026-11-30 session journals.

CONTEXT: HoloNet (https://github.com/maniesh-NR/HoloNet) is a GPL-3.0
pure-std Rust monorepo (engine/ workspace, ZERO third-party crates, MSRV
1.77.2, #![forbid(unsafe_code)] with documented exceptions). You are
reviewing branch vibe/s2-trojan-driver-102b70 (HEAD 70f76fd), which claims
stage S2 COMPLETE. S2 deliverables claimed: a from-scratch TLS 1.3 client
(holo-tls: record layer, handshake, RFC 8448 traces byte-exact, full
key schedule, SPKI pinning over the full SPKI span, RFC 6125 hostname
rules, loopback test server, split_rw two-thread relay halves); SHA-224
(shared SHA-2 compression) in holo-crypto; NEW crate holo-trojan
(trojan-gfw framing over holo-tls, hex(SHA224(password)) auth, SPKI pin
REQUIRED fail-closed, UDP honestly refused, shipped loopback testserver);
trojan link import (pinSHA256); holo-engine session.connect dispatches ss
+ trojan through a shared SOCKS/shaper tail (trojan probe = full pinned
TLS handshake; missing pin refuses connect); R-05 subprocess-oracle
interop harness (holo-ss/tests/interop.rs, 10 #[ignore]d tests vs pinned
shadowsocks-rust v1.25.0 + sing-box v1.14.6 binaries as subprocesses,
both directions x chacha20/xchacha20/aes-256-gcm, missing oracle = hard
failure) which CAUGHT AND FIXED a real shipped defect (holo-crypto
mac_data prepended 16 zero bytes for empty AAD = every shadowsocks AEAD
chunk; fixed + pinned by aead_chacha20poly1305_empty_and_aligned_aad);
holo-ss ClientConn read-half init made lazy (reference servers send the
salt only after the client's first authenticated chunk). Claimed
verification: hermetic workspace 207 passed / 0 failed / 13 ignored;
interop suite 10/10 on Linux, macOS, Windows (runs 46344515000 @ 9cfd50c
and 46345305290 @ 70f76fd, 9/9 jobs each, all green); 221 static #[test]
countable; Cargo.lock version = 3 held; MSRV 1.77.2 check green.

The S2->S3 gate asks TWO questions: (a) is the completed S2 work
trustworthy; (b) is the S3 charter (harness/memory/ROADMAP.md, section
"S3") ready to start?

RULES: RESEARCH-ONLY review. You may run read-only verification commands
(cargo test, cargo check, grep, python) — you may install the Rust
toolchain for that purpose. You must NOT modify any source file. Your
ONLY write is the DELIVERABLE below. Do NOT read other reviewers'
branches, PRs, or verdict files — this is a BLIND review; file your
verdict before any aggregation exists. Time-box: ~15 minutes of compute.

DELIVERABLE: create EXACTLY ONE new file,
harness/adversarial/verdicts/draft-0005-A<YOUR-NUMBER>.md, containing
your full evidence report and then the verdict block EXACTLY in this
format as the LAST section:

AGENT: <A#> <role>
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>

Findings without evidence are worthless; approval without evidence is a
failed review; a BLOCK without concrete grounds is also a failed review.
Commit the file on a new branch and open a DRAFT pull request (title
prefix "gate-0005-A<YOUR-NUMBER>"). Never echo, store, or commit any
credential; if you query the GitHub API unauthenticated, read-only
endpoints are sufficient.


## prompt-A4

Task ID: GATE-0005-A4. You are reviewer A4 (Process Auditor) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005).

YOUR ATTACKS (standing panel definition): the harness/workflow itself; consensus failure modes; backup integrity; restore runbook; rubber-stamp risk. Focus: (1) run-13/run-14 journals + BACKUPS.md: do the claimed pushes/CI runs correspond to real ledger lines; (2) verdicts chain integrity: records 0001–0004 chain: lines — verify each record's chain references the previous record and the sequence numbering of verdicts/ (record 0005 must be the next sequence number); (3) the memory graph (harness/memory/graph/graph.json, memory_graph.py check, memory_rag.py smoke): are run-13/run-14 nodes + tested_by edges present and does the coverage gate actually enforce journal/decision coverage; (4) THIS gate's own convening mechanism (four Copilot coding-agent reviewers, single-role prompts, blind parallel launch) — audit it against ADVERSARIAL.md Independence requirements + Independence limits: what failure modes remain (correlated training, branch visibility on GitHub, the aggregator transcribing verdicts), and what must the record disclose; (5) restore runbook honesty (docs/RESTORE.md vs actual tree).

WHERE TO LOOK: harness/ADVERSARIAL.md, harness/WORKFLOW.md, harness/memory/{ROADMAP,STATE,LESSONS,DECISIONS}.md, harness/memory/sessions/2026-11-30-*.md, BACKUPS.md, harness/memory/graph/, harness/scripts/ (backup.sh, poll_ci.sh), docs/RESTORE.md, .github/workflows/ci.yml.

CONTEXT: HoloNet (https://github.com/maniesh-NR/HoloNet) is a GPL-3.0
pure-std Rust monorepo (engine/ workspace, ZERO third-party crates, MSRV
1.77.2, #![forbid(unsafe_code)] with documented exceptions). You are
reviewing branch vibe/s2-trojan-driver-102b70 (HEAD 70f76fd), which claims
stage S2 COMPLETE. S2 deliverables claimed: a from-scratch TLS 1.3 client
(holo-tls: record layer, handshake, RFC 8448 traces byte-exact, full
key schedule, SPKI pinning over the full SPKI span, RFC 6125 hostname
rules, loopback test server, split_rw two-thread relay halves); SHA-224
(shared SHA-2 compression) in holo-crypto; NEW crate holo-trojan
(trojan-gfw framing over holo-tls, hex(SHA224(password)) auth, SPKI pin
REQUIRED fail-closed, UDP honestly refused, shipped loopback testserver);
trojan link import (pinSHA256); holo-engine session.connect dispatches ss
+ trojan through a shared SOCKS/shaper tail (trojan probe = full pinned
TLS handshake; missing pin refuses connect); R-05 subprocess-oracle
interop harness (holo-ss/tests/interop.rs, 10 #[ignore]d tests vs pinned
shadowsocks-rust v1.25.0 + sing-box v1.14.6 binaries as subprocesses,
both directions x chacha20/xchacha20/aes-256-gcm, missing oracle = hard
failure) which CAUGHT AND FIXED a real shipped defect (holo-crypto
mac_data prepended 16 zero bytes for empty AAD = every shadowsocks AEAD
chunk; fixed + pinned by aead_chacha20poly1305_empty_and_aligned_aad);
holo-ss ClientConn read-half init made lazy (reference servers send the
salt only after the client's first authenticated chunk). Claimed
verification: hermetic workspace 207 passed / 0 failed / 13 ignored;
interop suite 10/10 on Linux, macOS, Windows (runs 46344515000 @ 9cfd50c
and 46345305290 @ 70f76fd, 9/9 jobs each, all green); 221 static #[test]
countable; Cargo.lock version = 3 held; MSRV 1.77.2 check green.

The S2->S3 gate asks TWO questions: (a) is the completed S2 work
trustworthy; (b) is the S3 charter (harness/memory/ROADMAP.md, section
"S3") ready to start?

RULES: RESEARCH-ONLY review. You may run read-only verification commands
(cargo test, cargo check, grep, python) — you may install the Rust
toolchain for that purpose. You must NOT modify any source file. Your
ONLY write is the DELIVERABLE below. Do NOT read other reviewers'
branches, PRs, or verdict files — this is a BLIND review; file your
verdict before any aggregation exists. Time-box: ~15 minutes of compute.

DELIVERABLE: create EXACTLY ONE new file,
harness/adversarial/verdicts/draft-0005-A<YOUR-NUMBER>.md, containing
your full evidence report and then the verdict block EXACTLY in this
format as the LAST section:

AGENT: <A#> <role>
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>

Findings without evidence are worthless; approval without evidence is a
failed review; a BLOCK without concrete grounds is also a failed review.
Commit the file on a new branch and open a DRAFT pull request (title
prefix "gate-0005-A<YOUR-NUMBER>"). Never echo, store, or commit any
credential; if you query the GitHub API unauthenticated, read-only
endpoints are sufficient.


---

# STATUS UPDATE (2026-11-30, later the same day) — PANEL CONVENED

After the two failures recorded above, a THIRD mechanism worked: Copilot
cloud agent assigned to per-role issues (endpoint authorized; the
direct coding-agent API remains 401 — recorded, not worked around).

Convened: 4 roles × 1 fresh blind Copilot cloud agent each, launched in
parallel from base_ref vibe/s2-trojan-driver-102b70 (HEAD 70f76fd):

- A1 Reliability Skeptic — issue #5
- A2 Security Red         — issue #8
- A3 Strategy Adversary   — issue #9
- A4 Process Auditor      — issue #10

Each agent received EXACTLY ONE prompt (the verbatim issue body archived
below); deliverable = one file `draft-0005-A#.md` on its own draft PR,
verdict block last. Blindness: separate issues/agent runs; agents were
instructed not to read other reviewers' branches/PRs/verdict files.
Residual independence limits (per ADVERSARIAL.md): same model family
(Copilot) across all four roles, single prompt-skeleton author (the
aggregator), GitHub branch visibility technically available to agents
(mitigated only by instruction), aggregator transcribes the filed
verdict files verbatim.

The issue bodies below supersede the staged prompts above wherever they
differ (adaptations: role header inline, issue-body deliverable wording,
A4 mechanism description says "separate fresh agents" rather than
naming Copilot so the A4 audit of the mechanism would not be anchored;
this anchoring-avoidance choice is itself disclosed here).

## Issue body verbatim — A1 (issue #5)
You are reviewer A1 (Reliability Skeptic) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005). Review the branch `vibe/s2-trojan-driver-102b70` (HEAD `70f76fd`), which claims stage S2 COMPLETE.

YOUR ATTACKS (standing panel definition): claims vs evidence; test meaningfulness; milestone honesty; baseline trustworthiness. Independently re-verify at least: (1) the claimed CI runs (46344515000 @ 9cfd50c, 46345305290 @ 70f76fd — 9/9 jobs each) via the GitHub API; (2) a local `cargo test --workspace` in `engine/` (expect 207 passed / 0 failed / 13 ignored) and the explicit interop suite if feasible; (3) the 221 static `#[test]` count; (4) that the RFC/NIST vectors cited are genuinely in-tree and meaningful (RFC 8448 in holo-tls, RFC 8439 in holo-crypto incl. the new empty-AAD pin, RFC 7748, SP 800-38A); (5) that the S2 DONE annotations in memory are not claim rot (per-crate counts in README/docs/ARCHITECTURE.md vs the tree).

WHERE TO LOOK: harness/memory/ROADMAP.md (S2 section, S3 charter), harness/memory/STATE.md, PROJECT_MEMORY.md, harness/memory/sessions/2026-11-30-s2-trojan-driver.md and 2026-11-30-r05-interop-harness.md (the claims under review), harness/adversarial/verdicts/0004-S2-gate.md (the S1→S2 gate's binding conditions C1–C4 — verify each was executed), engine/crates/*, .github/workflows/ci.yml.

CONTEXT: HoloNet is a GPL-3.0 pure-std Rust monorepo (engine/ workspace, ZERO third-party crates, MSRV 1.77.2, #![forbid(unsafe_code)] with documented exceptions). S2 deliverables claimed: a from-scratch TLS 1.3 client (holo-tls: record layer, handshake, RFC 8448 traces byte-exact, full key schedule, SPKI pinning over the full SPKI span, RFC 6125 hostname rules, loopback test server, split_rw two-thread relay halves); SHA-224 (shared SHA-2 compression) in holo-crypto; NEW crate holo-trojan (trojan-gfw framing over holo-tls, hex(SHA224(password)) auth, SPKI pin REQUIRED fail-closed, UDP honestly refused, shipped loopback testserver); trojan link import (pinSHA256); holo-engine session.connect dispatches ss + trojan through a shared SOCKS/shaper tail (trojan probe = full pinned TLS handshake; missing pin refuses connect); R-05 subprocess-oracle interop harness (holo-ss/tests/interop.rs, 10 #[ignore]d tests vs pinned shadowsocks-rust v1.25.0 + sing-box v1.14.6 binaries as subprocesses, both directions x chacha20/xchacha20/aes-256-gcm, missing oracle = hard failure) which CAUGHT AND FIXED a real shipped defect (holo-crypto mac_data prepended 16 zero bytes for empty AAD = every shadowsocks AEAD chunk; fixed + pinned by aead_chacha20poly1305_empty_and_aligned_aad); holo-ss ClientConn read-half init made lazy (reference servers send the salt only after the client's first authenticated chunk). Claimed verification: hermetic workspace 207 passed / 0 failed / 13 ignored; interop suite 10/10 on Linux, macOS, Windows; 221 static #[test] countable; Cargo.lock version = 3 held; MSRV 1.77.2 check green.

The S2→S3 gate asks TWO questions: (a) is the completed S2 work trustworthy; (b) is the S3 charter (harness/memory/ROADMAP.md, section "S3") ready to start?

RULES: RESEARCH-ONLY review. You may run read-only verification commands (cargo test, cargo check, grep, python) — you may install the Rust toolchain for that purpose. You must NOT modify any source file. Do NOT read other reviewers' branches, PRs, or verdict files — this is a BLIND review; file your verdict before any aggregation exists. Time-box: ~15 minutes of compute.

DELIVERABLE: create EXACTLY ONE new file, `harness/adversarial/verdicts/draft-0005-A1.md`, containing your full evidence report and then the verdict block EXACTLY in this format as the LAST section:

```
AGENT: A1 Reliability Skeptic
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>
```

Open a DRAFT pull request with that single file (title prefix "gate-0005-A1"). Findings without evidence are worthless; approval without evidence is a failed review; a BLOCK without concrete grounds is also a failed review. Never echo, store, or commit any credential; unauthenticated read-only GitHub API endpoints are sufficient.


## Issue body verbatim — A2 (issue #8)
You are reviewer A2 (Security Red) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005). Review the branch `vibe/s2-trojan-driver-102b70` (HEAD `70f76fd`), which claims stage S2 COMPLETE.

YOUR ATTACKS (standing panel definition): threat model; crypto plan and risks; entropy/key handling; secret hygiene; user safety of shipped behavior. Focus areas for S2: the from-scratch TLS 1.3 client (holo-tls) — record layer bounds, alert handling, transcript integrity, downgrade protection, SPKI pinning (full SPKI span incl. tag+len; RFC 6125 hostname rules; is pinning truly FAIL-CLOSED everywhere — trojan dialer, engine probe, missing-pin refusal); the trojan framing (timing side channels in the password-hash compare? is the constant-time claim real in holo-trojan/testserver); key/nonce reuse across split_rw halves; the mac_data fix in holo-crypto (is pad16 now correct for ALL length classes? is the new pin test sound); holo-ss lazy read-half init (can an attacker force the read half to be used uninitialized? salt handling); secret hygiene across memory/journals (no tokens/keys in tracked files); THREAT-MODEL.md consistency with what actually shipped.

WHERE TO LOOK: engine/crates/holo-tls/src/*, engine/crates/holo-trojan/src/*, engine/crates/holo-crypto/src/lib.rs (mac_data + the new pin test), engine/crates/holo-ss/src/lib.rs (ClientConn/init_read), harness/THREAT-MODEL.md if present, harness/memory/DECISIONS.md (D-0030..D-0037)

CONTEXT: HoloNet (https://github.com/maniesh-NR/HoloNet) is a GPL-3.0
pure-std Rust monorepo (engine/ workspace, ZERO third-party crates, MSRV
1.77.2, #![forbid(unsafe_code)] with documented exceptions). You are
reviewing branch vibe/s2-trojan-driver-102b70 (HEAD 70f76fd), which claims
stage S2 COMPLETE. S2 deliverables claimed: a from-scratch TLS 1.3 client
(holo-tls: record layer, handshake, RFC 8448 traces byte-exact, full
key schedule, SPKI pinning over the full SPKI span, RFC 6125 hostname
rules, loopback test server, split_rw two-thread relay halves); SHA-224
(shared SHA-2 compression) in holo-crypto; NEW crate holo-trojan
(trojan-gfw framing over holo-tls, hex(SHA224(password)) auth, SPKI pin
REQUIRED fail-closed, UDP honestly refused, shipped loopback testserver);
trojan link import (pinSHA256); holo-engine session.connect dispatches ss
+ trojan through a shared SOCKS/shaper tail (trojan probe = full pinned
TLS handshake; missing pin refuses connect); R-05 subprocess-oracle
interop harness (holo-ss/tests/interop.rs, 10 #[ignore]d tests vs pinned
shadowsocks-rust v1.25.0 + sing-box v1.14.6 binaries as subprocesses,
both directions x chacha20/xchacha20/aes-256-gcm, missing oracle = hard
failure) which CAUGHT AND FIXED a real shipped defect (holo-crypto
mac_data prepended 16 zero bytes for empty AAD = every shadowsocks AEAD
chunk; fixed + pinned by aead_chacha20poly1305_empty_and_aligned_aad);
holo-ss ClientConn read-half init made lazy (reference servers send the
salt only after the client's first authenticated chunk). Claimed
verification: hermetic workspace 207 passed / 0 failed / 13 ignored;
interop suite 10/10 on Linux, macOS, Windows (runs 46344515000 @ 9cfd50c
and 46345305290 @ 70f76fd, 9/9 jobs each, all green); 221 static #[test]
countable; Cargo.lock version = 3 held; MSRV 1.77.2 check green.

The S2->S3 gate asks TWO questions: (a) is the completed S2 work
trustworthy; (b) is the S3 charter (harness/memory/ROADMAP.md, section
"S3") ready to start?

RULES: RESEARCH-ONLY review. You may run read-only verification commands
(cargo test, cargo check, grep, python) — you may install the Rust
toolchain for that purpose. You must NOT modify any source file. Your
ONLY write is the DELIVERABLE below. Do NOT read other reviewers'
branches, PRs, or verdict files — this is a BLIND review; file your
verdict before any aggregation exists. Time-box: ~15 minutes of compute.

DELIVERABLE: create EXACTLY ONE new file,
harness/adversarial/verdicts/draft-0005-AA2.md, containing
your full evidence report and then the verdict block EXACTLY in this
format as the LAST section:

AGENT: A2 Security Red
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>

Findings without evidence are worthless; approval without evidence is a
failed review; a BLOCK without concrete grounds is also a failed review.
Commit the file on a new branch and open a DRAFT pull request (title
prefix "gate-0005-AA2"). Never echo, store, or commit any
credential; if you query the GitHub API unauthenticated, read-only
endpoints are sufficient.


## Issue body verbatim — A3 (issue #9)
You are reviewer A3 (Strategy Adversary) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005). Review the branch `vibe/s2-trojan-driver-102b70` (HEAD `70f76fd`), which claims stage S2 COMPLETE.

YOUR ATTACKS (standing panel definition): roadmap sequencing and dependencies; scope realism; descope rules; acceptance-criteria measurability. Focus: (1) does the S2 evidence actually satisfy EVERY acceptance criterion and binding condition in the S2 charter AND the carried conditions from gate 0004 (0004-S2-gate.md C1–C4) and earlier records — check each one mechanically; (2) is the S3 charter (ROADMAP §S3) measurable, dependency-ordered, and consistent with the descope rule; (3) has anything material been descoped silently (compare S2 charter text vs what shipped — e.g. UDP relay status, server-side story, SNI masking resolution D-0033/D-0034); (4) R-05: was it executed per its CI-side-only charter and is the oracle pinning strategy upgrade-safe.

WHERE TO LOOK: harness/memory/ROADMAP.md (S2 charter + DONE annotations + S3 charter + descope rule + research backlog), harness/adversarial/verdicts/0004-S2-gate.md, harness/memory/DECISIONS.md, PROJECT_MEMORY.md, the two 2026-11-30 session journals

CONTEXT: HoloNet (https://github.com/maniesh-NR/HoloNet) is a GPL-3.0
pure-std Rust monorepo (engine/ workspace, ZERO third-party crates, MSRV
1.77.2, #![forbid(unsafe_code)] with documented exceptions). You are
reviewing branch vibe/s2-trojan-driver-102b70 (HEAD 70f76fd), which claims
stage S2 COMPLETE. S2 deliverables claimed: a from-scratch TLS 1.3 client
(holo-tls: record layer, handshake, RFC 8448 traces byte-exact, full
key schedule, SPKI pinning over the full SPKI span, RFC 6125 hostname
rules, loopback test server, split_rw two-thread relay halves); SHA-224
(shared SHA-2 compression) in holo-crypto; NEW crate holo-trojan
(trojan-gfw framing over holo-tls, hex(SHA224(password)) auth, SPKI pin
REQUIRED fail-closed, UDP honestly refused, shipped loopback testserver);
trojan link import (pinSHA256); holo-engine session.connect dispatches ss
+ trojan through a shared SOCKS/shaper tail (trojan probe = full pinned
TLS handshake; missing pin refuses connect); R-05 subprocess-oracle
interop harness (holo-ss/tests/interop.rs, 10 #[ignore]d tests vs pinned
shadowsocks-rust v1.25.0 + sing-box v1.14.6 binaries as subprocesses,
both directions x chacha20/xchacha20/aes-256-gcm, missing oracle = hard
failure) which CAUGHT AND FIXED a real shipped defect (holo-crypto
mac_data prepended 16 zero bytes for empty AAD = every shadowsocks AEAD
chunk; fixed + pinned by aead_chacha20poly1305_empty_and_aligned_aad);
holo-ss ClientConn read-half init made lazy (reference servers send the
salt only after the client's first authenticated chunk). Claimed
verification: hermetic workspace 207 passed / 0 failed / 13 ignored;
interop suite 10/10 on Linux, macOS, Windows (runs 46344515000 @ 9cfd50c
and 46345305290 @ 70f76fd, 9/9 jobs each, all green); 221 static #[test]
countable; Cargo.lock version = 3 held; MSRV 1.77.2 check green.

The S2->S3 gate asks TWO questions: (a) is the completed S2 work
trustworthy; (b) is the S3 charter (harness/memory/ROADMAP.md, section
"S3") ready to start?

RULES: RESEARCH-ONLY review. You may run read-only verification commands
(cargo test, cargo check, grep, python) — you may install the Rust
toolchain for that purpose. You must NOT modify any source file. Your
ONLY write is the DELIVERABLE below. Do NOT read other reviewers'
branches, PRs, or verdict files — this is a BLIND review; file your
verdict before any aggregation exists. Time-box: ~15 minutes of compute.

DELIVERABLE: create EXACTLY ONE new file,
harness/adversarial/verdicts/draft-0005-AA3.md, containing
your full evidence report and then the verdict block EXACTLY in this
format as the LAST section:

AGENT: A3 Strategy Adversary
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>

Findings without evidence are worthless; approval without evidence is a
failed review; a BLOCK without concrete grounds is also a failed review.
Commit the file on a new branch and open a DRAFT pull request (title
prefix "gate-0005-AA3"). Never echo, store, or commit any
credential; if you query the GitHub API unauthenticated, read-only
endpoints are sufficient.


## Issue body verbatim — A4 (issue #10)
You are reviewer A4 (Process Auditor) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005). Review the branch `vibe/s2-trojan-driver-102b70` (HEAD `70f76fd`), which claims stage S2 COMPLETE.

YOUR ATTACKS (standing panel definition): the harness/workflow itself; consensus failure modes; backup integrity; restore runbook; rubber-stamp risk. Focus: (1) run-13/run-14 journals + BACKUPS.md: do the claimed pushes/CI runs correspond to real ledger lines; (2) verdicts chain integrity: records 0001–0004 chain: lines — verify each record's chain references the previous record and that record 0005 is the next sequence number; (3) the memory graph (harness/memory/graph/graph.json, memory_graph.py check, memory_rag.py smoke): are run-13/run-14 nodes + tested_by edges present and does the coverage gate actually enforce journal/decision coverage; (4) THIS gate's own convening mechanism (reviewers as separate fresh agents, single-role prompts, blind parallel launch) — audit it against ADVERSARIAL.md Independence requirements + Independence limits: what failure modes remain, and what must the record disclose; (5) restore runbook honesty (docs/RESTORE.md vs actual tree).

WHERE TO LOOK: harness/ADVERSARIAL.md, harness/WORKFLOW.md, harness/memory/{ROADMAP,STATE,LESSONS,DECISIONS}.md, harness/memory/sessions/2026-11-30-*.md, BACKUPS.md, harness/memory/graph/, harness/scripts/ (backup.sh, poll_ci.sh), docs/RESTORE.md, .github/workflows/ci.yml

CONTEXT: HoloNet (https://github.com/maniesh-NR/HoloNet) is a GPL-3.0
pure-std Rust monorepo (engine/ workspace, ZERO third-party crates, MSRV
1.77.2, #![forbid(unsafe_code)] with documented exceptions). You are
reviewing branch vibe/s2-trojan-driver-102b70 (HEAD 70f76fd), which claims
stage S2 COMPLETE. S2 deliverables claimed: a from-scratch TLS 1.3 client
(holo-tls: record layer, handshake, RFC 8448 traces byte-exact, full
key schedule, SPKI pinning over the full SPKI span, RFC 6125 hostname
rules, loopback test server, split_rw two-thread relay halves); SHA-224
(shared SHA-2 compression) in holo-crypto; NEW crate holo-trojan
(trojan-gfw framing over holo-tls, hex(SHA224(password)) auth, SPKI pin
REQUIRED fail-closed, UDP honestly refused, shipped loopback testserver);
trojan link import (pinSHA256); holo-engine session.connect dispatches ss
+ trojan through a shared SOCKS/shaper tail (trojan probe = full pinned
TLS handshake; missing pin refuses connect); R-05 subprocess-oracle
interop harness (holo-ss/tests/interop.rs, 10 #[ignore]d tests vs pinned
shadowsocks-rust v1.25.0 + sing-box v1.14.6 binaries as subprocesses,
both directions x chacha20/xchacha20/aes-256-gcm, missing oracle = hard
failure) which CAUGHT AND FIXED a real shipped defect (holo-crypto
mac_data prepended 16 zero bytes for empty AAD = every shadowsocks AEAD
chunk; fixed + pinned by aead_chacha20poly1305_empty_and_aligned_aad);
holo-ss ClientConn read-half init made lazy (reference servers send the
salt only after the client's first authenticated chunk). Claimed
verification: hermetic workspace 207 passed / 0 failed / 13 ignored;
interop suite 10/10 on Linux, macOS, Windows (runs 46344515000 @ 9cfd50c
and 46345305290 @ 70f76fd, 9/9 jobs each, all green); 221 static #[test]
countable; Cargo.lock version = 3 held; MSRV 1.77.2 check green.

The S2->S3 gate asks TWO questions: (a) is the completed S2 work
trustworthy; (b) is the S3 charter (harness/memory/ROADMAP.md, section
"S3") ready to start?

RULES: RESEARCH-ONLY review. You may run read-only verification commands
(cargo test, cargo check, grep, python) — you may install the Rust
toolchain for that purpose. You must NOT modify any source file. Your
ONLY write is the DELIVERABLE below. Do NOT read other reviewers'
branches, PRs, or verdict files — this is a BLIND review; file your
verdict before any aggregation exists. Time-box: ~15 minutes of compute.

DELIVERABLE: create EXACTLY ONE new file,
harness/adversarial/verdicts/draft-0005-AA4.md, containing
your full evidence report and then the verdict block EXACTLY in this
format as the LAST section:

AGENT: A4 Process Auditor
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>

Findings without evidence are worthless; approval without evidence is a
failed review; a BLOCK without concrete grounds is also a failed review.
Commit the file on a new branch and open a DRAFT pull request (title
prefix "gate-0005-AA4"). Never echo, store, or commit any
credential; if you query the GitHub API unauthenticated, read-only
endpoints are sufficient.
