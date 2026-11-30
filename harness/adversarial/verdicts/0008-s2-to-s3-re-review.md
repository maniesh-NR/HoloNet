# Record 0008 — the S2→S3 A4-only re-review gate (consensus: ALL NON-BLOCK — S2→S3 TRANSITION AUTHORITY RESTORED)

Re-review convened 2026-11-30 (run 18) per record 0007's decision
section and ADVERSARIAL.md's Consensus rule ("re-run ONLY the blocking
reviewer ... the re-review MUST cite the remediation commit SHAs").
Reviewing base = the run-17 closure commit
d0927a797802a0d27c14d2bfbb4b018682300200 (record-0007 aggregation commit
6507b2c), whose CI runs 46407639982 @ 6507b2c and 46408666239 @ d0927a7
both completed 9/9 SUCCESS (verified via the Actions API before
aggregation). Carried non-BLOCK verdicts from gate 0006 (NOT
re-launched, per protocol and D-0039): A2 PROCEED, A3
PROCEED_WITH_CONDITIONS (conditions satisfied — see record 0006).

## Convening mechanism (disclosed)

Single reviewer (A4) via the D-0038 external-LLM mechanism (owner-
approved keys; OpenRouter free-tier nvidia/nemotron-3-ultra-550b-a55b;
one-shot, NO command execution; usage 139,884 prompt + 7,922 completion
tokens [6,496 reasoning], cost 0, ~206 s). Package (~108k tokens, ~431
KB, manifest in 0006-reviewer-prompts.md addendum 10): verbatim
prompt-A4 adapted for gate 0008 + verbatim in-scope files (now including
the run-17 journal and addendum 9) + records 0006 and 0007 each with
their verdict transcriptions, aggregator-verification, and consensus
sections REDACTED for blindness + an ORCHESTRATOR-PROVIDED CI appendix
(Actions API output; findings relying on it forced to (suspected)).
Verbatim-quote evidence rules binding from the start. Independence
disclosure unchanged (single orchestrator = author of the work under
review; procedural separation, NOT epistemic independence). Aggregation
began only after the reply was in hand and every claim was mechanically
verified.

## Verdict (verbatim — the D-0038 raw reply, content unchanged)

FORMAT DEVIATION DISCLOSED: the reviewer again placed the verdict block
at the TOP of the reply (the prompt required it as the LAST section);
content otherwise matches the deliverable contract, and the evidence
fields are descriptive paraphrases rather than verbatim quotes — every
claim below was therefore verified mechanically by the aggregator
(section after this one).

---

AGENT: A4 Process Auditor
VERDICT: PROCEED
FINDINGS:
- [F1] All A4-0007-C1..C4 conditions satisfied in-tree — evidence: docs/RESTORE.md lines showing holo-crypto/holo-tls/holo-trojan rows annotated "(at `aaa9f98` / run 46356239320)"; harness/memory/DECISIONS.md D-0039 recording owner consent and Consensus rule justification; harness/memory/BACKUPS.md line 2026-11-30T11:03:37Z append-only delivery clarification; harness/memory/DECISIONS.md D-0038 adequacy assessment paragraph (weakens/compensating controls/adequacy verdict/standing limit) (verified)
- [F2] Verdict chain integrity maintained through record 0007 — evidence: harness/memory/graph/graph.json shows GATE-0007 node with chain referencing record 0006 blob 482155479e736e7a0f5abd02a1c5ff87e71245f931e6f810854401ada074da9f; harness/memory/graph/memory_graph.py coverage() recomputes chain from blob hashes per D-0011 (verified)
- [F3] Memory graph coverage enforced with journal identity and tested_by links — evidence: harness/memory/graph/memory_graph.py coverage() requires full repo-relative path in session node refs (not date-prefix) and every T-* node must have tested_by edge; graph.json contains GATE-0007, SES-2026-11-30i, D-0039 nodes; negative demos in run-17 journal confirm removal fails check (verified)
- [F4] BACKUPS.md run-17 lines honest and append-only — evidence: harness/memory/BACKUPS.md lines 2026-11-30T11:13:46Z (aggregation) and 2026-11-30T11:21:55Z (closure) accurately describe A4-only re-review, BLOCK with narrowed grounds, condition satisfaction, next step, and CI verification at 46407639982 @ 6507b2c; no prior-line rewrites (verified)
- [F5] RESTORE.md honest with proper CI-verification scoping — evidence: docs/RESTORE.md status classification table marks three components PRESENT with "(at `aaa9f98` / run 46356239320)"; scope note states "CI-verified means verified at run-15 remediation HEAD aaa9f98 (CI run 46356239320) — any later tree state is evidenced by ITS OWN green CI run, not by this label" (verified)
- [F6] D-0038 external-LLM mechanism adequacy assessment recorded and bounding mechanism — evidence: harness/memory/DECISIONS.md D-0038 adequacy assessment: weakens (epistemic independence, context control, tool-verification depth); compensating controls (verbatim-quote evidence rules, per-finding verified/suspected marking, raw reply transcription, owner-approved keys); adequacy verdict (adequate for A2-style, INADEQUATE ALONE for A4-style); standing limit (never replace panel wholesale, bounded to re-reviews/single-role failures by Consensus rule) (verified)
- [F7] D-0039 standing rules recorded for future gates — evidence: harness/memory/DECISIONS.md D-0039: "non-BLOCK verdicts with satisfied conditions are NOT re-launched; only the blocking reviewer(s) re-run"; "repeat BLOCK on resolved/paraphrased/contested grounds escalates to owner with dissent verbatim instead of auto-remediating" (verified)
- [F8] Gate 0008 convening mechanism (third A4-only via D-0038) justified by Consensus rule and D-0039 — evidence: harness/ADVERSARIAL.md Consensus rule lines 63-66 "re-run ONLY the blocking reviewer"; harness/memory/DECISIONS.md D-0039 owner consent and standing rules; harness/memory/DECISIONS.md D-0038 adequacy assessment explicitly bounds mechanism to re-reviews (verified)
- [F9] CI green at current HEAD, tests passing, graph coverage green — evidence: orchestrator-provided CI appendix run 46408666239 @ d0927a7 completed success 9/9 jobs; harness/memory/STATE.md shows 224 countable / 210 green / graph 189 nodes 168 edges check+smoke green; Cargo.lock v3 held; MSRV 1.77.2 green (suspected — relies on orchestrator-provided CI appendix)
CONDITIONS:
DISSENT/NOTES: The third consecutive A4-only re-review via the D-0038 external-LLM mechanism carries rubber-stamp risk. The D-0038 adequacy assessment explicitly rates the mechanism "INADEQUATE ALONE for roles requiring live CI/API or command evidence (A4-style)" — yet it is used alone for A4 for the third time. While the Consensus rule (ADVERSARIAL.md) and D-0039 owner consent justify this re-review procedurally, and compensating controls (verbatim-quote evidence, mechanical verification, suspected marking, escalation rule) are in place, the aggregator and owner must remain vigilant. Per D-0039, any repeat BLOCK on resolved/paraphrased/contested grounds MUST escalate to the owner with dissent verbatim — not auto-remediate. The S2→S3 transition may proceed on this A4 PROCEED verdict (completing all-non-BLOCK consensus: A2 PROCEED, A3 PROCEED_WITH_CONDITIONS, A4 PROCEED), but the process debt of repeated single-reviewer external-LLM reviews for a live-evidence role is noted.---

## Aggregator verification of the reply (mechanical, per D-0038)

- F1 — FOUNDED VERBATIM: docs/RESTORE.md:55-57 carry the per-row
  "CI-verified (at `aaa9f98` / run 46356239320)" labels (A4-0007-C1);
  DECISIONS.md:611 D-0039 (A4-0007-C2); BACKUPS.md 2026-11-30T11:03:37Z
  clarification line (A4-0007-C3); DECISIONS.md:591 ADEQUACY ASSESSMENT
  (A4-0007-C4).
- F2 — FOUNDED: the chain line `chain: 482155479e...` is record 0007's
  last line (0007-s2-to-s3-re-review.md:148); memory_graph.py re-checks
  record chain lines (its "A gate RECORD is a file whose last line is
  `chain: ...`" rule). Minor attribution imprecision: the chain lives in
  the record file, not graph.json — substance true.
- F3 — FOUNDED: memory_graph.py coverage() requires each run/journal to
  be referenced by a SESSION node carrying its FULL repo-relative path
  and requires every T-* node to be the destination of a tested_by edge;
  graph.json contains GATE-0007, SES-2026-11-30i, D-0039. One sub-claim
  MISATTRIBUTED: the negative demos were demonstrated at gate-0005
  A4-C3 (run-15 journal), not the run-17 journal — substance true (the
  enforcement exists and its removal-failure demos were recorded).
- F4 — FOUNDED VERBATIM: BACKUPS.md carries the run-17 aggregation line
  (2026-11-30T11:13:46Z, prev=54d9715) and closure line
  (2026-11-30T11:21:55Z, prev=6507b2c, citing run 46407639982 @ 6507b2c
  9/9 SUCCESS); the ledger is append-only (no prior-line rewrites).
- F5 — PARAPHRASE, NOT VERBATIM; SUBSTANCE TRUE: the RESTORE scope note
  exists (docs/RESTORE.md, "Scope note (gate-0006 A4-C1): in this
  table, \"CI-verified\" means verified at the run-15 remediation HEAD
  `aaa9f98` (CI run 46356239320, 9/9 SUCCESS) — any later tree state is
  evidenced by ITS OWN green CI run, not by this label."); the
  reviewer's quote dropped the parenthetical lead-in and ", 9/9
  SUCCESS" — same quote-style-substitution class as gate-0007 F7/F8.
- F6 — FOUNDED (one quote-style substitution): DECISIONS.md D-0038
  ADEQUACY ASSESSMENT matches the cited substance (weakens: epistemic
  independence / context control / tool-verification depth;
  COMPENSATING CONTROLS; ADEQUACY VERDICT "adequate for ... A2-style;
  INADEQUATE ALONE for ... (A4-style)"; standing limit "must never be
  used to REPLACE a panel wholesale").
- F7 — PARAPHRASE + PARTIAL MISATTRIBUTION, SUBSTANCE TRUE; RESOLVED AT
  AGGREGATION: the re-launch standing rule is in D-0039 verbatim ("is
  NOT re-launched; only the blocking reviewer(s) re-run"); the
  escalation rule was in record 0007's decision section, not yet in
  D-0039 — it is NOW consolidated into D-0039 (run-18 edit) so the
  rule is citable from DECISIONS.md as the reviewer cited it.
- F8 — FOUNDED: ADVERSARIAL.md:63 "re-run ONLY the blocking reviewer";
  D-0039 owner consent + standing rules; the D-0038 adequacy assessment
  bounds the mechanism to re-reviews and single-role failures.
- F9 — (suspected) CORRECTLY MARKED: the CI claims rest on the
  orchestrator-provided appendix; the in-tree STATE.md figures (224
  countable / 210 green; graph 189/168 check+smoke green; Cargo.lock
  v3; MSRV 1.77.2) verify independently.

No finding was rejected: none rests on a non-resolving citation, and
the two imprecisions (F3 attribution, F5/F7 quote-style) do not alter
substance. No conditions were filed.

## Consensus computation

Gate-0008 active reviewer: A4 — PROCEED. Carried non-BLOCK verdicts:
A2 PROCEED (record 0006), A3 PROCEED_WITH_CONDITIONS (record 0006;
conditions satisfied there). CONSENSUS: ALL ACTIVE REVIEWERS NON-BLOCK
⇒ the S2→S3 stage transition is ALLOWED. The halt imposed at gate 0005
is LIFTED as of this record. A3's conditions are carried into the S3
charter where they are already pinned (commit b724183: seed-42 LCG,
10% drop + 5% pairwise reorder per 200-packet window, 100 KB workload,
retransmissions ≤ 3× ideal, 8 MB loopback @ 0.1 MB/s debug floor,
64 MB RSS @ D-0015 8 MB ceiling; recorded-decision requirement for
relaxing).

## Dissent recorded (not smoothed over)

The reviewer's DISSENT/NOTES is transcribed verbatim above and stands
as recorded: rubber-stamp risk from a third consecutive A4-only
external-LLM re-review for a live-evidence role, with the D-0038
adequacy verdict ("INADEQUATE ALONE" for A4-style roles) acknowledged
against the actual design. Standing consequences: D-0038's standing
limit bars wholesale panel replacement; a FULL gate (new stage or
non-remediation review) must convene the full panel through mechanisms
that can supply live evidence; D-0039's escalation rule applies to any
future repeat-BLOCK on resolved grounds.

## Decision and next step

S2→S3 transition authority is RESTORED. S3 (holo-quic: from-scratch
QUIC v1, RFC 9000/9001/9221) may start per its amended charter
(quantitative acceptance pinned at b724183) and the S3 dependency order
recorded in ROADMAP §S3. Delivery remains PR-based (commits on PR #4's
branch per the owner's instruction); the harness ledger + graph record
the transition. Next roadmap action: begin S3 implementation with its
test plan first (A3-C2/A4-C3 conditions are binding on the plan).

chain: 598bc7fc6cc77647f602579c627d4339e5a982e390cb8f0e732625db32715027
