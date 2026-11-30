# Gate 0005 — A4 Process Auditor evidence report

## Scope and method

This is the A4-only blind filing. I did not inspect another reviewer’s branch, PR, or verdict. The local checkout is at `a70bee6`, not the requested `70f76fd`; the latter commit object is not present locally, so repository citations below refer to the supplied checkout. I independently checked the public GitHub Actions records for the cited SHAs. No source or existing verdict was changed.

## CI runs and backup ledger

The CI claims correspond to real GitHub Actions runs:

- Run 46340313487 at `ab6c266` completed successfully with 6/6 jobs, including the three OS test jobs, harness audit, cross-compile, and Rust 1.77.2.
- Run 46344515000 at `9cfd50c` completed successfully with 9/9 jobs, including the interop job on Linux, macOS, and Windows. The Windows job log shows 10/10 interop tests passing.
- Run 46345305290 at `70f76fd` also completed successfully with 9/9 jobs, including all three interop jobs.

These are real CI results, not fabricated run IDs. Run 46343832853 and 46344028265 were failed intermediate attempts; their logs document the archive extraction failures (Windows tar treating ZIP as tar and macOS tar rejecting `--force-local`). The later green run at `9cfd50c` uses the portable extraction approach, and the run-14 journal records the attempts and fixes.

The repository backup ledger does not yet reconcile those results. `/home/runner/work/HoloNet/HoloNet/harness/memory/BACKUPS.md` ends with run 12 at line 53 and contains no entries for 46340313487, 46344515000, or 46345305290, nor a run-13/14 push or record-0005 hash. This omission is not proof that the pushes did not occur: the workflow explicitly warns that an absent ledger line cannot establish whether an unpushed run died. It does mean the required backup-to-CI and record-hash linkage is missing. Run 13 explicitly leaves its per-OS ledger “to be reconciled at closure” and says gate 0005 waits on that reconciliation; run 14 likewise says gate 0005 follows ledger reconciliation.

## Record chain and sequence

The SHA-256 chain for the four existing records is intact:

1. `0001-S1-gate.md` ends with `chain: genesis`; its SHA-256 is `5bbc465cff655a2d900c8f10fdd98602c67273311cc514429a30e67c3a0ab4f4`.
2. `0002-progress-review.md` chains to that hash; its SHA-256 is `72d8858d012b4a2d8477fd96af33c7aabcf0e7dda0d659ebd138c37ace3c05c5`.
3. `0003-cross-validation.md` chains to the 0002 hash; its SHA-256 is `2ad6fe71c58a8e6c39001966eab1d3c80a43e62b250601c52f2bfacd7155f08f`.
4. `0004-S2-gate.md` chains to the 0003 hash; its SHA-256 is `55f3f989dc9b90d90f497ed6f5507150f244685c861c1d781c8c80ce1eb4a3e4`.

The next record sequence number is therefore 0005. The staged 0005 reviewer-prompts file is explicitly a draft and is not a chain record.

## Graph and coverage enforcement

`/home/runner/work/HoloNet/HoloNet/harness/memory/graph/memory_graph.py check` passes (178 nodes, 146 edges), and `/home/runner/work/HoloNet/HoloNet/harness/memory/graph/memory_rag.py smoke` passes (458 chunks). The graph has distinct session nodes for run 13 and run 14, and it has the relevant `tested_by` links: the trojan, SHA-224, and engine integration tests; the R-05 interop suite; and the empty-AAD regression pin.

However, the coverage gate does not enforce that run-14 node or its links. `/home/runner/work/HoloNet/HoloNet/harness/memory/graph/memory_graph.py:86-91` derives every session ID from only the first three hyphen-separated filename fields. Both 2026-11-30 journals therefore require `SES-2026-11-30`, which the run-13 node already satisfies; run 14’s distinct `SES-2026-11-30b` node is not required by coverage. I verified this without modifying files: calling `coverage()` on an in-memory graph with the run-14 node and its edges removed still returns no missing items. Removing the R-05 `tested_by` edge also leaves coverage clean. Decision IDs are currently covered (all 37 decision IDs found in `/home/runner/work/HoloNet/HoloNet/harness/memory/DECISIONS.md` match the checker’s bold-ID pattern), but there is no coverage assertion for `tested_by` relations. Thus current graph contents are present, while the gate is weaker than its stated promise of source/journal coverage.

## Convening, independence, and remaining failure modes

The staged 0005 prompt archive reports that the panel was not convened: all four coding-agent task launches returned API 401, and the PR review failed for insufficient quota. It says prompts were staged, not that any A1–A4 verdict was returned. This A4 filing does not substitute for the missing panel or establish consensus. The protocol says launch failure counts as non-response and requires relaunch before consensus is computed. Therefore the gate must remain without transition authority.

Even when relaunched correctly, the protocol itself acknowledges residual risks: one orchestrator, a shared prompt skeleton and typically one model family can produce correlated blind spots; the aggregator is often the author under review; and verbatim transcription is self-attested unless raw replies are archived. The gate record must disclose those limits, the failed launch attempts and non-responses, any relaunch mechanism and outcomes, and preserve the exact prompts and returned verdicts before aggregation. No missing verdict may be represented as non-BLOCK consensus.

## Restore runbook and S3 charter

`/home/runner/work/HoloNet/HoloNet/docs/RESTORE.md` is candidly titled a restoration plan and says the remaining components must be rebuilt. The current `/home/runner/work/HoloNet/HoloNet/engine/Cargo.toml` workspace includes `crates/*`; the tree has no `holo-quic`, `holo-provider`, or the listed system crates. The document’s “previously built & tested” statements are historical claims, not evidence that these components are present or recoverable in the current tree. It provides useful rebuild order and pitfalls, but not a reproducible restore procedure with a source snapshot, restore commands, or verification artifacts. Future gate records should not treat those historical components as shipped or restored absent such evidence.

The S3 charter itself is bounded and measurable: it names the handshake, stream-data, lossy-link recovery, captured-fixture compatibility, and client-relay-only scope, and explicitly excludes full-stack parity, 0-RTT, migration, qlog, and QUIC v2. I found no separate A4 process blocker in that charter. This does not override the missing panel and ledger prerequisites for the transition.

AGENT: A4 Process Auditor
VERDICT: BLOCK
FINDINGS:
- [F1] Gate 0005 has no successfully convened four-role panel or A1–A3 verdicts; consensus is not available until failed launches are re-launched and reviewed — evidence: /home/runner/work/HoloNet/HoloNet/harness/adversarial/verdicts/0005-reviewer-prompts-DRAFT.md:3-13, /home/runner/work/HoloNet/HoloNet/harness/ADVERSARIAL.md:57-61 (verified)
- [F2] Cited CI runs are real and green, but run-13/run-14 CI and push evidence is absent from the backup ledger, which remains at run 12; the journals themselves defer the required reconciliation — evidence: /home/runner/work/HoloNet/HoloNet/harness/memory/BACKUPS.md:49-53, /home/runner/work/HoloNet/HoloNet/harness/memory/sessions/2026-11-30-s2-trojan-driver.md:77-83, /home/runner/work/HoloNet/HoloNet/harness/memory/sessions/2026-11-30-r05-interop-harness.md:78-86 (verified; CI independently checked at https://github.com/maniesh-NR/HoloNet/actions/runs/46340313487, https://github.com/maniesh-NR/HoloNet/actions/runs/46344515000, and https://github.com/maniesh-NR/HoloNet/actions/runs/46345305290)
- [F3] Chain hashes 0001–0004 match the preceding record, and 0005 is the next sequence; no chain defect found — evidence: /home/runner/work/HoloNet/HoloNet/harness/adversarial/verdicts/0001-S1-gate.md:139, /home/runner/work/HoloNet/HoloNet/harness/adversarial/verdicts/0002-progress-review.md:1136, /home/runner/work/HoloNet/HoloNet/harness/adversarial/verdicts/0003-cross-validation.md:246, /home/runner/work/HoloNet/HoloNet/harness/adversarial/verdicts/0004-S2-gate.md:259 (verified)
- [F4] Both run nodes and the reported `tested_by` edges are present, but coverage does not require the unique run-14 node or test edges; deleting either in memory still passes coverage — evidence: /home/runner/work/HoloNet/HoloNet/harness/memory/graph/memory_graph.py:86-91, /home/runner/work/HoloNet/HoloNet/harness/memory/graph/graph.json:1773-1779, /home/runner/work/HoloNet/HoloNet/harness/memory/graph/graph.json:1823-1839, /home/runner/work/HoloNet/HoloNet/harness/memory/graph/graph.json:2618-2657 (verified)
- [F5] RESTORE describes missing components as a rebuild plan, but does not provide a reproducible restoration procedure; historical build claims are not present-tree evidence — evidence: /home/runner/work/HoloNet/HoloNet/docs/RESTORE.md:42-80, /home/runner/work/HoloNet/HoloNet/engine/Cargo.toml:1-3 (verified)
CONDITIONS:
- [C1] Re-launch the four reviewers as separate fresh agents with single-role prompts in parallel; archive exact prompts and replies and record launch failures/non-responses, model/orchestrator limits, and aggregator conflict before computing consensus. Until then, record no stage transition.
- [C2] Reconcile run-13/run-14 push and CI evidence in `/home/runner/work/HoloNet/HoloNet/harness/memory/BACKUPS.md`, quoting the correct record blob SHA-256 and documenting any failed or missing backup attempt.
- [C3] Correct the graph coverage gate so each journal’s full identity and required `tested_by` links are checked; demonstrate that removing run 14 or its interop edge causes `/home/runner/work/HoloNet/HoloNet/harness/memory/graph/memory_graph.py check` to fail.
- [C4] Keep absent RESTORE components explicitly classified as historical/rebuild work until their source and verification evidence are restored.
- Closes maniesh-NR/HoloNet#10
