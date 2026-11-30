# Record 0005 — reviewer prompts (DRAFT — not yet sent)

Per ADVERSARIAL.md "Independence limits": the aggregator is the author of the work under review
(or an agent of the same model family), so the prompts are archived verbatim once SENT. Fill the
`<<...>>` placeholders, send each prompt to ONE fresh reviewer with no shared context, archive the
final texts as `harness/adversarial/verdicts/0005-reviewer-prompts.md` BEFORE reading any verdict.
Shared context file for all four: `harness/adversarial/pending/0005-gate-dossier.md`.

## A1 prompt (Reliability Skeptic)

Task ID: GATE-0005-A1. You are reviewer A1 (Reliability Skeptic) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005). RESEARCH-ONLY: you may run READ-ONLY verification commands (build/test in a scratch copy is fine); NO modifications to the repository, NO git writes. Time-box ~10 minutes.

CONTEXT: HoloNet is a GPL-3.0 pure-std Rust monorepo (engine/ workspace, zero third-party crates, MSRV 1.77.2). Stage S2 (a from-scratch TLS 1.3 client, holo-tls, plus ONE TLS-based driver wired into session.connect) claims completion. Under review: branch s2-trojan-driver at <<HEAD>> (PRs #2 and #3, stacked; NOT merged to main). CI for that head: run <<RUN_ID>> = <<CONCLUSION>>; claimed local ledger 217 passed / 0 failed / 28 ignored.

YOUR ATTACKS (standing panel): claims vs evidence; test meaningfulness; milestone honesty; baseline trustworthiness.

REVIEW PRIORITIES:
- Read harness/adversarial/pending/0005-gate-dossier.md §2 (acceptance table) and re-derive EACH row yourself: does the named test exist, and would it FAIL if the property were broken? Pay special attention to rows marked "loopback only".
- D-0039 (harness/memory/DECISIONS.md): a Poly1305 padding defect (len % 16 == 0) was reproduced against real peers, fixed, and regression-tested (Wycheproof subset + libsodium vectors in holo-crypto `poly1305_alignment_regression`) with a claimed negative control (revert the fix -> the new tests and the sing-box ChaCha/XChaCha interop tests fail). Verify the negative control yourself in a scratch copy. Are the vectors actually at aligned lengths? Is anything still self-referential (a test comparing holo-crypto against holo-crypto)?
- D-0038: NewSessionTicket handling and the 0x1302 removal — are the unit tests meaningful (fragmented/coalesced/empty/bad-extension/interleaved) or do they only exercise the happy path? Is the re-pinned ClientHello golden hash justified as claimed?
- D-0040: the engine e2e tests (holo-engine/tests/integration.rs, `*trojan*`) and holo-trojan unit tests — the in-process server is built on holo-tls's own loopback server (circular). What do the sing-box real-peer tests add and what do they still not cover?
- Ledger honesty: the dossier says per-OS counts were NOT read from CI logs. Reconcile: count `#[test]` vs ignored, compare with the claimed 217/216/216. CI-verified baseline on main is 194/193/193 @ da7aa42.
- Anything claimed DONE that is only locally verified or only on one OS.

VERDICT FORMAT — the LAST section of your reply must be EXACTLY:
AGENT: A1 Reliability Skeptic
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>
Findings without evidence are worthless; approval without evidence is a failed review; a BLOCK without concrete grounds is also a failed review. File your verdict BEFORE any aggregation — you will not see other reviewers' output.

## A2 prompt (Security Red)

Task ID: GATE-0005-A2. You are reviewer A2 (Security Red) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005). RESEARCH-ONLY: read-only commands, scratch-copy builds allowed; NO repository modifications, NO git writes. Time-box ~10 minutes.

CONTEXT: HoloNet is a pure-std Rust VPN client (no third-party crates, no X.509 parser by charter). S2 delivered a from-scratch TLS 1.3 client (holo-tls) trusting servers by SPKI pin (not CA chains) and a Trojan driver (holo-trojan) wired into the engine. Under review: <<HEAD>> (PRs #2/#3). Dossier: harness/adversarial/pending/0005-gate-dossier.md.

YOUR ATTACKS (standing panel): threat model; crypto plan and risks; entropy/key handling; secret hygiene; user safety of shipped behavior.

REVIEW PRIORITIES:
- holo-tls client (engine/crates/holo-tls/src/client.rs, spki.rs, record.rs, handshake.rs): downgrade/HRR handling, transcript and Finished verification, CertificateVerify (RSA PKCS#1 v1.5 vs PSS acceptance rules — what does the client accept from a server?), pin comparison (constant-time? bypassable via cert parsing differentials?), hostname matching against SANs (wildcards? IP SANs? case/IDNA?), truncation: does a TCP EOF without close_notify surface as an error to the tunnel (RFC 8446 §6.1 truncation attack)? Post-handshake handling (NewSessionTicket consumed, KeyUpdate -> abort): any state confusion or unbounded buffering in `post_handshake`/`hs_buf`?
- Is spki.rs's SAN extraction a hidden X.509 parser in violation of the charter ("No X.509 parser — SPKI pinning operates on raw DER")? Rule on it either way, with the attack surface it creates (malformed-DER panics, length overflow).
- D-0039: the Poly1305 padding defect affected shipped releases v0.3.0/v0.3.1. Confirm the fix is exactly RFC 8439 §2.8 pad16; check whether ANY other length-framed construction in holo-crypto (GCM GHASH padding, HKDF label encoding, PSS, CFB) has an analogous boundary error; confirm the AEAD still authenticates AAD/ciphertext lengths correctly. Is the disclosure (README known-issue note, D-0039 impact statement) accurate and sufficient?
- holo-trojan: credential is hex(SHA-224(password)) sent in the clear inside TLS (protocol-mandated) — any additional exposure (logs, error strings, engine IPC responses, profile storage)? Eager header: leak/fingerprint consequences? `probe()` and `dial()` behaviour on wrong pin (does any credential reach a mismatched server? the tests claim not).
- Concurrency: `ClientConn::split()` shares write keys behind a Mutex held across seal+send; lock poisoning (`unwrap_or_else(into_inner)`) — can a panic mid-seal leave the record sequence desynchronised so a later write reuses a nonce? Rate this precisely.
- Supply chain of the test harness: CI downloads shadowsocks-rust (digest matches publisher) and sing-box (trust-on-first-use digest); a fine-grained PAT was shared in a chat and used transiently (revocation unverified). Is this acceptable for the repo's threat model?
- `loopback_cert_der()` is now `pub` (public fixture certificate only): confirm no private material is reachable.

VERDICT FORMAT — the LAST section of your reply must be EXACTLY:
AGENT: A2 Security Red
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>
Findings without evidence are worthless; approval without evidence is a failed review; a BLOCK without concrete grounds is also a failed review. File your verdict BEFORE any aggregation — you will not see other reviewers' output.

## A3 prompt (Strategy Adversary)

Task ID: GATE-0005-A3. You are reviewer A3 (Strategy Adversary) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005). RESEARCH-ONLY: read-only commands; NO repository modifications, NO git writes. Time-box ~10 minutes.

CONTEXT: HoloNet is a pure-std Rust monorepo. S2 (from-scratch TLS 1.3 client + one TLS-based driver) claims completion; the next stage S3 is "holo-quic: from-scratch QUIC v1 (RFC 9000/9001/9221)", chartered as a client-relay profile only (harness/memory/ROADMAP.md "## S3" and the "Rescoping note"). Under review: <<HEAD>> (PRs #2/#3, stacked, unmerged). Dossier: harness/adversarial/pending/0005-gate-dossier.md — read §2, §3 and §5.

YOUR ATTACKS (standing panel): roadmap sequencing and dependencies; scope realism; descope rules; acceptance-criteria measurability.

REVIEW PRIORITIES:
- Is S2's acceptance MEASURABLY met? Re-derive the dossier §2 table. Rule on the two flagged deviations: (a) 0x1302 removed from the offer (D-0038) — ratify, or require SHA-384 first? (b) the spki.rs SAN walk vs "no X.509 parser".
- Is S3 STARTABLE as chartered? Work through dossier §5 (Q-A3-1..6): RFC 9002 is not cited though loss recovery is in the acceptance; the "no live-network interop claim" clause versus this stage's evidence that loopback-only acceptance missed three real defects; holo-tls is TCP/record-bound while QUIC needs raw handshake messages + exported secrets + quic_transport_parameters/ALPN; the QUIC crypto primitives and their visibility (`aes` is pub(crate)); `holo-net::Cubic` cites a 2008 TCP paper. Name every dependency that must be chartered BEFORE S3 code, and whether any S2 deliverable must be refactored (and then re-gated).
- Which QUIC-based protocol is the v1.0 target the descope rule must name (ROADMAP "Descope rule"; S4 already parses hy2:// links)? Without it, is "client-relay profile" measurable?
- Scope realism: the Green-R2 note puts real QUIC stacks at 3.7k–10.3k LOC with documented logic bugs. Is "~25 tests, 100 KB loopback echo, lossy simulated link" a credible acceptance for that? Propose measurable replacements (loss model, pass criterion, a named real-peer oracle).
- Sequencing: should S3 precede finishing S2's open items (KeyUpdate receive, Trojan UDP), the owner decisions on PR #2 (v0.3.2 release, 0x1302 ratification), or a merge of the two PRs to main? Is there a cheaper/higher-value stage the roadmap order is hiding (e.g., a WireGuard driver per binding condition 1)?
- Carried binding conditions (ROADMAP "Binding conditions carried from gate 0001" and verdicts/0004-S2-gate.md conditions): which are due at THIS gate and are they met?

VERDICT FORMAT — the LAST section of your reply must be EXACTLY:
AGENT: A3 Strategy Adversary
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>
File your verdict BEFORE any aggregation; you will not see other reviewers' output.

## A4 prompt (Process Auditor)

Task ID: GATE-0005-A4. You are reviewer A4 (Process Auditor) in an adversarial gate review for the HoloNet project's S2→S3 stage transition (record 0005). RESEARCH-ONLY: read-only commands; NO repository modifications, NO git writes. Time-box ~10 minutes.

CONTEXT: HoloNet's harness (harness/ADVERSARIAL.md, WORKFLOW.md, memory/, scripts/) governs a daily autonomous z.ai session plus owner-directed sessions. Under review: <<HEAD>> (PRs #2/#3) and the process by which D-0038..D-0040 were produced. Dossier: harness/adversarial/pending/0005-gate-dossier.md — read §3 carefully.

YOUR ATTACKS (standing panel): the harness/workflow itself; consensus failure modes; backup integrity; restore runbook; rubber-stamp risk.

REVIEW PRIORITIES:
- A real cryptographic interoperability defect (Poly1305 padding) passed gate 0004's crypto review and shipped in v0.3.0 and v0.3.1; it was caught by an independent-implementation test, not by the panel. What does that say about the panel's evidence standard? Does ADVERSARIAL.md need a rule (e.g. "primitives with length framing require independent-implementation vectors at boundary lengths"; "no stage is DONE on loopback-only evidence for a wire protocol")? See harness/memory/LESSONS.md entries dated 2026-11-28 and 2026-11-29.
- Process integrity of the owner-directed claude.ai sessions: they authored decisions D-0038..D-0040, journals and graph nodes outside the cron workflow, claimed decision numbers while the cron was paused, and pushed via PRs rather than backup.sh. Check: ID collisions or gaps, record-format compliance, whether BACKUPS.md / PROJECT_MEMORY lag rules were handled (update_memory.py --check passes with lag <= 3), whether hash-anchored records were touched, and whether anything in the harness assumes a single writer. Recommend how the cron session should reconcile (merge order #2 -> #3, retarget, run backup.sh).
- Gate hygiene: the aggregator/author independence limits; the dossier and prompts were prepared by the work's author; the stage-gate rule ("no implementation past a gate without its record") — confirm no S3 code exists in the tree (grep for holo-quic).
- Rubber-stamp risk: of the 26 interop tests, which could pass vacuously (e.g. an `#[ignore]`d test that CI never runs on macOS/Windows; a watchdog that converts a hang into a pass)? Check the CI steps (.github/workflows/ci.yml) really execute them with `--ignored` and fail the job on failure.
- Backup/restore: what would be lost if the sandbox were recycled now (two unmerged PR branches)? Is the restore runbook (SANDBOX-RESTORE) consistent with branches that are not on main?
- Credential handling: a PAT was pasted into a chat; assess the process and what the runbook should say.

VERDICT FORMAT — the LAST section of your reply must be EXACTLY:
AGENT: A4 Process Auditor
VERDICT: PROCEED | PROCEED_WITH_CONDITIONS | BLOCK
FINDINGS:
- [F#] <finding> — evidence: <path:line> (verified | suspected)
CONDITIONS:
- [C#] <concrete, verifiable condition>   (required unless PROCEED)
DISSENT/NOTES: <anything the aggregator must not smooth over>
File your verdict BEFORE any aggregation; you will not see other reviewers' output.
