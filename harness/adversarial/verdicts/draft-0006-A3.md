# Record 0006 — Reviewer A3 (Strategy Adversary)

## Scope and evidence boundary

Reviewed the S2 and S3 charters and annotations in `harness/memory/ROADMAP.md`, the carried-condition reconciliation in `harness/adversarial/verdicts/0004-S2-gate.md`, `harness/memory/DECISIONS.md`, `PROJECT_MEMORY.md`, and the three 2026-11-30 journals (run 13, run 14, and run 15). I did not inspect any other reviewer’s branch, PR, or verdict.

The local checkout is the review task branch at `92b277a`, not the implementation revision. I therefore checked the S2 implementation and workflow at the specified branch/commit through read-only GitHub source and Actions evidence, rather than representing a local `cargo test` as a run against that code.

At review time, run 46356239320 (run 79) was still in progress at the claimed S2 remediation head `aaa9f98926510b65134ad3089ac884a7c0e83146`. Cross-compile, MSRV, harness audit, macOS and Windows test jobs, and all three OS interop jobs had completed successfully. The Linux Test job was still in progress, so this exact-head matrix was not yet complete. The preceding run 46353593800 (run 78) failed its harness audit because `GATE-0005` was absent from the graph at the older `62c67b7` tree; the current run 79 harness-audit job succeeded. Run 46344515000 at `9cfd50c` had previously passed all 9 jobs, including 10/10 interop tests on each OS, but predates the run-15 remediation changes and cannot substitute for run 79.

## S2 charter and carried-condition audit

| Requirement | Evidence checked | Assessment |
|---|---|---|
| TLS 1.3 client, supported cipher suites, RFC 8448 traces, complete loopback handshake/application data, and rejection cases | ROADMAP §S2 (lines 340–388); run-13 journal; run-15 journal lines 12–20; run-79 macOS and Windows test logs | The TLS client, record/handshake path, split relay halves, and tests are present. The gate-0005 remediation explicitly removed unverified suite `0x1302`, replaced its test 1:1 with `e2e_server_selecting_unoffered_suite_aborts`, and re-pinned the transcript digest; RFC trace bytes remain pinned to their source. These are disclosed scope corrections, not silent omissions. Run-15 reports 63/63 holo-tls tests; run 79 has completed those checks on macOS and Windows, with Linux pending. |
| SPKI pinning, hostname handling, and no hidden X.509 parser/dependency | ROADMAP §S2; run-13 journal lines 28–41; target `holo-trojan` source | The client uses raw-DER SPKI pinning, hostname checks, and requires a pin for Trojan; missing pins fail closed. No X.509 parser or third-party crate was introduced. The loopback server and testserver are fixtures, not a claim that a general-purpose Trojan server product shipped. |
| S2 driver wired through `session.connect`, with end-to-end import/connect/tunnel/echo/stats coverage | ROADMAP §S2 lines 367–375; run-13 journal lines 28–54; run-79 test logs | `holo-trojan` implements the protocol interfaces; the `pinSHA256` importer and driver dispatch are present. Named tests cover the full IPC/SOCKS/Trojan path and refusal without a pin. The macOS and Windows run-79 logs show both tests passing; Linux remains pending. |
| Honest UDP scope | ROADMAP §S2 and research backlog lines 537–553; run-13 journal lines 28–38 | Trojan UDP is explicitly refused with a milestone error. SIP004 UDP relay and SOCKS5 UDP ASSOCIATE remain named S2+ backlog work with interop acceptance. This is a declared deferral, not an implied shipped feature or silent descope. |
| Gate-0004 carried SNI condition | `DECISIONS.md` D-0033 (lines 466–479); ROADMAP lines 377–385; gate 0004 lines 243–248 | SNI masking was explicitly cut before S2 implementation, with pin-identity and fingerprinting reasons. The remediation also amended the threat model to match. Satisfied. |
| Gate-0004 carried RSA/exponent and module-boundary conditions | `DECISIONS.md` D-0034 (lines 480–490); gate 0004 lines 243–245 and 203–211 | Exponent validation and its negative test were recorded; AES visibility was narrowed to `pub(crate)`. Satisfied as carried. |
| Gate-0004 evidence hygiene, script deposits, crypto test tidy, owner residuals, and R-05 | Gate 0004 lines 199–257; run-15 journal lines 32–38, 62–70, 95–111; `harness/scripts/verify/` citations in ROADMAP | The gate-0004 reconciliation names the CI evidence, script deposits, A3/C5–C7 and A4 conditions, and S2 inheritances. Run 15 reports moving the crate-scope crypto tests into `mod tests` without changing assertions or counts, updating the README/architecture ledger, graph coverage hardening and negative demonstrations, and RESTORE status classification. The gate-0004 record carries R-05 to S2 CI work and records explicit dispositions for R-07/R-09/R-13 and owner-gated residuals; later records do not represent them as completed S2 deliverables. |
| Secret-operand review bar | Gate 0004 lines 254–257; `DECISIONS.md` D-0031/D-0032; target `engine/crates/holo-crypto/src/lib.rs` lines 34–150 | The new SHA-224 path shares a fixed 64-round SHA-2 compression loop; the only data-dependent value inputs feed bitwise/arithmetic operations, not conditional branches. Padding iteration depends on message length, not message-byte values. This supports a source-level observation only—not a compiler-level constant-time guarantee. The RSA CertVerify path is verify-only/public-data as D-0031 records; no private RSA operation was added. I find no indication this carried condition was omitted, but it should not be read as a formal side-channel proof. |
| S2 test/performance and memory evidence | Run-15 journal lines 39–47, 98–111; run-79 macOS/Windows job logs | The new Trojan/TLS relay throughput regression uses an 8 MB payload and a 0.1 MB/s debug floor; the Linux-only RSS regression relays 64 MB and asserts under the D-0015 8 MB growth ceiling. Both are now in the workspace test path; the run-79 macOS/Windows tests passed, while the Linux suite (and thus the Linux RSS check) was pending at review time. |

R-05 was chartered CI-side only. The harness keeps the two reference implementations as downloaded subprocesses (not Cargo dependencies), marks its 10 cases ignored in the ordinary hermetic run, and fails explicitly when the staged binary directory or an oracle is missing. The matrix covers both traffic directions and the advertised ciphers to the extent each oracle supports them; xchacha20 is limited to sing-box because the shadowsocks-rust release binary lacks that feature. Run 14 records 10/10 against real oracles on all three platforms. The target workflow explicitly stages platform-specific release artifacts, checks SHA-256 after download, verifies the reported versions, then runs the ignored suite on all three OSes. The version/hash/full-matrix same-change bump instruction is documented in the workflow; the hashes and version checks make a stale or changed artifact fail closed. Run 79's three interop jobs have all passed, including on the remediation head. This is a credible, upgrade-aware oracle pinning strategy; the same-change bump policy is procedural text, not an independently enforced policy check.

## S3 charter review

ROADMAP §S3 (lines 390–434) now scopes the stage as a client-relay profile, not full QUIC parity. It explicitly excludes 0-RTT, migration, qlog, and v2, and reuses `holo-net` CUBIC. That is a realistic boundary given the cited size/bug history of full QUIC implementations. The dependency order is sensible and explicit: crypto primitives, packet-number cipher/header protection, framing and CRYPTO reassembly, loss recovery, then relay wiring; each layer is to land with tests before the next.

The amendment materially improves measurability: the loss test is in-process and deterministic, asserts handshake plus uncorrupted stream delivery and bounded retransmissions; fixture decode uses committed fixed hex and byte-exact field assertions with provenance; throughput and Linux RSS regressions are required, with the D-0015 8 MB ceiling. However, the charter defers the actual loss/reorder pattern, dropped percentage, byte count, retransmission ceiling, throughput floor, and relay volume to future S3 tests. That makes the planned tests deterministic, but leaves the charter itself without a minimum non-vacuous bar: implementers could choose values that technically satisfy the words while demonstrating very little. This is addressable without expanding scope: fix those values in the first S3 test plan/tests before claiming the relevant layer complete, and record the calibrated throughput baseline/floor and memory volume. This is a binding condition below, not a claim that the amendment was absent.

The descope rule (ROADMAP lines 518–530) remains consistent: after four recorded session journals without acceptance completion, the next gate must split, descope under the rule, or extend only with recorded owner sign-off. The S3 exclusions and the terminal-gate requirements are explicit; I found no material feature represented as shipped while silently removed from the S2 charter.

## Findings and verdict basis

S2’s implementation claims are substantially corroborated by the source, named tests, run-14 all-platform interop evidence, and run-15 remediation artifacts. The negative Trojan pin case, full-chain test, UDP refusal, the SNI cut, 0x1302 withdrawal, and the R-05 oracle contract are all explicit. One actual interoperability defect was caught by R-05 and fixed with a focused vector test, which increases confidence in the evidence process. No relevant test or acceptance item was found to have been quietly deleted.

I cannot mark S2 fully acceptance-verified at this snapshot: the exact remediation-head run 79 is incomplete, and its Linux workspace job includes the Linux-only memory regression. The earlier completed run is for a different SHA. S3’s dependency order and declared scope are ready, with the numeric-threshold condition below preventing an arbitrary/vacuous test bar.

## Verdict block

AGENT: A3 (Strategy Adversary)
VERDICT: PROCEED_WITH_CONDITIONS

Binding conditions:

1. Before S3 starts, run 46356239320 at `aaa9f98926510b65134ad3089ac884a7c0e83146` must complete successfully on all nine jobs. Reconcile and cite its per-OS test/interop results in the gate record; do not substitute run 14 or the failed older run 78.
2. Before S3 implementation is treated as acceptance-ready, pin a non-vacuous deterministic loss/reorder profile, payload size, retransmission ceiling, and throughput/memory test volumes and floor in the first S3 test plan/tests. Record the calibrated throughput baseline and retain the stated D-0015 RSS ceiling.

- Closes maniesh-NR/HoloNet#15

## Comments on the Issue (you are @copilot in this section)

<comments>
A3 verdict: PROCEED_WITH_CONDITIONS. S2 evidence is credible, but the exact remediation-head CI matrix was still incomplete at review time. S3’s deterministic/dependency-ordered scope is acceptable provided its quantitative thresholds are pinned before acceptance rather than left open-ended.
</comments>
