# Gate 0005 — A3 Strategy Adversary blind evidence report

## Review scope and method

Reviewed the assigned snapshot `vibe/s2-trojan-driver-102b70` at
`70f76fdf1080d9fed7025c1d4ec3e2b56a848d08`, not later branch state. Read the
S2/S3 roadmap, gate 0004 record, decisions, project memory, and both
2026-11-30 journals; inspected the cited source and CI workflow. No other
reviewer branch or verdict was consulted. This was read-only except for this
verdict file.

GitHub Actions run **46345305290** is for the exact reviewed SHA and concluded
success. Its nine jobs passed: three workspace test jobs, three R-05 oracle
jobs, harness audit, cross-compile, and Rust 1.77.2 compatibility. I inspected
the interop logs: all 10 tests passed on Linux, macOS, and Windows. The earlier
run **46344515000** also passed all nine jobs on `9cfd50c`; it is supporting
history, not a substitute for the exact-SHA run.

## Mechanical acceptance audit

### S2 charter and binding conditions

| Requirement | Evidence and result |
|---|---|
| Standing: official vectors for crypto/protocol primitives | SHA-224 includes FIPS 180-4 test vectors and a domain-separation check at `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-crypto/src/lib.rs:1990-2020`; run 13 records Python-hashlib ground truth and the TLS test count at `/home/runner/work/HoloNet/HoloNet/harness/memory/sessions/2026-11-30-s2-trojan-driver.md:8-14`, `/home/runner/work/HoloNet/HoloNet/harness/memory/sessions/2026-11-30-s2-trojan-driver.md:64-78`. The named TLS handshake/rejection tests are in `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/client.rs:1943-2100`; all platform test jobs passed. |
| Standing: fail-closed entropy | Production TLS `Client::connect` selects `OsEntropy` at `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/client.rs:1394-1416`; injected entropy is only the deterministic test seam. No S2 entropy fallback or insecure path is reported in the run-13 journal. |
| TLS 1.3 client: loopback handshake/application data; reject transcript mismatch, pin mismatch, hostname mismatch, and downgrade | The named loopback tests are in `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/client.rs:1943-2100`; all three platform test jobs passed in run 46345305290. The charter is `/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:336-344`. |
| Complete-SPKI pin and RFC 6125 hostname matching | `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/spki.rs:222-249` hashes the complete SPKI DER span and compares pins; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/spki.rs:356-417` implements SAN hostname matching. The client tests cover pin and hostname rejection. |
| One TLS-based driver integrated through `session.connect`, not only a library | The 300 KB import/connect/SOCKS/tunnel/echo/stats path is `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-engine/tests/integration.rs:579-650`; the run-13 journal records the named test and the missing-pin refusal at `/home/runner/work/HoloNet/HoloNet/harness/memory/sessions/2026-11-30-s2-trojan-driver.md:28-54`. This criterion is met. |
| No X.509 parser; raw-DER pinning; SNI masking resolved | The charter explicitly forbids an X.509 parser and records SNI masking as cut at `/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:356-365`; D-0033 gives the rationale at `/home/runner/work/HoloNet/HoloNet/harness/memory/DECISIONS.md:466-479`. I found no material SNI-masking reintroduction in the reviewed Trojan configuration. |
| UDP and server scope | Trojan rejects UDP with a milestone error in `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-trojan/src/lib.rs:152-159`; UDP relay is explicitly S2+ in the research backlog at `/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:497-502`. This is not a silent descope. The S2 charter asks for a loopback TLS server, not a production server; the test server is explicitly loopback test infrastructure at `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-trojan/src/lib.rs:260-269`. No missing production-server deliverable is apparent. |
| Gate 0004 carry-forward | The closure record maps the A1/A2/A3/A4 conditions and says S2 inherits the test tidy, R-05, and CT-review bar at `/home/runner/work/HoloNet/HoloNet/harness/adversarial/verdicts/0004-S2-gate.md:241-257`. D-0033/D-0034 resolve the SNI and RSA exponent items; the record documents the verification-script deposit, acceptance-text amendments, and carried residual dispositions at `/home/runner/work/HoloNet/HoloNet/harness/adversarial/verdicts/0004-S2-gate.md:206-229`. D-0035 records D-0014 ratification and the N=4 tripwire at `/home/runner/work/HoloNet/HoloNet/harness/memory/DECISIONS.md:489-497`. These items are closed or explicitly carried, not silently dropped. **Exception:** the inherited test-function tidy did not happen (F1 below). |
| R-05: CI-side only, hard failure if evidence is absent | The workflow stages release binaries and runs only the explicit ignored suite in `/home/runner/work/HoloNet/HoloNet/.github/workflows/ci.yml:72-114`. Missing env/binaries panic rather than skip in `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-ss/tests/interop.rs:60-79`. Versions and the same-change bump/re-run policy are stated in `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-ss/tests/interop.rs:18-24`; the 10-test, two-direction matrix is at `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-ss/tests/interop.rs:26-33`. Exact-SHA logs show 10/10 on all three OSes. This satisfies the CI-only charter and provides a deliberate compatibility-upgrade path. The pin is a release-version/URL pin, however, not an artifact-digest pin or binary-version attestation: `/home/runner/work/HoloNet/HoloNet/.github/workflows/ci.yml:88-110` downloads the assets without checking a checksum. Thus the upgrade procedure is explicit, but the bytes are not protected against same-tag asset replacement. |
| Secret-operand review bar | The new SHA-224 compressor uses fixed 64-round loops (`/home/runner/work/HoloNet/HoloNet/engine/crates/holo-crypto/src/lib.rs:34-96`); padding work varies with input length (`/home/runner/work/HoloNet/HoloNet/engine/crates/holo-crypto/src/lib.rs:98-108`). I found no new data-dependent branch in the compression rounds, and do not infer a formal constant-time guarantee. This source-level inspection is not a substitute for the broader constant-time proof explicitly disclaimed in gate 0004. |
| Standing stage criteria: integration, throughput, memory | The standing criterion requires every new relay path to have throughput and memory-bounding regression evidence (`/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:17-23`). Existing throughput and RSS tests exercise the Shadowsocks server (`/home/runner/work/HoloNet/HoloNet/engine/crates/holo-engine/tests/integration.rs:298-374`, `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-engine/tests/integration.rs:376-465`); the new Trojan test exercises 300 KB but asserts payload/stats, not throughput or RSS (`/home/runner/work/HoloNet/HoloNet/engine/crates/holo-engine/tests/integration.rs:579-650`). Run-13/14 journals likewise report 300 KB relay tests, not Trojan performance/memory bounds. This standing criterion is therefore not demonstrated for the S2 Trojan/TLS relay (F2). The written `<2 MB` bound at `/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:21-23` also conflicts with D-0015 and the current 8 MB test ceiling at `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-engine/tests/integration.rs:446-460`; that acceptance text needs reconciliation. |
| Standing: literature, honesty, unsafe, and test-count requirements | S3’s CUBIC reuse is associated with cited techniques in `/home/runner/work/HoloNet/HoloNet/docs/TECHNIQUES.md:53-74`; the Trojan UDP path returns an explicit milestone error rather than claiming support. The S2 TLS/Trojan code forbids unsafe, and the run-14 journal records 221 countable tests and no dependency additions at `/home/runner/work/HoloNet/HoloNet/harness/memory/sessions/2026-11-30-r05-interop-harness.md:73-82`. I found no silent milestone or unsafe exception. The standing transition rule requires unanimous non-BLOCK consensus (`/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:26-31`); my BLOCK verdict means that rule is not met by this review. |

### Silent descopes and earlier carry-forward

The declared Trojan scope—TCP framing, required SPKI pin, SHA-224 auth, and
explicit UDP refusal—is implemented and tested; the run-13 journal gives the
scope and named tests at `/home/runner/work/HoloNet/HoloNet/harness/memory/sessions/2026-11-30-s2-trojan-driver.md:28-54`.
R-04 UDP relay remains visibly S2+ rather than being represented as shipped.
D-0033 cuts SNI masking before implementation, and D-0034 enforces RSA
exponent validation; neither is a silent post-hoc scope change. Gate 0004’s
R-05/R-07/R-09/R-13 carry dispositions are recorded at
`/home/runner/work/HoloNet/HoloNet/harness/adversarial/verdicts/0004-S2-gate.md:222-229`;
R-05 is now executed, while R-07/R-09/R-13 and owner residuals remain carried
as stated. The R-05 journal records both real defects caught and fixed by the
oracle suite at
`/home/runner/work/HoloNet/HoloNet/harness/memory/sessions/2026-11-30-r05-interop-harness.md:34-54`.

### S3 charter readiness

The charter limits S3 to a client-relay QUIC profile, explicitly excludes
0-RTT/migration/qlog/v2, reuses CUBIC, and disclaims live-network
interoperability (`/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:371-386`).
That narrow scope is consistent with the owner-ratified descope rule: Trojan
is the named live TLS protocol; hy2/tuic remain conditional alternates if S3
finishes on schedule (`/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:457-479`; `/home/runner/work/HoloNet/HoloNet/harness/memory/DECISIONS.md:489-497`). The listed
Initial/header-protection/packet-number/CRYPTO/Handshake/SCID components give
a plausible work outline, but not a dependency-ordered completion plan.

The S3 acceptance claims “loss recovery over a lossy simulated link” and
reference-decodable captured fixtures, but does not state a deterministic loss
pattern, recovery/ACK success criterion, fixture source or decode check, or
how those steps depend on the Initial/Handshake CRYPTO exchange. Its “~25
tests” and 100 KB echo are sizing hints, not measurable acceptance for loss
recovery. The standing throughput/memory rule also applies to the planned
relay path and is not expressed in S3 acceptance. S3 therefore is not ready to
start as written (F3).

## Findings and verdict

AGENT: A3 Strategy Adversary
VERDICT: BLOCK
FINDINGS:
- [F1] The carried top-level-test-function tidy was not done at S2’s first `holo-crypto` refactor: the newly added SHA-224 tests remain at crate scope before the later `mod tests` (`/home/runner/work/HoloNet/HoloNet/engine/crates/holo-crypto/src/lib.rs:1990-2020`, `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-crypto/src/lib.rs:3143-3145`); gate 0004 makes that tidy an S2 acceptance criterion (`/home/runner/work/HoloNet/HoloNet/harness/adversarial/verdicts/0004-S2-gate.md:254-257`) (verified).
- [F2] The standing criterion requires throughput and memory-bounding regression for each new relay path, but the Trojan/TLS path has only a 300 KB echo assertion; the existing throughput/RSS checks are Shadowsocks-only. The standing `<2 MB` text also conflicts with the later 8 MB decision/test budget (`/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:17-23`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-engine/tests/integration.rs:298-374`, `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-engine/tests/integration.rs:376-465`, `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-engine/tests/integration.rs:579-650`; `/home/runner/work/HoloNet/HoloNet/harness/memory/DECISIONS.md:113-123`) (verified).
- [F3] S3’s acceptance is insufficiently measurable/dependency-ordered for a gate-to-start: loss/recovery, packet decoding fixtures, and their prerequisites have no deterministic pass criteria; no throughput/memory criterion is stated for the new relay (`/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:371-386`; standing rule `/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:17-23`) (verified).
- [F4] R-05 uses explicit versioned release URLs and a same-change bump/re-run policy, but does not verify downloaded artifact digests or binary versions, so the oracle bytes are not immutable-pinned (`/home/runner/work/HoloNet/HoloNet/.github/workflows/ci.yml:88-110`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-ss/tests/interop.rs:18-24`) (verified).
CONDITIONS:
- [C1] Before S2 is accepted complete, satisfy the inherited test tidy at the first `holo-crypto` refactor or obtain an explicit gate-level amendment.
- [C2] Before S2 is accepted complete, add or cite throughput and memory-bound regressions that exercise the Trojan/TLS relay; reconcile the standing RSS limit with D-0015.
- [C3] Before S3 starts, amend its charter with deterministic loss/recovery and fixture decode pass criteria, their implementation dependencies/order, and throughput/memory acceptance for its relay profile.
- [C4] For durable R-05 evidence, pin and verify artifact digests (or an equivalent immutable release identity) and verify the staged binary versions; keep the version bump, hash update, and full three-OS re-run in one change.
- Closes maniesh-NR/HoloNet#9

## Comments on the Issue (you are @copilot in this section)

<comments>
</comments>
