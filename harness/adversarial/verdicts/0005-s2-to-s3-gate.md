# Record 0005 — the S2→S3 gate (consensus: BLOCK — transition HALTED)

Gate convened 2026-11-30 (run-14 continuation; owner instruction "launch
the gate-0005 panel now"), target HEAD 70f76fdf1080d9fed7025c1d4ec3e2b56a848d08
(branch vibe/s2-trojan-driver-102b70, PR #4, CI 46345305290 9/9 SUCCESS).

## Convening mechanism (full launch history, disclosed)

1. 4 × Copilot coding-agent task launches (A1–A4, blind, parallel,
   base 70f76fd) → API 401 Unauthorized (connector lacks coding-agent
   permission). NOT worked around.
2. Copilot PR review on #4 → accepted, then returned "insufficient
   remaining quota". Retried after the owner granted Copilot credits →
   same quota failure (2 attempts total).
3. SUCCESSFUL: 4 × Copilot cloud agent assigned to per-role issues
   (#5 A1, #8 A2, #9 A3, #10 A4), one prompt each (verbatim archive:
   0005-reviewer-prompts.md), launched in parallel from base 70f76fd,
   deliverable = one verdict file on its own draft PR (#6 A1, #13 A2,
   #12 A3, #11 A4). All four launched, all four filed (4/4, no
   non-responses).

Independence disclosure (per ADVERSARIAL.md Independence limits):
single model family (Copilot) across all four roles; one prompt-skeleton
author = the aggregator = the author of the work under review (conflict
of interest disclosed, not designable away); verdicts transcribed
verbatim from the agents' filed files; the agents were instructed not to
read each other's branches/verdicts (GitHub branch visibility technically
available — mitigation is instructional only).

## Verdicts (verbatim — transcribed from draft-0005-A1.md, draft-0005-AA2.md,
draft-0005-AA3.md, draft-0005-AA4.md as filed by the agents; filenames
doubled the "A" for A2/A3/A4, content unchanged)

---

### A1 (Reliability Skeptic) — filed verbatim

# Gate 0005 — A1 Reliability Skeptic (blind review draft)

## Scope and method

Reviewed the S2→S3 claims against target `vibe/s2-trojan-driver-102b70` at
`70f76fdf1080d9fed7025c1d4ec3e2b56a848d08`. This is a read-only review of
the target’s evidence, source, prior binding gate and S3 charter. I did not
read any other reviewer’s branch or any 0005 verdict.

The shallow local checkout was at `1c946a36f924c41a1ddeab349080c051c0673303`,
not the target SHA. GitHub commit metadata shows that intervening commit
only added the staged 0005 reviewer-prompts draft; it did not alter the
engine or S2 evidence. The local workspace test below therefore ran against
that checkout, while the target SHA itself is covered by its own API-verified
CI run.

## Verification results

### CI and test execution

The GitHub Actions API reports run **46344515000** at `9cfd50c3ba28cb69edfb9044a0f9e3ad633b4d11`
as completed/success, with all nine jobs completed successfully: Test on
Linux/macOS/Windows, Interop oracle on Linux/macOS/Windows, Harness audit,
Cross-compile check and Rust 1.77.2 compatibility. Run **46345305290** at
the reviewed target `70f76fdf1080d9fed7025c1d4ec3e2b56a848d08` likewise has
nine of nine jobs completed successfully.

I ran `cargo test --workspace --locked` from `/home/runner/work/HoloNet/HoloNet/engine`.
Result: **207 passed, 0 failed, 13 ignored**. This includes the 10 ignored
interop tests in the hermetic default run; the remaining ignored cases are
the documented release-mode X25519 iterations and TLS doc test. The run
reported the existing `holo-ss::SaltCache::len` dead-code warning, not a test
failure. The earlier attempt from the repository root failed only because
there is no root `Cargo.toml`; rerunning from the workspace succeeded.

The local interop suite was not run: this checkout has no `HOLO_INTEROP_BIN_DIR`
or staged oracle binaries. The explicit test is correctly configured to
hard-fail if those are absent rather than silently skip. I independently
checked the CI logs instead: all ten tests passed in each OS on both cited
runs, including the two directions and available ciphers. The workflow pins
shadowsocks-rust v1.25.0 and sing-box v1.14.6 as subprocess-only oracles and
runs the ignored suite explicitly (workflow lines 72–114).

The static source count is **221 `#[test]` attributes** across
`engine/crates` (counted directly). The workspace result and this static
count are different measures: ignored and platform-gated tests are not all
executed in this Linux run.

### Vector and behavior meaningfulness

- **RFC 8448:** vectors are in-tree in `holo-tls/src/rfc8448.rs` and are
  consumed by parsing, round-trip and key-schedule tests. The ClientHello
  test checks decoded fields and byte-identical re-encoding; the schedule
  tests check published secrets and recompute transcript/DH inputs
  (`engine/crates/holo-tls/src/handshake.rs:1535-1601`,
  `engine/crates/holo-tls/src/schedule.rs:647-669`).
- **RFC 8439:** the standard AEAD example and a regression pin specifically
  cover empty and block-aligned AAD. The latter asserts complete expected
  ciphertext-plus-tag values and identical ciphertext / different tags for
  distinct AAD, the case that exposed the shipped `mac_data` padding defect
  (`engine/crates/holo-crypto/src/lib.rs:2155-2170,2173-2204`). The interop
  suite provides independent live-wire corroboration against both
  reference implementations (`engine/crates/holo-ss/tests/interop.rs:1-33`).
- **RFC 7748:** the two §5.2 X25519 vectors and §6.1 DH vector are present
  with expected outputs and assertions; the non-canonical-u case also
  exercises the RFC-mandated top-bit masking behavior
  (`engine/crates/holo-crypto/src/lib.rs:3941-3998`). The long iteration
  tests are intentionally ignored by the default run.
- **NIST SP 800-38A:** AES-CFB128 AES-128/192/256 test cases include the
  published four-block outputs (`engine/crates/holo-crypto/src/lib.rs:2420-2467`).
- **Driver behavior:** the trojan integration test imports a pinned profile,
  connects, relays 300 KB through SOCKS/TLS, checks stats and disconnects;
  a separate negative test rejects a missing pin
  (`engine/crates/holo-engine/tests/integration.rs:580-700`). The session
  journal also records wrong-password, wrong-pin and UDP-refusal tests
  (`harness/memory/sessions/2026-11-30-s2-trojan-driver.md:28-54`).

These are meaningful known-answer, byte-round-trip, negative, and live
interoperability checks—not merely test names or copied citation labels.
The R-05 harness caught and pinned a real empty-AAD wire defect, which is
strong evidence against the “all vectors green means interoperability”
assumption (`harness/memory/sessions/2026-11-30-r05-interop-harness.md:34-54`).

### S2 ledger and prior gate conditions

The current state and run-14 journal consistently record 207 passed / 13
ignored, 221 static test attributes, lockfile v3, and CI run 46344515000 with
9/9 jobs and 10/10 interop tests on each OS
(`harness/memory/STATE.md:3-32`,
`harness/memory/sessions/2026-11-30-r05-interop-harness.md:63-82`,
`PROJECT_MEMORY.md:49-69`). The run-13 journal’s 206-pass ledger is
explicitly a prior snapshot, superseded by run 14
(`harness/memory/sessions/2026-11-30-s2-trojan-driver.md:64-74`).

The 0004 record reuses C1–C4 numbering for different reviewers. For the
explicit four-condition S1→S2 block under A3 (record lines 125–128), my
verification is:

1. **C1 — CI and reconciled per-OS ledger: satisfied.** The current
   `STATE.md` records run 46344515000 at 9cfd50c, 9/9 and 207 per OS; the
   API additionally confirms the target SHA’s 9/9 run.
2. **C2 — SNI masking resolution: satisfied.** D-0033 cuts it with a
   rationale, and the S2 roadmap entry records that decision
   (`harness/memory/DECISIONS.md:466-479`,
   `harness/memory/ROADMAP.md:358-365`).
3. **C3 — acceptance-text correction and certificate disposition:
   satisfied.** The roadmap substitutes the actual CIOS/Python/OpenSSL
   evidence and labels the self-made S2 loopback certificate scope
   (`harness/memory/ROADMAP.md:273-284`).
4. **C4 — verification scripts and citations: partial.** Both scripts now
   exist under `harness/scripts/verify/`, but the roadmap still cites
   `scripts/verify_x25519_rfc7748.py` and an unqualified
   `rsa_ground_truth.py`; those are not their committed paths
   (`harness/memory/ROADMAP.md:125-130,273-281`,
   `harness/scripts/verify/verify_x25519_rfc7748.py:1`,
   `harness/scripts/verify/rsa_ground_truth.py:1`).

The claimed closure of gate 0004’s ledger/bookkeeping condition is also
incomplete in the current docs: README’s test badge and quick-start still
say 120 (`README.md:10,151-156`), while the workspace run now has 207
passing and 13 ignored; `docs/ARCHITECTURE.md` still says holo-ss has
“7 unit tests” (`docs/ARCHITECTURE.md:37-40`) although the current source
and local run have 13 passing holo-ss tests
(`engine/crates/holo-ss/src/lib.rs:1223-1684`). The current detailed README
paragraph does mention 221 countable tests (`README.md:70-83`), so the
problem is stale summary text rather than a false S2 implementation claim.
The poll-script issue was recorded as a permanent rule in LESSONS, and the
SNI and acceptance-text amendments are present
(`harness/memory/LESSONS.md:295-309`,
`harness/memory/STATE.md:130-140`).

### S3 charter readiness

The S3 charter is specific enough to start: it defines the QUIC initial
salt, header protection, packet-number decoding, CRYPTO reassembly, stream
acceptance, and loss-recovery test scope. It explicitly limits the work to
a client-relay profile and excludes 0-RTT, migration, qlog, and QUIC v2.
It also states that interoperability evidence is captured fixtures only,
not live-network interop (`harness/memory/ROADMAP.md:371-386`). I found no
scope ambiguity in that charter that should block starting once the
previous-gate evidence references and summary counts are reconciled.

## Verdict

AGENT: A1 Reliability Skeptic
VERDICT: PROCEED_WITH_CONDITIONS
FINDINGS:
- [F1] Prior gate bookkeeping is not fully reconciled: the README badge/quick-start remain at 120, ARCHITECTURE reports 7 holo-ss unit tests while 13 pass locally, and ROADMAP’s verification-script citations do not match the committed paths — evidence: README.md:10,151-156; docs/ARCHITECTURE.md:37-40; harness/memory/ROADMAP.md:125-130,273-281 (verified)
CONDITIONS:
- [C1] Before treating the S2→S3 transition as clean or beginning S3 implementation, update or explicitly mark historical README test totals and the holo-ss architecture count, and correct the two ROADMAP script paths; verify each citation resolves and the counts match the workspace run.
DISSENT/NOTES: The cryptographic and interop evidence is strong; do not smooth over the documented bookkeeping defect, but do not mischaracterize it as a reproduced protocol or crypto failure. The local explicit interop suite was unavailable because oracle binaries were not staged; all six cited OS/run job logs independently show 10/10 passing.

---

### A2 (Security Red) — filed verbatim

# GATE-0005-A2 — Security Red evidence report

## Scope and method

Reviewed the S2 source at `70f76fdf1080d9fed7025c1d4ec3e2b56a848d08`, including `holo-tls`, `holo-trojan`, `holo-crypto`, `holo-ss`, the engine dispatch, decisions D-0030–D-0037, the threat model, and the S3 roadmap. The checked-out follow-up adds only the reviewer-prompt draft; no other review verdicts or reviewer branches were opened. Verification was read-only.

Ran `cargo test -p holo-tls -p holo-trojan -p holo-crypto -p holo-ss` from `/home/runner/work/HoloNet/HoloNet/engine`: 146 tests passed, none failed; two crypto iteration tests and ten interop tests were ignored in this local invocation. GitHub Actions run 46345305290 for the requested commit completed successfully with 9/9 jobs; the Windows interop job logs show 10/10 tests passing. The preceding run 46344028265 had Windows archive-extraction and macOS job failures; the later target-commit run is green. This establishes current reported verification, not the unrun ignored tests locally.

## Findings and checks

### TLS 1.3 suite negotiation — blocking

`holo-tls` offers `TLS_AES_256_GCM_SHA384` (0x1302), maps it to AES-256-GCM, but explicitly computes the transcript and key schedule with SHA-256. The source documents that this is not interoperable with a real 0x1302 peer. The `e2e_aes256gcm_suite_negotiated` test selects that suite using the in-crate loopback server and therefore only demonstrates both sides share the same non-standard behavior, not standards interoperability. A compliant peer selecting 0x1302 will derive different handshake keys and the handshake will fail. Until SHA-384 is implemented and tested against an independent peer, remove 0x1302 from the offered suites; advertising an unsupported suite is inconsistent with S2 completion. Evidence: `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/client.rs:499-518,934-938,1973-1983`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/transcript.rs:13-16` (verified).

### Threat-model inconsistency — blocking

The threat model says S2/S3 adds “SNI masking,” but D-0033 explicitly cuts SNI masking from S2 and requires a separate future decision before any later stage adds it. The roadmap repeats that SNI masking is cut. This leaves a shipped threat-model claim that contradicts the recorded decision and can cause users to assume censorship protection that is not shipped. Reconcile the threat model with D-0033 before treating S2 as a trustworthy baseline for S3. Evidence: `/home/runner/work/HoloNet/HoloNet/docs/THREAT-MODEL.md:53-54`; `/home/runner/work/HoloNet/HoloNet/harness/memory/DECISIONS.md:466-479`; `/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:358-365` (verified).

### Loopback Trojan test-server parser — low-impact local denial of service

`parse_request` checks `rest.len() < consumed + 3` and then indexes `rest[consumed + 3]`. A request ending after the CR byte (length exactly `consumed + 3`) reaches that out-of-bounds index and panics the test-server thread. The parser is used by the public loopback test-server, explicitly documented as test infrastructure rather than a production server, so impact is limited to that utility; fix the bound if this server remains exposed. Evidence: `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-trojan/src/lib.rs:306-315,359-376` (verified).

## Security checks with no blocking finding

- **SPKI and hostname checks:** pinning hashes the complete SPKI SEQUENCE, including its tag and length, and compares the SHA-256 pin. Hostname checks use SAN entries, case-insensitive DNS equality, a single leftmost-label wildcard, and IP SANs for IP literals; the client refuses mismatch or parsing failure. Trojan profile import/dispatch refuses a missing or malformed pin, and `probe()` runs the pinned TLS handshake before reporting connected. Evidence: `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/spki.rs:17-23,181-238,365-417`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/client.rs:1289-1314`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-engine/src/lib.rs:348-362`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-trojan/src/lib.rs:46-59,155-184` (verified).
- **Record/handshake integrity:** plaintext and ciphertext record length limits are checked before buffering/decryption; transcript inputs retain complete handshake messages, downgrade sentinels are rejected, and CertificateVerify plus Finished are verified before yielding the connection. The targeted TLS suite passed, including transcript mismatch, downgrade, pin mismatch, hostname mismatch, and record-bound tests. Evidence: `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/record.rs:31-64,187-238,201-241`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/client.rs:1100-1125,1340-1372`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/handshake.rs:1108-1122` (verified).
- **Trojan password comparison:** test-server parsing requires a 56-byte SHA-224 hex field and compares it with a same-length expected digest using `ct_eq`; the comparison does not early-exit on digest-byte mismatch. Its length check is public and the compared lengths are fixed by the parser. This is a reasonable constant-work compare at this call site, not a Rust-language guarantee of constant-time machine code; the threat model correctly cautions that Rust does not guarantee constant-time execution. Evidence: `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-trojan/src/lib.rs:41-44,327-329,359-365`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-crypto/src/lib.rs:1000-1008`; `/home/runner/work/HoloNet/HoloNet/docs/THREAT-MODEL.md:163-174` (verified).
- **Shadowsocks padding and lazy read half:** `mac_data` adds `(16 - (len % 16)) % 16` zero bytes independently for AAD and ciphertext, which is correct for every length class, including zero and aligned inputs. The pinned empty- and 16-byte-AAD test checks complete output vectors; the target CI interop job passed all ciphers/directions. Read-half initialization obtains the remote salt before setting the direction and propagates read errors before the subsequent unwrap; client and server directions derive from separate salts and own separate nonce sequences. Evidence: `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-crypto/src/lib.rs:980-995,2174-2204`; `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-ss/src/lib.rs:71-119,372-386,413-420,434-486,498-521,581-593` (verified).
- **Secret hygiene:** no operational token/key credential was found in the reviewed memory or S2 driver material. The TLS loopback fixture does contain a tracked RSA private exponent, explicitly marked test-only and paired with a test certificate; its server binds only to 127.0.0.1. It must remain a fixture and must not be reused as a production credential. Evidence: `/home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/server.rs:57-84,247-280` (verified).
- **S3 charter readiness:** the roadmap limits S3 to a client-relay profile, lists concrete QUIC work and loss-recovery acceptance, and explicitly excludes 0-RTT, migration, qlog, and v2 while disclaiming live-network interop. The charter is sufficiently scoped to begin planning/implementation; no S3 implementation was reviewed. The S2 suite defect above must be resolved first so S3 does not inherit an advertised non-standard TLS suite. Evidence: `/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:371-386` (verified).

AGENT: A2 Security Red
VERDICT: BLOCK
FINDINGS:
- [F1] TLS_AES_256_GCM_SHA384 is offered but uses a SHA-256 transcript/key schedule, so it fails against compliant peers selecting 0x1302 — evidence: /home/runner/work/HoloNet/HoloNet/engine/crates/holo-tls/src/client.rs:499-518,934-938,1973-1983 (verified)
- [F2] THREAT-MODEL.md claims SNI masking despite D-0033 cutting it from S2 — evidence: /home/runner/work/HoloNet/HoloNet/docs/THREAT-MODEL.md:53-54; /home/runner/work/HoloNet/HoloNet/harness/memory/DECISIONS.md:466-479 (verified)
- [F3] A truncated request ending at the CR byte causes an out-of-bounds panic in the loopback test-server parser — evidence: /home/runner/work/HoloNet/HoloNet/engine/crates/holo-trojan/src/lib.rs:367-376 (verified)
CONDITIONS:
- [C1] Implement the RFC 8446 SHA-384 schedule and verify 0x1302 with an independent peer, or stop offering 0x1302; do not claim S2 complete while it is advertised unsupported.
- [C2] Amend the threat model to match D-0033, and correct the test-server parser length check if retaining that utility.
- Closes maniesh-NR/HoloNet#8

---

### A3 (Strategy Adversary) — filed verbatim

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

---

### A4 (Process Auditor) — filed verbatim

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

---



---

## Consensus computation (mechanical)

- A1 Reliability Skeptic: PROCEED_WITH_CONDITIONS
- A2 Security Red: BLOCK
- A3 Strategy Adversary: BLOCK
- A4 Process Auditor: BLOCK

Per ADVERSARIAL.md consensus rule: ANY BLOCK ⇒ the transition is HALTED.
**Consensus: NO CONSENSUS TO PROCEED — the S2→S3 transition is NOT
granted.**

## Aggregator notes (recorded, not smoothed)

- A4-F1's premise ("no successfully convened four-role panel; A1–A3
  verdicts missing") reflects A4's stale checkout (a70bee6 — before the
  convening commit 73007d9). The launch that produced these four verdicts
  IS the convened panel; the relaunch requirement (A4-C1) is satisfied by
  this very convening (4/4 filed, prompts archived). The condition stands
  as satisfied-by-this-record; the auditor's underlying demand — archive
  prompts verbatim, disclose limits, record no transition without the
  panel — is exactly what this record does.
- A2/A3/A4 verdict files each end with a "Closes maniesh-NR/HoloNet#N"
  trailer written by the agents (referencing their own issue numbers).
  Treated as filing metadata, not as a condition of any reviewer.
- A1's conditions are BINDING regardless of the BLOCKs (conditions from
  every non-BLOCK verdict are copied into the acceptance criteria below
  and checked at the next gate).

## Decision

NO stage transition. Remediate the addressable findings, then re-run the
blocking reviewers (A2, A3, A4) with remediation commit SHAs as evidence.
Scope analysis: each remediation maps 1:1 to its finding (TLS suite offer
→ A2-F1; THREAT-MODEL + parser → A2-F2/F3; test tidy + throughput/memory
+ S3 charter + R-05 digests → A3-F1..F4; BACKUPS ledger + graph coverage
gate + RESTORE classification → A4-F2/F4/F5), so a full-panel re-run is
not mandated by the rule — the three blocking reviewers re-run once
remediation lands. A1's condition is verified at the re-review too.

## Binding conditions for the re-review (compiled verbatim from the verdicts)

From A1: [C1] Before treating the S2→S3 transition as clean or beginning
S3 implementation, update or explicitly mark historical README test
totals and the holo-ss architecture count, and correct the two ROADMAP
script paths; verify each citation resolves and the counts match the
workspace run.

From A2: [C1] Implement the RFC 8446 SHA-384 schedule and verify 0x1302
with an independent peer, or stop offering 0x1302; do not claim S2
complete while it is advertised unsupported. [C2] Amend the threat model
to match D-0033, and correct the test-server parser length check if
retaining that utility.

From A3: [C1] Before S2 is accepted complete, satisfy the inherited test
tidy at the first holo-crypto refactor or obtain an explicit gate-level
amendment. [C2] Before S2 is accepted complete, add or cite throughput
and memory-bound regressions that exercise the Trojan/TLS relay;
reconcile the standing RSS limit with D-0015. [C3] Before S3 starts,
amend its charter with deterministic loss/recovery and fixture decode
pass criteria, their implementation dependencies/order, and
throughput/memory acceptance for its relay profile. [C4] For durable
R-05 evidence, pin and verify artifact digests (or an equivalent
immutable release identity) and verify the staged binary versions; keep
the version bump, hash update, and full three-OS re-run in one change.

From A4: [C1] Re-launch the four reviewers as separate fresh agents with
single-role prompts in parallel; archive exact prompts and replies and
record launch failures/non-responses, model/orchestrator limits, and
aggregator conflict before computing consensus. (SATISFIED BY THIS
RECORD: mechanism 3 above + the verbatim archive + this disclosure.)
[C2] Reconcile run-13/run-14 push and CI evidence in
harness/memory/BACKUPS.md, quoting the correct record blob SHA-256 and
documenting any failed or missing backup attempt. [C3] Correct the graph
coverage gate so each journal's full identity and required tested_by
links are checked; demonstrate that removing run 14 or its interop edge
causes memory_graph.py check to fail. [C4] Keep absent RESTORE
components explicitly classified as historical/rebuild work until their
source and verification evidence are restored.

chain: 55f3f989dc9b90d90f497ed6f5507150f244685c861c1d781c8c80ce1eb4a3e4
