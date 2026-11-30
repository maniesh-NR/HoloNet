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
