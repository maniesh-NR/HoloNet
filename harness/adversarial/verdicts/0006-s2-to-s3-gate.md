# Record 0006 — the S2→S3 re-review gate (consensus: BLOCK — transition REMAINS HALTED; A4-only re-review next)

Re-review gate convened 2026-11-30 (run-16), reviewing the gate-0005
remediation at commit aaa9f98926510b65134ad3089ac884a7c0e83146
(branch vibe/s2-trojan-driver-102b70, PR #4). Base re-review CI:
run 46356239320 @ aaa9f989 — completed/success, 9/9 jobs (Test ×3 OSes,
Interop oracle ×3 OSes 10/10 each, Cross-compile, MSRV, Harness audit).
Per ADVERSARIAL.md, only the blocking reviewers of gate 0005 (A2/A3/A4)
were re-launched; A1's verdict was PROCEED_WITH_CONDITIONS and its single
condition (A1-C1) was executed in the remediation commit and is covered by
A3/A4 re-review scope.

## Convening mechanism (full launch history, disclosed)

A3 and A4 — single successful launch each:
1. Copilot cloud agents assigned to fresh per-role issues (#15 A3, #16 A4;
   A2 -> #14), one single-role prompt each (verbatim archive:
   0006-reviewer-prompts.md, prompts adapted from gate 0005 as disclosed in
   that archive's preamble — see also the addendum-5 prompt-figures
   correction), base branch vibe/s2-trojan-driver-102b70, deliverable = one
   verdict file on its own draft PR (#18 A3, #17 A4). Both launched and
   both filed (2/2, no non-responses).

A2 — eight launch attempts, all recorded (archive addenda 1–7):
2. Launch 1: issue #14 -> bootstrap then >100 min silence — NON-RESPONSE
   (credit exhaustion mid-session, retrospective).
3. Launches 2–6: fresh issues #21/#22/#23/#24 + one re-assignment — five
   identical session-start failures: "You don't have sufficient GitHub AI
   Credits to start a session" (timestamps in addenda 2–4) despite a
   visible ~42-credit balance; re-assignments spawn nothing.
4. Launch 7: alternate PR-first endpoint (create_pull_request_with_copilot)
   -> HTTP 401 Unauthorized (connector permission gap; different failure
   class, did not test the credit gate).
5. Launch 8: @copilot mention comment on #24 -> silent, nothing spawned.
6. SUCCESSFUL (external-LLM mechanism, D-0038, owner-supplied keys): A2
   conducted as a one-shot, no-execution LLM review via OpenRouter
   free-tier model nvidia/nemotron-3-ultra-550b-a55b. The orchestrator
   assembled a read-only context package: the verbatim prompt-A2 (with
   launch-6's corrected claimed-verification figures) + full verbatim
   sources of holo-tls (client/handshake/record/alert/spki/transcript/lib),
   holo-trojan, holo-ss, THREAT-MODEL.md, DECISIONS.md D-0030..D-0037, and
   the holo-crypto aead/mac_data region + AEAD test region — elisions
   marked inline and restricted to out-of-scope regions; package manifest
   in 0006-reviewer-prompts.md addendum 8. Two passes: pass 1 was REJECTED
   by the aggregator because its line-number citations did not resolve
   (one cited file did not exist); pass 2 re-issued the deliverable with
   binding verbatim-quote evidence rules. The verdict below is pass 2's
   raw reply, transcribed verbatim; the aggregator then mechanically
   verified every claim (all 12 findings resolve in-tree — symbols,
   constants, error variants, message strings, and named tests at e.g.
   client.rs:1304, handshake.rs:805/809/1180, record.rs:81-89/380/415,
   holo-crypto lib.rs:987-996/328, holo-ss lib.rs:731/1684, trojan
   lib.rs:142/180/196/328/156-157).

Independence disclosure (per ADVERSARIAL.md Independence limits, and
satisfying A4-C2): single orchestrator/aggregator = the author of the work
under review (conflict of interest disclosed, not designable away); A1–A4
prompts share one skeleton authored by that same orchestrator; model
families are MIXED this gate — A3/A4 ran on Copilot cloud agents, A2 on a
nemotron-550B model via OpenRouter (different vendor, both invoked through
the same orchestrator); A2 had NO command execution (static code review of
the orchestrator-assembled package only, disclosed in its DISSENT/NOTES);
reviewers were instructed not to read each other's branches/verdicts, but
GitHub branch visibility is technically available to collaborators — the
mitigation is instructional only, so "role-separated blind review" is a
process claim, NOT epistemic independence. Aggregation began only after
the third and last verdict was in hand (A3/A4 filed via PRs #18/#17
2026-11-30 morning UTC; A2 filed after launch 8, 2026-11-30 ~10:00Z).

## Verdicts (verbatim — transcribed from PR #18 (A3), PR #17 (A4), and the
A2 external-LLM raw reply; content unchanged)

---

### A2 (Security Red) — filed verbatim (external-LLM mechanism, D-0038)

**Evidence Report**

**F1: SPKI pinning is fail-closed in all S2 code paths**  
- `engine/crates/holo-tls/src/client.rs`: `ClientConfig` requires `pinned_spki_sha256: [u8; 32]` and `hostname: String`; `Hs::run()` calls `spki::verify_spki_pin(der, &self.cfg.pinned_spki_sha256).map_err(ClientError::PinCheckFailed)?` — any mismatch aborts with `ClientError::PinCheckFailed` mapping to `AlertDescription::BadCertificate`.  
- `engine/crates/holo-trojan/src/lib.rs`: `TrojanDialer::new` requires `pin: [u8; 32]`; `probe()` and `connect_target()` both construct `ClientConfig::new(self.pin, &self.sni)` — missing or wrong pin fails the TLS handshake before any application data flows.  
- `engine/crates/holo-tls/src/spki.rs`: `verify_spki_pin` uses `ct_eq` for constant-time comparison; parse failures yield distinct `spki: der:` errors, pin mismatch yields `spki: pin: sha256 mismatch`.

**F2: Downgrade protection implements both RFC 8446 §4.1.3 paths with distinct errors**  
- `engine/crates/holo-tls/src/handshake.rs`: `downgrade_error` checks `random[24..32]` against `DOWNGRD_SENTINEL_TLS12` and `DOWNGRD_SENTINEL_TLS11`; `ServerHello::validate` returns `Error::DowngradeSentinel` when sentinel present, `Error::DowngradeNoTls13` when `supported_versions` absent — both map to `AlertDescription::IllegalParameter` but with distinct error strings (`"DOWNGRD"` vs `"did not negotiate TLS 1.3"`).  
- `engine/crates/holo-tls/src/client.rs` test `e2e_downgrade_tls12_rejected` verifies both paths abort with distinct messages.

**F3: Record layer bounds enforced per RFC 8446 §5.1/§5.2/§5.4**  
- `engine/crates/holo-tls/src/record.rs`: `MAX_PLAINTEXT_FRAGMENT = 1<<14`, `MAX_CIPHERTEXT = (1<<14)+256`, `MAX_INNER_PLAINTEXT = (1<<14)+1`; `TlsPlaintext::new`/`decode`, `decode_ciphertext_header`, `encode_inner_plaintext`/`decode_inner_plaintext` all enforce bounds and return `RecordFragmentTooLong`/`InnerPlaintextTooLong` mapping to `RecordOverflow`/`UnexpectedMessage`.  
- `HandshakeAssembler` enforces §5.1 interleaving prohibition (`HandshakeInterleaved`) and zero-length fragment rejection (`HandshakeZeroLengthFragment`).

**F4: mac_data pad16 fix correct for all length classes**  
- `engine/crates/holo-crypto/src/lib.rs`: `mac_data` uses `(16 - aad.len() % 16) % 16` and `(16 - ct.len() % 16) % 16` — yields 0 padding when length is multiple of 16 (including empty), matching RFC 8439 §2.8.  
- Test `aead_chacha20poly1305_empty_and_aligned_aad` verifies empty AAD and 16-byte AAD produce correct tags and identical ciphertext (same keystream), distinct tags (AAD length block domain separation).

**F5: holo-trojan auth comparison is constant-time**  
- `engine/crates/holo-trojan/src/lib.rs` (testserver): `if !ct_eq(hash.as_bytes(), expect.as_bytes()) { return; }` — `ct_eq` from `holo-crypto` compares full 56-byte hex strings in constant time.  
- `engine/crates/holo-crypto/src/lib.rs`: `ct_eq` returns early only on length mismatch (public), then XOR-accumulates all bytes.

**F6: parse_request bounds checking fixed (A2-C2 remediation verified)**  
- `engine/crates/holo-trojan/src/lib.rs`: `parse_request` guards `rest.len() < 2` before `rest[1]` for ATYP 0x03; checks `rest.len() < consumed + 4` for port+CRLF; returns `None` for all truncated prefixes.  
- Test `parse_request_truncated_inputs_return_none_never_panic` iterates every strict prefix of a valid request and asserts `None`; also tests bare ATYP 0x03 and unknown ATYP.

**F7: Lazy read-half init protected by timeouts**  
- `engine/crates/holo-ss/src/lib.rs`: `ClientConn::connect_with_entropy` sets `stream.set_read_timeout(Some(Duration::from_secs(10)))`. `ClientConn::read` and `ClientReadHalf::read` call `init_read()` which blocks on `Framing::read_exact(&mut self.sock, SALT_LEN)` — bounded by the 10s read timeout.  
- Server side: `ServerConn::accept` sets `auth_read_deadline` (10s default) on socket before reading client salt and first chunk; cleared after auth. Test `silent_after_valid_length_times_out` verifies both silent-after-valid-prefix and send-nothing scenarios terminate without upstream dial.

**F8: Key/nonce separation across split_rw halves correct**  
- `engine/crates/holo-tls/src/client.rs`: `split_rw` gives read half `rkeys` (server→client traffic keys, `seq=0`) and write half `wkeys` (client→server traffic keys, `seq=0`) — derived from independent `c_ap`/`s_ap` application secrets per TLS 1.3 §7.2.  
- `engine/crates/holo-ss/src/lib.rs`: `split_rw` gives read half `read: Direction` (server salt, independent nonce counter) and write half `write: Direction` (client salt, independent nonce counter) — each `Direction::new` creates fresh `Nonce::zero_for(method)`.

**F9: Secret hygiene — no tokens/keys in tracked files**  
- `docs/THREAT-MODEL.md` §A: `ipc-token` and `profiles.json` written 0600 (unix); GitHub token in `backup.sh` push URL documented as accepted tradeoff.  
- `engine/crates/holo-util/src/rand.rs` (not shown but referenced): `os_fill` is sole security entropy source; `splitmix64` behind `rand::nosec` allowlist (D-0024).  
- No logging of secrets observed in provided code.

**F10: THREAT-MODEL.md consistent with shipped S2**  
- §B amended at gate-0005 re-review (A2-C2) to match D-0033: "SNI masking CUT … the client pins the SPKI of the specific server it reaches, so a masked/borrowed SNI would certify an identity the client did NOT actually reach".  
- `engine/crates/holo-tls/src/client.rs` `build_client_hello_flight` sends `server_name` only for DNS hostnames (not IP literals) — standard TLS behavior, not SNI masking.  
- §G entropy decision D-0008 reflected: `OsEntropy`/`os_fill` fail-closed, Windows `RtlGenRandom` via contained FFI, `splitmix64` only for non-security uses.

**F11: UDP honestly refused in both drivers**  
- `engine/crates/holo-trojan/src/lib.rs`: `TrojanDialer::dial` returns `ErrorKind::Unsupported` with `"trojan: UDP relay is a milestone (docs/RESTORE.md v0.4)"`.  
- `engine/crates/holo-ss/src/lib.rs`: `SsDialer::dial` returns same error kind and message.

**F12: AeadAlg excludes TLS_AES_256_GCM_SHA384 (0x1302) fail-closed**  
- `engine/crates/holo-tls/src/client.rs`: `AeadAlg::from_suite` matches only `0x1301` and `0x1303`; `0x1302` falls to `Err(ClientError::UnsupportedCipherSuite(s))`. Offered list in `Hs::new` and `ClientHelloParams` is `[0x1301, 0x1303]`. Test `e2e_server_selecting_unoffered_suite_aborts` verifies server selecting 0x1302 aborts both sides.

---

**Verdict Block**

AGENT: A2 Security Red  
VERDICT: PROCEED  
FINDINGS:
- [F1] SPKI pinning is fail-closed in all S2 code paths — evidence: `engine/crates/holo-tls/src/client.rs` `Hs::run()` calls `spki::verify_spki_pin` with mandatory config pin; `engine/crates/holo-trojan/src/lib.rs` `TrojanDialer` requires pin for probe and dial; `engine/crates/holo-tls/src/spki.rs` `verify_spki_pin` uses `ct_eq` (verified)
- [F2] Downgrade protection implements both RFC 8446 §4.1.3 paths with distinct errors — evidence: `engine/crates/holo-tls/src/handshake.rs` `downgrade_error` and `ServerHello::validate` return `DowngradeSentinel`/`DowngradeNoTls13`; test `e2e_downgrade_tls12_rejected` asserts distinct messages (verified)
- [F3] Record layer bounds enforced per RFC 8446 §5.1/§5.2/§5.4 — evidence: `engine/crates/holo-tls/src/record.rs` constants and validation in `TlsPlaintext`/`decode_ciphertext_header`/`encode_inner_plaintext`/`HandshakeAssembler` (verified)
- [F4] mac_data pad16 fix correct for all length classes — evidence: `engine/crates/holo-crypto/src/lib.rs` `mac_data` uses `(16 - len % 16) % 16`; test `aead_chacha20poly1305_empty_and_aligned_aad` verifies empty and 16-byte AAD (verified)
- [F5] holo-trojan auth comparison is constant-time — evidence: `engine/crates/holo-trojan/src/lib.rs` testserver uses `ct_eq(hash.as_bytes(), expect.as_bytes())`; `engine/crates/holo-crypto/src/lib.rs` `ct_eq` constant-time (verified)
- [F6] parse_request bounds checking fixed (A2-C2 remediation verified) — evidence: `engine/crates/holo-trojan/src/lib.rs` guards `rest.len() < 2` and `rest.len() < consumed + 4`; test `parse_request_truncated_inputs_return_none_never_panic` (verified)
- [F7] Lazy read-half init protected by timeouts — evidence: `engine/crates/holo-ss/src/lib.rs` client sets 10s read timeout; server `auth_read_deadline` 10s; test `silent_after_valid_length_times_out` (verified)
- [F8] Key/nonce separation across split_rw halves correct — evidence: `engine/crates/holo-tls/src/client.rs` `split_rw` gives independent `rkeys`/`wkeys` from `c_ap`/`s_ap`; `engine/crates/holo-ss/src/lib.rs` `split_rw` gives independent `Direction` with separate salts/nonces (verified)
- [F9] Secret hygiene — no tokens/keys in tracked files — evidence: `docs/THREAT-MODEL.md` §A documents 0600 files and backup.sh tradeoff; entropy from `os_fill` only (verified)
- [F10] THREAT-MODEL.md consistent with shipped S2 — evidence: §B amended to match D-0033 (SNI masking cut); client sends SNI only for DNS names; §G entropy matches implementation (verified)
- [F11] UDP honestly refused in both drivers — evidence: `engine/crates/holo-trojan/src/lib.rs` and `engine/crates/holo-ss/src/lib.rs` return `ErrorKind::Unsupported` with milestone message (verified)
- [F12] AeadAlg excludes TLS_AES_256_GCM_SHA384 (0x1302) fail-closed — evidence: `engine/crates/holo-tls/src/client.rs` `AeadAlg::from_suite` catch-all returns `UnsupportedCipherSuite`; offered suites `[0x1301, 0x1303]`; test `e2e_server_selecting_unoffered_suite_aborts` (verified)

CONDITIONS: (none — PROCEED)

DISSENT/NOTES: Review conducted without command execution (read-only verification per harness rules). All findings based on verbatim source code provided. The mac_data fix is mathematically correct for all lengths but test coverage only exercises empty and 16-byte AAD; additional length-class tests would strengthen confidence but do not indicate a defect. The lazy read-half init relies on 10s timeouts on both client and server — acceptable for S2 but should be revisited if S3 introduces longer-lived connections without application-layer keepalives.

---

### A3 (Strategy Adversary) — filed verbatim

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

---

### A4 (Process Auditor) — filed verbatim

# Gate 0006 — A4 Process Auditor evidence report

## Scope and method

Read-only review of the checked-out remediation tree at `aaa9f98926510b65134ad3089ac884a7c0e83146`, limited to the requested ledger, gate records, graph/checker, restore runbook, S3 charter, and CI evidence. I did not read individual reviewers’ verdict files or inspect another reviewer’s branch. The repository protocol defines A4 as Process Auditor ([`/home/runner/work/HoloNet/HoloNet/harness/ADVERSARIAL.md:9-16`](../../ADVERSARIAL.md)).

## Evidence and findings

### 1. Run-13/run-14 ledger entries are corroborated; run-15 is not yet a closed verification record

- The run-13 ledger entry says delivery was by PR #4 commits, not a `backup.sh` push, and cites CI run `46340313487` at `ab6c266` ([`/home/runner/work/HoloNet/HoloNet/harness/memory/BACKUPS.md:54`](../../memory/BACKUPS.md)). GitHub Actions confirms run 63 completed successfully on the exact SHA, with all six jobs green: [run 46340313487](https://github.com/maniesh-NR/HoloNet/actions/runs/46340313487).
- The run-14 entry cites runs `46344515000` at `9cfd50c` and `46345305290` at `70f76fd`, and the 0005 record blob hash ([`/home/runner/work/HoloNet/HoloNet/harness/memory/BACKUPS.md:55`](../../memory/BACKUPS.md)). Both are real completed-success Actions runs on the stated SHAs, with nine successful jobs apiece: [run 46344515000](https://github.com/maniesh-NR/HoloNet/actions/runs/46344515000) and [run 46345305290](https://github.com/maniesh-NR/HoloNet/actions/runs/46345305290). The 0005 blob hash in the entry matches the committed-file SHA-256.
- There is a concrete prior failure in the subsequent gate-0005 record run: [run 46353593800](https://github.com/maniesh-NR/HoloNet/actions/runs/46353593800) failed its Harness audit because `GATE-0005` was absent from the graph. The current graph/checker now contains that node, and the local check passes. This is a genuine fix, not evidence that the earlier run was green.
- The run-15 line claims all conditions executed, but is timestamped `2026-11-30T05:20:00Z`, later than the review snapshot and later than the remediation commit’s recorded `04:54:55Z` time ([`/home/runner/work/HoloNet/HoloNet/harness/memory/BACKUPS.md:56`](../../memory/BACKUPS.md); commit [`aaa9f989`](https://github.com/maniesh-NR/HoloNet/commit/aaa9f98926510b65134ad3089ac884a7c0e83146)). Its CI run `46356239320` targets that SHA but was still `in_progress` when checked: [run 46356239320](https://github.com/maniesh-NR/HoloNet/actions/runs/46356239320). The ledger’s timestamp and the run-15 CI status therefore do not support treating the remediation as a completed, CI-verified backup at this review point.
- `docs/RESTORE.md` correctly distinguishes present from absent/historical components and explicitly labels the old holo-tls 0x1302/SNI descriptions historical ([`/home/runner/work/HoloNet/HoloNet/docs/RESTORE.md:46-80`](../../../docs/RESTORE.md)). However, its “PRESENT — in-tree, CI-verified” labels ([`/home/runner/work/HoloNet/HoloNet/docs/RESTORE.md:53-62`](../../../docs/RESTORE.md)) should not be read as verification of the modified run-15 tree while its CI remains in progress.

### 2. Record chain and sequence are intact through 0005

Computed SHA-256 values from the committed record blobs (`git show HEAD:<path> | sha256sum`) and compared them with each subsequent record’s final `chain:` line:

| Record | Committed blob SHA-256 | Next record’s chain |
|---|---|---|
| 0001 | `5bbc465cff655a2d900c8f10fdd98602c67273311cc514429a30e67c3a0ab4f4` | 0002 matches |
| 0002 | `72d8858d012b4a2d8477fd96af33c7aabcf0e7dda0d659ebd138c37ace3c05c5` | 0003 matches |
| 0003 | `2ad6fe71c58a8e6c39001966eab1d3c80a43e62b250601c52f2bfacd7155f08f` | 0004 matches |
| 0004 | `55f3f989dc9b90d90f497ed6f5507150f244685c861c1d781c8c80ce1eb4a3e4` | 0005 matches |
| 0005 | `9450950deb678364dd29c213c0907018f169ce3168ff723c01a1c85eea880293` | 0006 must match |

Record 0001 has `chain: genesis`. The verdicts directory contains numbered records 0001–0005; 0002 is a progress review and 0003 a cross-validation review, consistent with the sequence-number rule rather than gate-numbering ([`/home/runner/work/HoloNet/HoloNet/harness/WORKFLOW.md:50-62`](../../WORKFLOW.md)). Thus 0006 is the correct next sequence number. This verifies consistency, not resistance to an authorized actor rewriting the whole chain; the protocol itself acknowledges that limit ([`/home/runner/work/HoloNet/HoloNet/harness/ADVERSARIAL.md:75-87`](../../ADVERSARIAL.md)).

### 3. Graph coverage has real journal and test-edge checks, with bounded scope

- `python3 harness/memory/graph/memory_graph.py check` passes: 183 nodes, 160 edges, no structural errors, and coverage complete. `python3 harness/memory/graph/memory_rag.py smoke` passes with 513 chunks.
- `memory_graph.py` checks decision IDs, roadmap stage IDs, gate-record nodes, and exactly one session-node reference to each full journal path ([`/home/runner/work/HoloNet/HoloNet/harness/memory/graph/memory_graph.py:58-107`](../../memory/graph/memory_graph.py)). Run-13, run-14, and run-15 have distinct session nodes and full journal-path refs in `graph.json` ([`/home/runner/work/HoloNet/HoloNet/harness/memory/graph/graph.json:1822-1830`](../../memory/graph/graph.json), [`:1864-1878`](../../memory/graph/graph.json)).
- The checker also requires each modeled `T-*` node to be the destination of at least one `tested_by` edge ([`memory_graph.py:108-116`](../../memory/graph/memory_graph.py)); `holo-ss -> T-ss-interop-oracle` is present ([`graph.json:1833-1841`](../../memory/graph/graph.json)). In-memory negative checks, leaving files untouched, confirmed removing the run-14 node causes a missing-journal-coverage failure and removing the interop `tested_by` edge causes a missing-test-edge failure.
- Scope limitation: this is coverage of curated graph nodes, not a proof that every source test or every journal assertion is represented accurately. The checker verifies a modeled test has some `tested_by` edge; it does not independently execute tests or prove that the linked test exercises the claimed behavior.

### 4. Convening is procedurally blind, not independently verifiable or epistemically independent

The protocol requires parallel role-separated reviewers, no access to one another’s output before filing, filing before aggregation, and verbatim dissent ([`/home/runner/work/HoloNet/HoloNet/harness/ADVERSARIAL.md:18-25`](../../ADVERSARIAL.md)). It already discloses correlated model/training blind spots, the aggregator-author conflict, and self-attested transcription unless raw replies are archived ([`ADVERSARIAL.md:27-43`](../../ADVERSARIAL.md)). These are material limits, not guarantees of independent judgment.

For this re-review, I cannot verify the other reviewers’ launches, exact prompts, filing timestamps, model identity, or whether aggregation began only after all verdicts were filed without violating the blind-review restriction. The checked-out tree contains no 0006 launch manifest or prompt archive yet. GitHub branch/PR visibility is also not a technical isolation boundary: collaborators may be able to inspect other branches even when reviewers are instructed not to. A record should therefore describe “role-separated blind review” as a process claim, not claim epistemic independence; identify the single orchestrator/aggregator and conflict; disclose model family and shared prompt structure where known; archive exact prompts and raw replies; and record issue/branch identifiers, base SHA, launch and filing order/times, failed launches/non-responses, and the point aggregation started.

### 5. S3 has a sound shape, but acceptance values remain movable

The revised S3 charter establishes deterministic scripted loss/reordering, byte-exact reference fixtures, dependency order, and throughput/RSS regressions ([`/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:401-431`](../../memory/ROADMAP.md)). It still defers the stream volume and retransmission ceiling to tests “when written” and the throughput floor to implementation-time calibration. Until those values are fixed before implementation, a later implementation can choose its own acceptance bar. The charter is directionally strong but not yet fully fixed as a gateable contract.

## Verdict

AGENT: A4 Process Auditor
VERDICT: BLOCK
FINDINGS:
- [F1] The run-15 ledger entry is future-dated relative to its remediation commit/review snapshot, and the Actions run for that SHA remains in progress; current-tree CI verification is not established — evidence: `/home/runner/work/HoloNet/HoloNet/harness/memory/BACKUPS.md:56`, commit `aaa9f989` (verified), [Actions run 46356239320](https://github.com/maniesh-NR/HoloNet/actions/runs/46356239320) (verified).
- [F2] Blind parallel launch and pre-aggregation filing cannot be independently established from available 0006 evidence, while correlated training, branch visibility, and aggregator transcription remain explicit procedural limits — evidence: `/home/runner/work/HoloNet/HoloNet/harness/ADVERSARIAL.md:18-43` (verified); 0006 launch artifacts unavailable in the reviewed tree (verified).
- [F3] S3 acceptance still defers quantitative workload/retransmission and throughput thresholds until implementation/tests, leaving the bar adjustable after start — evidence: `/home/runner/work/HoloNet/HoloNet/harness/memory/ROADMAP.md:404-431` (verified).
CONDITIONS:
- [C1] Correct/reconcile the run-15 timestamp and append the exact completed CI run(s), status, and tested SHA before claiming remediation CI verification; scope RESTORE.md’s “CI-verified” labels to the verified SHA or update them only after the current tree passes.
- [C2] In record 0006, disclose the actual launch evidence and limits: single orchestrator/aggregator, model family and common prompt design where known, exact prompt and raw-reply archives, base SHA, launch/filing order and timestamps, failures/non-responses, branch-visibility limitation, and confirmation that aggregation followed all filings. Do not characterize the consensus as epistemically independent.
- [C3] Fix the S3 test workload, deterministic loss pattern, retransmission ceiling, and throughput acceptance floor in the charter before S3 implementation begins.
DISSENT/NOTES: The run-13/run-14 CI references and the 0001–0005 hash chain check out. The current graph checker and negative coverage cases also pass. Those positives do not cure the unresolved run-15 ledger/CI mismatch or establish the new panel’s independence and S3’s final acceptance bar.

---

## Consensus computation

- A2: PROCEED
- A3: PROCEED_WITH_CONDITIONS
- A4: BLOCK

Gate rule (ADVERSARIAL.md): the gate passes only on an all-non-BLOCK
consensus. A4's BLOCK is present, so the S2→S3 transition REMAINS HALTED
by this record. No verdict was treated as non-BLOCK by absence: A2's
verdict was obtained (verbatim above) before aggregation began.

## Binding conditions compiled from record 0006, with satisfaction status

From A3 (PROCEED_WITH_CONDITIONS):
- [A3-C1] Before S3 starts, run 46356239320 @ aaa9f989 must complete
  successfully on all nine jobs and its per-OS results be cited in the
  gate record. — SATISFIED BY THIS RECORD: the run is completed/success,
  9/9 jobs (Test ubuntu/macos/windows; Interop oracle ubuntu/macos/windows
  10/10 each; Cross-compile; MSRV 1.77.2; Harness audit), verified via the
  Actions API at aggregation time.
- [A3-C2] Pin a non-vacuous deterministic loss/reorder profile, payload
  size, retransmission ceiling, and throughput/memory volumes + floor in
  the first S3 test plan/tests before S3 implementation is treated as
  acceptance-ready; record the calibrated throughput baseline; retain the
  D-0015 8 MB RSS ceiling. — SATISFIED in commit b724183 (ROADMAP §S3
  amendment): seed-42 LCG, 10% drop + 5% pairwise reorder per 200-packet
  window, 100 KB workload, retransmissions ≤ 3× ideal
  (ceil(workload/packet-payload)), 8 MB loopback throughput at a 0.1 MB/s
  debug floor, 64 MB RSS at the D-0015 8 MB ceiling; relaxing any number
  later requires a recorded decision.

From A4 (BLOCK):
- [A4-C1] Reconcile the run-15 ledger timestamp and cite the exact
  completed CI run(s) + tested SHA before claiming remediation CI
  verification; scope RESTORE.md "CI-verified" labels to a verified SHA.
  — SATISFIED in commit b724183 (BACKUPS.md append-only correction line
  for the run-15 timestamp + completed-run reconciliation; RESTORE labels
  scoped to SHA aaa9f989 / run 46356239320).
- [A4-C2] In record 0006, disclose the actual launch evidence and limits
  (single orchestrator/aggregator, model families, prompt design, prompt
  and raw-reply archives, base SHA, launch/filing order and timestamps,
  failures/non-responses, branch-visibility limitation, aggregation after
  all filings; no claim of epistemic independence). — SATISFIED BY THIS
  RECORD (Convening mechanism + Independence disclosure above; exact
  prompts archived in 0006-reviewer-prompts.md incl. addenda 1–8; A2's
  raw reply is the verbatim transcription above; A3/A4 raw replies are
  their filed PR bodies #18/#17).
- [A4-C3] Fix the S3 test workload, deterministic loss pattern,
  retransmission ceiling, and throughput acceptance floor in the charter
  before S3 implementation begins. — SATISFIED in commit b724183 (same
  amendment as A3-C2).

From A2 (PROCEED): none.

## Decision and next step

The halt stands (A4 BLOCK at gate 0006), but every BLOCK ground A4 filed
is now remediated and evidenced above. Per ADVERSARIAL.md (re-run only the
blocking reviewers, citing the remediation commits), the next step is
gate 0007: an A4-ONLY re-review with base = this record's commit, citing
b724183 (A4-C1, A3-C2/A4-C3) and this record's own commit (A4-C2, A3-C1).
If that re-review returns non-BLOCK, the all-non-BLOCK consensus for the
S2→S3 transition is complete and S3 stage authority is restored. A2 and
A3 are NOT re-launched for 0007: their 0006 verdicts are non-BLOCK and
their conditions are satisfied above.

chain: 9450950deb678364dd29c213c0907018f169ce3168ff723c01a1c85eea880293
