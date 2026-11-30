# Gate 0005 (S2 -> S3) — pre-gate dossier

**Status: NOT a gate record.** Prepared 2026-11-30 by the claude.ai session that
authored the S2 driver work (D-0038..D-0040). It is the evidence package and
question list for the four-reviewer panel defined in `harness/ADVERSARIAL.md`.
The author is NOT independent of the work under review; this dossier therefore
states claims with pointers and flags its own weak spots instead of grading
them. Per D-0036 item 3 / the stage-gate rule, **no S3 (holo-quic)
implementation may start until gate 0005 has a recorded verdict.** None has.

How to convene: `0005-reviewer-prompts-DRAFT.md` holds the four prompts (A1 Reliability
Skeptic, A2 Security Red, A3 Strategy Adversary, A4 Process Auditor). Launch each as a
fresh, blind reviewer (z.ai subagents per the run-10 pattern, or four fresh chats), archive
the prompts verbatim as `verdicts/0005-reviewer-prompts.md` BEFORE reading any verdict,
transcribe verdicts unsmoothed, then aggregate per ADVERSARIAL.md. Fill the `<<...>>`
placeholders in the prompts first (HEAD, CI run id, ledger).

## 1. Evidence state (as of this dossier)

| Item | Value |
|---|---|
| `origin/main` | still the run-12 closure (CI-verified ledger 194 / 193 / 193 @ da7aa42) |
| PR #2 `r05-interop-openssl` | D-0038 (TLS vs OpenSSL) + D-0039 (holo-ss vs shadowsocks-rust/sing-box; Poly1305 padding fix). CI all green, run 46271478640, head af3cb63 |
| PR #3 `s2-trojan-driver` (stacked on #2) | D-0040 Trojan driver. CI all green, run 46323952386, head 3f44b2c |
| Local ledger @ 3f44b2c | workspace 217 passed / 0 failed / 28 ignored (rustc 1.80.1 via apt, lock v3); doctests not runnable in the authoring sandbox (no `rustdoc`) |
| Expected CI per-OS ledger | 217 Linux / 216 macOS / 216 Windows — **NOT read from CI logs** (log host unreachable from the authoring sandbox); only job conclusions are verified |
| Interop suites (all `#[ignore]`, Linux CI steps) | OpenSSL 7, shadowsocks-rust 8, sing-box-SS 8, sing-box-Trojan 3 = 26 |
| Nothing merged | Neither PR is on `main`; the gate should decide against the PR head, and the closure must merge #2 then #3 |

## 2. S2 charter acceptance — claim -> evidence -> status

Charter source: `harness/memory/ROADMAP.md` "## S2".

| Charter item | Evidence (path / test) | Status / caveat |
|---|---|---|
| Full handshake + app data over loopback | `holo-tls/src/client.rs` `e2e_full_handshake_and_echo_loopback`; split variant `split_halves_echo_concurrently_and_close_cleanly` | met |
| Transcript-hash mismatch rejected | `e2e_transcript_mismatch_rejected`, `e2e_wrong_signature_blob_rejected` | met |
| Pin mismatch rejected | `e2e_pin_mismatch_rejected`; real peers: `interop_wrong_pin_rejected_by_client` (OpenSSL), `trojan_dialer_rejects_wrong_pin_against_real_server` (sing-box) | met |
| Downgrade rejected | `e2e_downgrade_tls12_rejected` | met (loopback only; no real-peer downgrade test) |
| Hostname match | `e2e_hostname_mismatch_rejected`; `interop_wrong_hostname_rejected_by_client` | met — see Q-A3-2 (SAN parsing vs "no X.509 parser") |
| HRR cookie | `e2e_hrr_second_client_hello_with_new_key_share` | met on loopback only; **no real-peer HRR test** (OpenSSL with a restricted `-groups` would force one) |
| RSA CertificateVerify PKCS#1 v1.5 + PSS | `e2e_server_pkcs1_certificateverify_accepted`; PSS used by every real-peer test (OpenSSL, Go) | met |
| Suites 0x1301 / 0x1302 / 0x1303 | client offers **0x1301 + 0x1303 only** (D-0038) | **DEVIATION from charter**: 0x1302 needs SHA-384, absent from holo-crypto; recorded in ROADMAP "Interop amendment", ratification by the gate requested |
| In-crate loopback server, self-made cert | `holo-tls/src/server.rs`; `loopback_cert_der()` now `pub` (public cert only, D-0040) | met |
| ~18 tests | holo-tls lib: 71 tests | exceeded |
| Driver wired into `session.connect`, named e2e tests (binding condition 1) | `holo-engine/tests/integration.rs`: `full_chain_ipc_socks_trojan_upstream`, `trojan_connect_with_wrong_pin_fails_honestly_and_leaks_no_credential`, `trojan_profile_without_pin_is_refused_with_a_clear_message`; real peer: `holo-trojan/tests/interop_singbox.rs` | met (D-0040); limits: TCP only, KeyUpdate unsupported |
| No X.509 parser | `holo-tls/src/spki.rs` | **needs reviewer ruling** — see Q-A3-2 |
| SNI masking | CUT at D-0033 | resolved |

## 3. Honest disclosures the panel must weigh

1. **A cryptographic interoperability defect lived through gate 0004 and two releases.**
   `holo-crypto::mac_data` padded 16 bytes at len % 16 == 0: every ChaCha20/XChaCha20-
   Poly1305 tag was wrong against any non-HoloNet peer (all Shadowsocks chunks; ~1/16 TLS
   0x1303 records). Present since v0.3.0 -> **released v0.3.0 and v0.3.1 are affected**
   (HoloNet<->HoloNet and aes-256-gcm unaffected; not a confidentiality/forgery break).
   Found only when holo-ss met real peers (D-0039). The S1 gate's crypto review relied on
   RFC/draft vectors whose AAD length (12 B) is unaligned. This is direct evidence for A1/A2/A4
   about what the panel's evidence standard can and cannot see. Owner decision pending: v0.3.2.
2. **Charter deviation**: 0x1302 not offered (D-0038). A server preferring it produced
   `gcm: tag mismatch` before the change.
3. **Pre-existing S2 acceptance was loopback-only** and still passed while a real server
   would have aborted the connection (NewSessionTicket, D-0038). The S2 charter text
   ("loopback") was met while the product was non-interoperable.
4. **Trust-on-first-use pin**: the sing-box tarball digest in CI is TOFU (no publisher digest);
   shadowsocks-rust's matches its publisher's `.sha256`.
5. **Single-model-family authorship** of D-0038..D-0040 and of this dossier (same disclosed
   limit as every prior gate).
6. **Governance path**: D-0038..D-0040 were produced by owner-directed claude.ai sessions while
   the z.ai cron was paused, outside the daily-session workflow; records follow the harness
   formats but were not produced by the lead/aggregator process. Numbering (D-0038..0040,
   `SES-2026-11-28`, `-29`, `-29b`) was claimed while the cron was paused — verify no collision
   if the cron wrote anything in parallel (A4).
7. **Process disclosure**: a fine-grained PAT was pasted into a chat to push the PRs. It was
   used only transiently (never persisted in git config), the sandbox copy was deleted, and
   the owner was asked to revoke it; revocation is NOT verified by the author.
8. **Open inside S2**: TLS KeyUpdate receive (RFC 8446 §4.6.3 says receivers MUST honour it —
   currently an explicit abort; a long-lived tunnel through a peer that rotates keys dies),
   Trojan UDP ASSOCIATE (explicit `Unsupported`), no real-peer HRR test.

## 4. Carried conditions to re-check at this gate

From gate 0004 (`verdicts/0004-S2-gate.md`) and ROADMAP "Binding conditions carried from gate 0001":
condition 1 (driver) is addressed by D-0040; the owner-gated residuals listed in 0004-A3-C7
(D-0014 ratification, CVE backfill, PAT rotation) and the S1-tagged research-backlog
dispositions (R-05 / R-07 / ...) are NOT re-verified by the author — R-05 is now delivered in
part (TLS slice D-0038, holo-ss D-0039; the trojan driver's sing-box check is D-0040).

## 5. S3 startability — questions seeded for A3 (and A1/A2)

Charter: ROADMAP "## S3 — holo-quic" (client-relay profile only; no 0-RTT/migration/qlog/v2;
~25 tests; "interop-observable framing only (loopback) — no live-network interop claim").

- **Q-A3-1 Missing RFC.** The S3 acceptance includes "loss recovery over a lossy simulated
  link" but the stage cites RFC 9000/9001/9221 only. Loss detection and congestion control are
  RFC 9002. Is the charter startable without naming it? ("reusing holo-net's CUBIC" — is that
  CUBIC the RFC 9438/9002-shaped controller or a TCP-shaped one? Author's check: `holo-net/src` `Cubic`
  cites Ha/Rhee/Xu (2008), not an RFC, and was written for the TCP-side shaper — QUIC loss
  recovery (RFC 9002 PTO, persistent congestion, pacing) is a different state machine.)
- **Q-A3-2 Interop clause vs this stage's evidence.** The S3 text forbids a live-peer claim.
  D-0038/D-0039 showed that loopback-only evidence missed three real defects (see §3). Should S3
  be re-chartered to REQUIRE a real-peer test? Candidate oracles already pinned in CI: sing-box
  (Hysteria2 / TUIC are QUIC-based; the S4 importers already parse `hy2://`). Which QUIC-based
  protocol is "the v1.0 QUIC protocol" the descope rule is supposed to name?
- **Q-A3-3 holo-tls is not reusable as-is.** QUIC carries TLS handshake messages in CRYPTO
  frames with no record layer and needs the traffic secrets exported, plus the
  `quic_transport_parameters` and ALPN extensions. `holo-tls` today is TCP/record-bound
  (`ClientConn` owns the socket). What refactor does S3 depend on, is it chartered, and does it
  perturb the S2 acceptance just certified?
- **Q-A3-4 Crypto dependencies.** QUIC Initial packets need AES-128-GCM keyed from the version
  salt via HKDF-Expand-Label ("quic key/iv/hp"), AES-ECB single-block header protection and
  ChaCha20 header protection. Which exist, at what visibility — `aes` is `pub(crate)` today
  (tightened by D-0030/A2-C2), so an S3 crate cannot call AES-ECB header protection without a
  deliberately designed, audited export (the CFB audit, D-0030/D-0037, is the precedent) — and
  with which independent vectors (lesson D-0039: boundary lengths)? `tls13::hkdf_expand_label`
  is already public.
- **Q-A3-5 Scope realism.** ~25 tests / a bounded LOC budget versus the Green-R2 note (real stacks
  3.7k-10.3k LOC with logic bugs). Does the descope tripwire (ROADMAP "Descope rule") fire?
- **Q-A3-6 Measurability.** "100 KB loopback echo" and "lossy simulated link": what loss model,
  what pass criterion, what bound on retransmissions?
- **Q-A2-1** QUIC-specific threat items to put in THREAT-MODEL before code: amplification limit
  (3x before address validation), version negotiation / Retry handling in a client, stateless-reset
  token handling, packet-number-window forgery, key-update misuse, header-protection sample reuse.

## 6. Suggested verification commands for reviewers

```
cd engine && cargo test --workspace            # expect 217 passed / 0 failed / 28 ignored (doctests need rustdoc)
python3 ../harness/memory/graph/memory_graph.py check && python3 ../harness/memory/graph/memory_rag.py smoke
# real-peer suites (need openssl + the pinned oracles; see .github/workflows/ci.yml for the exact fetch)
HOLO_SSRUST_DIR=... HOLO_SINGBOX_DIR=... cargo test -p holo-tls --test interop_openssl -- --ignored --test-threads=1
cargo test -p holo-ss --test interop_shadowsocks_rust --test interop_singbox -- --ignored --test-threads=1
cargo test -p holo-trojan --test interop_singbox -- --ignored --test-threads=1
# negative control for D-0039: revert the pad fix in holo-crypto::mac_data and watch the sing-box chacha/xchacha tests fail
```
