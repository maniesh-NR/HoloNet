# PROJECT_MEMORY — HoloNet operational state (single compressed source of truth)

Owner protocol (2026-11-19, pstack principles, D-0016; hooks/gate D-0021): this file is the
TOKEN-EFFICIENT OPERATIONAL VIEW — tech-stack rules, active playbook,
verification contracts. The BINDING durable memory stays in
`harness/memory/*` (append-only DECISIONS/LESSONS/BACKUPS, STATE,
ROADMAP, session journals; gate records in `harness/adversarial/verdicts/`,
hash-chained). On any conflict: harness is authoritative; update both.
`update_memory.py` (repo root) appends the git-activity section below;
run at session start; `--check` gates structure/freshness and
`--install-hooks` installs the pre-/post-commit hooks (D-0021).
Zero-noise rule: no raw history dumps beyond that
section — summarize decisions/files/next-steps only.

## Tech Stack & Architecture Rules (invariants)

- GPL-3.0-or-later monorepo. Engine: pure-std Rust, edition 2021,
  **zero third-party crates (D-0002)**, MSRV **1.77.2** (Win7 SP1 /
  macOS 10.15 floor). 11 crates under `engine/crates/` (holo-util,
  -config, -theme, -proto, -engine, -net, -crypto, -ss, -socks,
  holonetctl, holonetd). Frontends: app_flutter (Android), app_kmp
  (macOS), app_qt (Win/Linux); NDJSON JSON-RPC to holonetd
  127.0.0.1:7977; Material You via one verified Rust color engine.
- **Cargo.lock stays `version = 3`** — modern cargo silently rewrites
  v3→v4 and breaks the 1.77.2 CI job; re-check after EVERY cargo run
  and journal it. (Violated by the 0003 run — the v4 rewrite rode to
  origin/main; found + restored to v3 on 2026-11-20 run 3.)
- `unsafe`: forbidden except the chartered S1 Windows entropy FFI in
  `holo-util/src/rand.rs` (D-0008), fail-closed entropy everywhere.
- Honesty rules: no fake success — non-live drivers return milestone
  errors; test counts only ever quoted from tree/CI evidence.
- Hash-anchored records: verify at BLOB level
  (`git show HEAD:<path> | sha256sum`); `harness/**` is LF-pinned.
- Host (owner Windows PC): no Rust/MSVC — verification = static +
  GitHub API (anonymous for conclusions; cached git credential for
  logs: `git credential fill`, GCM_INTERACTIVE=never, never echo
  token). Copilot cloud sandbox available for real Linux execution.
- AGENT MEMORY ACCESS (D-0027/D-0028): do NOT load whole memory files —
  retrieve first: `python harness/memory/graph/memory_rag.py ask
  "<query>" [--json]` (BM25 chunks + graph context); structured lookup:
  `python harness/memory/graph/memory_graph.py query <id|--type:T
  |--status:S> [--rel R]`; both validated in the harness-audit CI job.
  Graph/markdown stay authoritative; RAG is the read layer.

## Current objective

RUN 24 (2026-11-30, S3 layer 6 TEST PLAN — drafted before
implementation): docs/S3-TEST-PLAN.md gained the layer-6 detailed plan:
RFC 9002 §6/A pinned (source sha256 e8897b05…6ed from quicwg/
base-drafts; RFC publishes no wire vectors), loss engine = INJECTED
logical time + per-pn-space tracking + A.10 boundary semantics verbatim
+ retransmit-only-unacked + PTO never marks packets lost + holo-net
CUBIC; lossy-link harness = MMIX LCG (6364136223846793005,
1442695040888963407) mod 2^64, decision = top 32 bits, drop iff
out%100<10, reorder swap iff out%100<5 within a 200-datagram window,
decision list derived only from seed 42 with first 20 values pinned
byte-exact (independently recomputed in Python). 6 named tests; counts
244→250 / 230→236 at landing. No code changed this run. NEXT: layer 6
implementation, then layer 7.

Prior objective — RUN 23 (2026-11-30, S3 layer 5 — CRYPTO reassembly +
CID alias map;
roadmap stages pushed as PRs): **S3 LAYER 5 LANDED in holo-quic** (new
`crypto` + `cid` modules): RFC 9000 §19.6 CRYPTO frame parser (type
0x06, truncation + offset-limit fail-closed) + §7.5 `CryptoBuffer`
in-order reassembly from offset 0 (gap-held data never delivered
early; byte-exact overlap conflicts fail closed as tamper; cap →
CRYPTO_BUFFER_EXCEEDED) + §5.1.1/§19.15 `ScidAliasMap` (initial SCID
seq 0; NEW_CONNECTION_ID length/retire-prior-to checks →
FRAME_ENCODING_ERROR, CID reuse / out-of-order sequence →
PROTOCOL_VIOLATION, exact duplicate idempotent, limit →
CONNECTION_ID_LIMIT_ERROR). 3 green tests. Counts re-pinned 244
countable / 230 green / 13 ignored; graph 202/183; lock v3. NEXT:
layer 6 (loss recovery + the pinned lossy-link acceptance), then
layer 7 (relay profile through holo-engine).

Prior objective — RUN 22 (2026-11-30, S3 layer 4 — headers + pn
window; roadmap stages
pushed as PRs): **S3 LAYER 4 LANDED in holo-quic** (new `header` module
+ holo-crypto path dep): RFC 9000 §17 long-header codec (Initial/
Handshake, fail-closed on fixed bit/version/CID length; 0-RTT parse-only
reject; Retry out of profile), short-header 1-RTT codec, and `PnWindow`
(§17.1 window seeded from the FIRST received packet, decoded via
holo-crypto's A.3 algorithm). 5 green tests over RFC 9001 A.2/A.3/A.5
fixtures byte-exact (A.5 mask recomputed = published `aefefe7d03`;
Handshake fixture derived from A.3 per §17.2.4, derivation documented).
**Cargo.lock v3 held** — cargo 1.100 rewrote it to v4; regenerated with
`cargo +1.77.2` (v4 unreadable by the CI 1.77.2 floor). Run-20 defect
fixed: `mod quic_tests` missing `#[cfg(test)]`. Counts re-pinned 241
countable / 227 green / 13 ignored; graph 200/181; MSRV green. NEXT:
layer 5 (CRYPTO reassembly + SCID alias map), then layers 6-7.

Prior objective — RUN 21 (2026-11-30, S3 layer 3 — initial secrets; roadmap stages pushed
as PRs): **S3 LAYER 3 LANDED on holo-crypto** (`quic` module extended):
RFC 9001 §5.2 initial secrets (`initial_secret(dcid)` =
HKDF-Extract(0x38762cf7…7f0a, DCID) used DIRECTLY as the PRK — an
empty-info re-expand was caught by the A.1 vector and removed;
client/server secrets via "client in"/"server in") + §5.1
`protection_keys` ("quic key"/"quic iv"/"quic hp"). Per A.1's published
HkdfLabel encodings the label field is `"tls13 " + "quic key"` — the
derivation reuses `tls13::hkdf_expand_label`, no second encoder. 1 green
test: all 8 A.1 values byte-exact (independently recomputed in Python,
re-pinned against rfc9001.md) + §5.1→§5.4 cross-tie (derived hp keys
reproduce the A.2/A.5 masks). Counts re-pinned 236 countable / 222 green
/ 13 ignored; graph 198/179; lock v3; MSRV green. NEXT: layer 4
(headers), then layers 5-7.

Prior objective — RUN 20 (2026-11-30, S3 layer 2 — packet-protection primitives; roadmap
stages pushed as PRs): **S3 LAYER 2 LANDED on holo-crypto** (new `pub mod
quic`): header protection RFC 9001 §5.4 (AES-ECB mask, ChaCha20 mask
with LE counter + 12-byte nonce from the sample, sample at pn_offset+4,
mask[0] 4/5-bit unmask, pn bytes XOR mask[1..]) + pn cipher §5.4.1 +
RFC 9000 §17.1/A.2/A.3 packet-number window (encoder with `Option<u64>`
largest_acked; decoder transcribed verbatim from A.3 with i128
internals). 5 green tests, byte-exact vectors: A.2 `437b9aec36`, A.3
`2ec0d8356a` (errata `a7823d4e4a` discarded as draft-era), A.5
`aefefe7d03` (BE-vs-LE counter settled by computation vs RFC 8439
§2.4.2), AES-256 cross-check `e58ceeaf9d`; A.3/A.5 fixture packets
AEAD-verified to decrypt to the RFC plaintext. Counts re-pinned
235 countable / 221 green / 13 ignored; graph 196/177; lock v3; MSRV
green. NEXT: layer 3 (initial secrets, RFC 9001 §5.2), then layers 4-7.

Prior objective — RUN 19 (2026-11-30, S3 start — test plan first + layer 1; roadmap stages
pushed as PRs): **S3 (holo-quic) STARTED per the charter's binding
order.** Binding test plan docs/S3-TEST-PLAN.md written BEFORE
implementation (A3-C3/A4-C3): pinned acceptance (seed-42 LCG, 10% drop +
5% pairwise reorder per 200-packet window, 100 KB workload,
retransmissions ≤ 3× ideal = ceil(102400/1200) = 86 → ceiling 258,
8 MB @ 0.1 MB/s debug floor, 64 MB RSS @ D-0015 8 MB ceiling), fixture
policy, 7-layer order, named inventory. LAYER 1 (varint, RFC 9000 §16)
landed: minimal encoder, declared-length-form decoder, truncation-safe;
6 green tests incl. byte-exact RFC §16 vectors. `Tests (holo-quic)` CI
step added; counts re-pinned 230 countable / 216 green / 13 ignored;
graph 194/175; lock v3; MSRV green. NEXT: layer 2 (header protection +
pn cipher, RFC 9001 §5.4, vectors), then layers 3-7.

Prior objective — RUN 18 (2026-11-30, gate-0008 A4-only re-review; roadmap stages pushed as
PRs): **S2→S3 TRANSITION AUTHORITY RESTORED — CONSENSUS ALL
NON-BLOCK (A2 PROCEED + A3 PWC + A4 PROCEED).** Gate 0008 re-ran A4 alone
(Consensus rule + D-0039) via D-0038 (OpenRouter nemotron-3-ultra-550b,
one-shot no-execution, verbatim-quote rules, records 0006+0007
blindness-redacted, CI appendix (suspected)): PROCEED, 9 findings, NO
conditions (all mechanically verified; F5/F7 paraphrase substance true,
F3 one misattributed sub-claim, F7 resolved by consolidating the
escalation rule into D-0039). Record 0008 (chain = 0007 blob 598bc7fc…)
lifts the gate-0005 halt. Dissent verbatim: rubber-stamp risk (third
consecutive A4-only external-LLM re-review) — standing consequences:
full gates convene the full panel with live-evidence mechanisms; D-0039
escalation rule governs future repeat-BLOCKs. 224 countable / 210 green
unchanged; graph 191/172; lock v3; MSRV green.

Prior objective — RUN 14 (2026-11-30, owner-directed continuation; roadmap stages pushed as
PRs): **R-05 SUBPROCESS-ORACLE INTEROP HARNESS LANDED** (the last S2
binding condition) — NEW `engine/crates/holo-ss/tests/interop.rs`: 10
`#[ignore]`d tests against pinned release binaries (shadowsocks-rust
v1.25.0 ssserver/sslocal + sing-box v1.14.6), subprocesses over loopback
TCP only (D-0002 intact), both directions × {chacha20, xchacha20 (sing-box
only — shadowsocks-rust builds lack aead-cipher-extra), aes-256-gcm},
300 KiB echo roundtrip each; missing oracle = hard failure in the explicit
suite. New CI job `Interop oracle` (3 OSes) stages pinned binaries and runs
the suite. **CI-VERIFIED: run 46344515000 @ 9cfd50c 9/9 SUCCESS — interop
10/10 on every OS; 2 stabilization commits for Windows/macOS staging
(GNU tar drive-letter host parsing; bsdtar --force-local; Windows = .zip).** **The harness caught a real shipped defect on first live run:**
holo-crypto `mac_data` prepended 16 zero bytes for every EMPTY AAD (every
shadowsocks AEAD chunk) — chacha20/xchacha20 incompatible with all
reference peers while §2.8.2 (12-byte AAD) vectors stayed green. Fixed +
pinned (`aead_chacha20poly1305_empty_and_aligned_aad`, Python ground
truth). Also: holo-ss ClientConn read-half init made LAZY (reference
servers send the salt only after the client's first authenticated chunk;
eager init deadlocked every oracle dial). Hermetic workspace 207/0/13,
interop 10/10, countable 221, lock v3, MSRV green. **S2 REMAINING: gate
0005 (S2→S3) per WORKFLOW §2.6.**

RUN 13 (2026-11-30, owner-directed continuation; roadmap stages pushed as
PRs): **S2 DRIVER DELIVERABLE (binding condition 1, D-0014/D-0035)
LANDED** — new **holo-trojan** crate: trojan-gfw framing
(hex(SHA224(password)) CRLF + SOCKS5-address request CRLF, then raw
relay) over the S2 holo-tls client, SPKI-pinned FAIL-CLOSED, UDP refused
as v0.4; `TrojanDialer`/`TrojanConn` implement the holo-proto SPI;
`testserver` = shipped loopback test infrastructure. With it:
**sha224** in holo-crypto (shared SHA-2 compression extraction; Python
ground truth + domain-separation pin), **split-halves two-thread relay**
in holo-tls (ClientConn + ServerEchoSession `split_rw`), trojan links
import `pinSHA256`, and **holo-engine session.connect dispatches ss +
trojan** through a shared SOCKS/shaper tail — the trojan reachability
probe is the full pinned TLS handshake (the SS-style plain-TCP probe was
found mid-run to poison a TLS server; replaced). Workspace local
206/0/2-ignored, countable 210, lock v3 HELD (v4 rewrite caught +
restored), MSRV 1.77.2 check green, Tests (holo-trojan) added to CI.
CI verification + per-OS ledger reconciliation ride the run-13 PR push.
**S2 REMAINING: R-05 subprocess-oracle interop harness, then gate 0005.**

S1 server-path hardening RUN 5 (2026-11-20): ProbeGuard decay (N=1024)
+ CSPRNG-jittered slow-close (ceiling 2 s, D-0023) + A2-F6 auth read
deadline (10 s) SHIPPED, local 86-green; backup push LANDED
(ef19a6f..d9e137e) and CI run 44700103379 all-green (6/6) — per-OS
ledger 83 Linux / 82 macOS / 82 Windows recorded; README/ARCHITECTURE
counts now CI-verified. The 86-tree itself is CI-verified too:
run 44703200189 @ f433de4 all-green (6/6 jobs; 86 Linux / 85 macOS /
85 Windows).

S1 in progress: items 0, salt-cache, loopback-bind, ProbeGuard decay,
jittered slow-close, read-deadline AND rand-split enforcement (run 6,
D-0024) all DONE. **S1a is FULLY CLOSED as of 2026-11-21 (run 8):
the XChaCha wire fix — the last S1a item — landed (D-0029).**

RUN 7 (2026-11-20, owner decisions executed): **D-0025 = (a) advisory +
v0.3.1** and **D-0026 = S5 creds embedded-with-risk-acceptance**.
Executed: HoloNet-SA-0001 drafted (docs/advisories/) AND published as
GHSA-8h6m-w5qj-cq9g (CVE requested, pending); **v0.3.1 CUT** from the
CI-verified tree 6314da0 — 4 per-OS tags built all-green (runs
44758027482/44758056729/44758090961/44758125210), all 7 binaries
sha256-verified against their per-OS manifests, a signed master
SHA256SUMS.txt (Ed25519, python-crypto sign + stock-openssl verify,
roundtrip-proven) + the advisory attached to the main release; the 7
phantom v0.2.0/v0.3.0 DRAFTS deleted (2 vulnerable Windows builds
destroyed, 5 superseded unix builds de-footgunned; inventories quoted
in the journal); public v0.2.0-linux kept (unaffected). Signing key:
private in sandbox /home/z/my-project/keys/ (NOT in repo), pubkey
committed docs/release-signing.pub.pem; owner re-key at S7. Next dev:
XChaCha wire fix (unblocked) + BLAKE2s onward (S1b/S1c).

RUN 8 (2026-11-21, XChaCha wire fix — D-0029, binding condition 8,
record-0003 A3-C3): the xchacha20-ietf-poly1305 wire is NOW standard
XChaCha20-Poly1305-IETF (24-byte LE SIP004 counter → holo-crypto's
`aead_xchacha20poly1305_*`; `Direction` holds a method-sized N12/N24
nonce; the mislabeled zero-IV re-key + dead n24 store RETIRED, no
compat mode — it never interopped with any standard peer; chunk 0
coincidentally matches, divergence from the 2nd AEAD op). holo-crypto
now carries the official draft-irtf-cfrg-xchacha-03 vectors (§2.2.1 /
A.2.1 keystream / A.1 AEAD incl. the published intermediate Poly1305
key — fetched verbatim from the IETF archive); primitives were already
draft-correct, now PROVEN. Local 92-green (+5), static 94, lock v3
held; CI verification rides the run-8 push. Run-8 session-start
reconciliation: the run-7 push HAD landed at 17e5b8d (CI run
44759108489 SUCCESS) despite the BACKUPS.md FAILED tail — LANDED
reconciliation line appended; CVE still unassigned (cve_id None).
**CI-VERIFIED: run 44872078593 @ 676a58c all-green (6/6) — per-OS
ledger 92 Linux / 91 macOS / 91 Windows; README + ARCHITECTURE counts
updated. MID-RUN DIVERGENCE (third): the parallel graph/RAG session
pushed bcf8da1+05f9906 mid-run; reconciled via commit + rebase
(WORKFLOW §1.4) — my decision renumbered D-0027→D-0029 (theirs took
D-0027/D-0028), graph.json extended (D-0029 + SES-2026-11-21a + 3
test nodes; GAP-xchacha closed; graph check + RAG smoke green).**
RUN 9 (2026-11-21, S1b opens — BLAKE2s, RFC 7693, ROADMAP S1b item 1):
`holo-crypto::blake2s` shipped (hash/mac/digest one-shot, §3.3 counter
semantics keyed+unkeyed). D-0020 honored: the orphan's CODE unused;
its 16 KAT expectations each RE-verified against Python hashlib AND
OpenSSL 3.5.7 BEFORE reuse. SIGMA dual-sourced (§2.7 table == Appendix
D blake2s.c table). Layered mechanical guards, +5 tests: SIGMA row
permutation check; the FULL Appendix B "abc" round trace replayed
state-by-state THROUGH the production compression fn (Option trace
hook — no second code path); 16 KATs (8 unkeyed + 8 keyed); the
Appendix E self-test grand hash-of-hashes 6a411f08…4c1dfe over 48
digests (16/20/28/32-byte out × 0/3/64/65/255/1024-byte in ×
keyed+unkeyed — covers the ≥31-byte inputs that hid the orphan's
SIGMA[3][8] defect). Local 97-green (+5), static 99, lock v3 HELD.
**CI-VERIFIED in two rounds: push 6331952 failed ONLY the harness-audit
graph-coverage gate (new journal without a graph SES node — all 5 test
jobs green even there); graph.json extended (+1 SES +4 test nodes +6
edges, check/RAG-smoke green locally); fix push e3c8304 = run
44897540455 ALL-GREEN 6/6 — per-OS ledger 97 Linux / 96 macOS / 96
Windows (visible 87/86/86 + redirected socks 10); README/ARCHITECTURE
citations updated.**

RUN 10 (2026-11-25, owner-authorized autonomous session): S1b items
3/4/5 LANDED via a five-agent parallel batch into isolated scratch
workspaces (two agent deaths — X25519 taken over by the lead mid-session):
AES-CFB128 (SP 800-38A; `pub(crate) mod cfb128` + `cfb_usage_audit`
grep-test, negative demo LIVE — D-0030); tls13 HKDF-Expand-Label /
Derive-Secret (RFC 8446 §7.1; RFC 8448 §3 chain replayed with recomputed
transcripts); bignum (CIOS Montgomery, Newton n0', final-carry
exactly-once edge-tested) + rsa VERIFY-ONLY (PKCS#1 v1.5 + PSS SHA-256,
MGF1, ct_eq; ground truth = python big-int pow + OpenSSL 3.5.7 — RFC
8017 §A.1.1 defines syntax ONLY, no example key: deterministic key
generated + documented — D-0031 CT accepted-risk). Merge surgery:
3-way diff + 3 rustc-caught structural repairs (documented in the
journal). Local 114-green (97+5+3+9), static 116, lock v3 HELD; spot-
checks green (openssl CFB KAT, python HMAC early secret,
rsa_ground_truth.py rerun ALL PASSED). CI verification rides the run-10
push (run 45488934917 @ d6c37a0 = SUCCESS — stage-1 tree CI-VERIFIED).
Stage 2: X25519 SHIPPED by the lead — first-compile green, RFC's own
python decode+ladder ALL 9 CHECKS PASSED, iterated release runs 0.12 s
(1k) + 124.46 s (1M) per D-0032; local 120-green (114+6); CI rides the
stage-2 push.

RUN 12 (2026-11-26, cron-fired 18:00 UTC session, job 549467 per
D-0036): **S2 BATCHES 1+2 LANDED** — the new **holo-tls crate**
(record/codec/transcript/alerts, RFC 8448 byte-identical, 21T),
**rsa_sign** (PKCS#1 v1.5 + PSS sign, CAVS+Wycheproof+OpenSSL
byte-exact, +10T), **spki** (raw-DER pinning + RFC 6125 hostname
rules, 17T), **schedule** (RFC 8446 §7.1 full chain, 12T), then the
**client handshake state machine + loopback test server + e2e over
REAL loopback TCP** (13T: 3 suites, HRR + fresh key share,
transcript/pin/hostname/downgrade/wrong-sig rejections). Incidents
honestly recorded: the handshake agent DIED post-delivery (lead took
over; fixed client flight DOUBLE-WRAP + server transcript missing own
Finished + Debug derive); cfb audit hex-data exception (D-0037);
LazyLock MSRV violation (canary caught; OnceLock now); **holo-tls was
missing from the CI per-package test list** (compiled but never run —
caught by ledger reconciliation; Tests (holo-tls) step added).
**CI-VERIFIED: run 45886693866 @ da7aa42 6/6 SUCCESS — ledger 194
Linux / 193 macOS / 193 Windows**; workspace local 194/0/3, lock v3,
static 198 #[test]. S2 REMAINING: the session.connect driver
deliverable (trojan framing, binding condition 1) + R-05 interop
harness, then gate 0005. Graph 170/135 green.

RUN 11 (2026-11-26, owner decisions — D-0035): **D-0014 RATIFIED
unchanged** (trojan over holo-tls = the named v1.0 second live
protocol; the "owner may override" window closed); **PAT rotation
declined this round** (old token kept, owner-accepted residual,
discipline unchanged); **CVE polling delegated to the executor** —
first authenticated poll 2026-11-26T06:52Z: cve_id STILL NULL (poll
the REPO endpoint; the global /advisories endpoint 404s until
promotion); daily automated poll scheduled; mechanical backfill
procedure recorded in D-0035. Docs/harness-only run: zero engine
changes; baseline d8aac80 CI-VERIFIED (run 45495227224 SUCCESS);
toolchain absent (sixth wipe) — not reinstalled, no Rust touched.
Graph 161/124 check+smoke green.
ADDENDUM same session (D-0036, ~07:20Z): standing schedule — the CVE
poll job (549422, never fired) was REPLACED by the daily **18:00 UTC
autonomous session** (job 549467, priority 10): poll + ALL
owner-input-free roadmap items as far as stage gates allow +
per-stage backups + agent parallelization + MANDATORY pre-close
next-day task refresh (create-before-delete; id chain journaled).
First firing 2026-11-26 18:00Z. S2 holo-tls is the open stage.

**GATE 0004 (S1→S2) PASSED 2026-11-25** — four blind reviewers ALL
PROCEED_WITH_CONDITIONS, 0 BLOCK (record verdicts/0004-S2-gate.md,
chain → 0003 verified; prompts archived verbatim). S1 CLOSED; S2
(holo-tls) STARTS per the amended charter (D-0033 SNI masking CUT;
D-0034 RSA exponent validation enforced + rsa_rejects_degenerate_exponent;
pub(crate) aes; ledger citations refreshed; verify scripts at
harness/scripts/verify/; R-05→S2, R-07→standing practice, R-09/R-13→S6).
Both run-10 pushes CI-verified (45488934917 @ d6c37a0, 45491740796 @
9cf3114 — ledger 120/119/119 reconciled); the closure push adds +1
test (expected 121/120/120). ~~X25519, AES-CFB, ExpandLabel,
bignum/RSA~~ ALL DONE run 10.

## Verification contracts (how "done" is proven)

- Full matrix green on push: ubuntu/macos/1.77.2/cross-check/
  harness-audit green; windows REQUIRED-green since S1 item 0
  (D-0018 — the expected-red window is CLOSED). Verified green:
  run 44728988531 @ 937554f (2026-11-20; earlier 44703200189 @
  f433de4, 44700103379 @ d9e137e). Per-OS ledger for the CURRENT
  tree: 87 Linux / 86 macOS / 86 Windows (holo-socks redirected to
  socks-test.log in CI logs — reconcile before summing; 1 Linux-only
  integration test, cfg-gated util/config deltas).
- Memory regression budget: RSS growth < 8 MB over 64 MB relayed
  (D-0015; local reference +88–376 KB; runner variance absorbed).
- 89→99 `#[test]` countable: `grep -rn "#\[test\]" engine/crates
  --include="*.rs" | wc -l` → 124 countable (120 runnable Linux incl.
  run-10's +5 CFB +3 tls13 +9 bignum +6 x25519; 2 x25519 iterated tests
  are #[ignore], release-mode-only per D-0032; macOS/Windows expected
  119 each, socks reconciliation as always). Local 120-green; stage-1
  tree CI-VERIFIED (45488934917 @ d6c37a0 SUCCESS); stage-2 (x25519) CI
  rides the next push.
- Every run ends: `bash harness/scripts/backup.sh "<summary>"`
  (WORKFLOW §1.2; push = completion). Gate records quote SHA-256 in
  the BACKUPS.md line; next record number = 0004 (S1→S2 gate,
  sequence-numbered per WORKFLOW §2.6).

## Active playbook / todo

1. [owner] ~~D-0009/D-0013: advisory + signed v0.3.1~~ DECIDED run 7
   (D-0025, option (a)) AND EXECUTED (SA-0001 + GHSA-8h6m-w5qj-cq9g +
   v0.3.1 cut + drafts deleted).
2. [owner] ~~S5 credentials model~~ DECIDED run 7 (D-0026: embedded
   with recorded risk-acceptance; D-0001 amended for S5 operational
   creds; test fixtures stay synthetic).
3. [owner] ~~Confirm D-0014~~ RATIFIED 2026-11-26 (D-0035: confirmed
   unchanged — descope rule owner-ratified; same decision also records
   PAT rotation declined this round (old token kept, residual accepted)
   and CVE polling delegated to the executor). AMENDED same day
   (D-0036): the daily poll MERGED into the standing 18:00 UTC
   autonomous session (job 549467 — poll + owner-input-free roadmap +
   per-stage backups + parallel agents + mandatory pre-close next-day
   task refresh); S2 holo-tls is the open stage.
4. [dev] ~~S1 item 0~~ DONE 2026-11-20 (D-0018; ledger 76/75/75;
   expected-red window closed).
5. [dev] ~~S1 rest per amended charter: salt-replay cache, off-loopback
   refusal~~ DONE 2026-11-20 run 4 (A2-C1 SaltCache cap-1024 FIFO +
   A3-C4 loopback-only bind w/ HOLONET_PROXY_LISTEN_ANY override; +7
   named tests, local 83-green); ~~ProbeGuard decay, CSPRNG slow-close,
   close-vs-hang uniformity~~ DONE 2026-11-20 run 5 (D-0023: cap 1024
   stalest-eviction + full-jitter ceiling 2 s + auth read deadline 10 s;
   +3 named tests, local 86-green; lock-across-sleep defect fixed);
   remaining: ~~XChaCha standard switch (waits on D-0009/D-0013)~~
   DONE 2026-11-21 run 8 (D-0029 — standard 24-byte-counter wire +
   draft vectors; the zero-IV mislabel retired),
   ~~BLAKE2s (BLAKE2b cut unless justified)~~ DONE 2026-11-21 run 9
   (RFC 7693; SIGMA dual-sourced; Appendix B trace + Appendix E
   self-test + 16 KATs; +5 tests, local 97-green),
   X25519 (1M-vector execution mode decided first), AES-CFB,
   ExpandLabel, bignum/RSA. Rand-split
   enforcement DONE 2026-11-20 run 6 (D-0024).
6. [dev] ~~A4-C2 harness-audit~~ DONE 2026-11-19 (full-tree integrity
   audit, D-0017); ~~A4-C3 backup.sh guards~~ DONE (rebase/unmerged
   refusal + WARN durability, negative-tested).
7. [research→charter] R-01..R-15 / C-01..C-15 backlog in ROADMAP.

## Key facts snapshot (2026-11-20, run 6)

- Run 6 (S1a closing: rand-split, D-0024): local suite **87 green**
  (rustc 1.100.0 reinstalled via rustup — the recycle wiped ~/.cargo
  again; baseline 86/86 re-verified BEFORE changes); static 89;
  Cargo.lock v3 HELD post-run. Weak PRNG behind rand::nosec
  (doc-hidden), ALL re-export paths closed (incl. the crate-root
  `pub use rand::{bytes, fill}` — found by the run's call-site map;
  leaving it would have defeated a module-only split), named audit
  test CI-enforces the two-entry allowlist (definition + holo-config
  profile IDs); both negative paths demonstrated live (planted scratch
  violation → audit FAIL with file:line; old root call → E0425).
  **CI-VERIFIED: run 44728988531 @ 937554f all-green (6/6 jobs) —
  per-OS ledger 87 Linux / 86 macOS / 86 Windows** (visible sums
  77/76/76 + the redirected holo-socks 10, reconciled; README +
  ARCHITECTURE citations updated).
- Run 5 (S1 hardening second pass): local suite **86 green**
  (baseline 83/83 re-verified before changes); push LANDED; CI
  44700103379 + 44703200189 all-green (ledger 86/85/85).
- Run 5 PUSH LANDED (owner PAT via env-var credential helper only):
  origin/main ef19a6f..f433de4; CI all-green 6/6 on BOTH pushes
  (44700103379 @ d9e137e = the 83-tree; 44703200189 @ f433de4 = the
  86-tree, ledger 86/85/85); the v4 lockfile regression's CI failure
  @ ef19a6f confirmed the canary logic.
- SHIPPED run 5: holo-net ProbeGuard cap (A1-F8) + holo-ss full-jitter
  slow-close w/ explicit ceiling (A3-C10) + holo-ss auth read deadline
  (A2-F6) — named tests green; ROADMAP + THREAT-MODEL §C annotated
  with honest residuals; D-0023 records all three decisions. serve_conn
  gained a ServePolicy param (all call sites updated). ProbeGuard-lock
  -across-sleep serialization defect found by inspection and fixed.
- Gate 0001 PASSED (S0→S1); progress review 0002 PASSED (4×
  PROCEED_WITH_CONDITIONS); cross-validation 0003 PASSED (4× PWC, 0
  BLOCK; A2-C1/A3-C4 closed run 4, the three remaining server-path
  items closed run 5). Next record: 0004 = the S1→S2 gate.
- Known shipped-plane gaps (chartered in S1, post-run-6): xchacha
  mislabel (owner decision first); crypto primitives
  BLAKE2s/X25519/AES-CFB/ExpandLabel/bignum-RSA not yet landed
  (S1b/S1c). Rand-split CLOSED run 6 (D-0024).
- Release surface (run 7): v0.3.1 family PUBLIC (4 per-OS + main with
  signed manifest + SA-0001), v0.3.0 (src), v0.2.0-linux (kept,
  unaffected), empty v0.2.0. All 7 phantom per-OS DRAFTS deleted
  (D-0025); GHSA-8h6m-w5qj-cq9g published, CVE requested — still
  unassigned as of the 2026-11-26 poll (cve_id null); daily automated
  poll scheduled (D-0035).
- Hygiene: `SaltCache::len` unused outside tests (run-4 artifact,
  warning only, recorded in the run-5 journal).

## Recent Progress & Git Activity

```text
### Commit: b0042f9 - holo-engine: S3 layer 7 — QUIC relay profile wired through session.connect (docs/S3-LAYER7-TEST-PLAN.md, binding, written first): QuicDialer (Dialer impl, dial = full relay handshake + trojan-shaped target header via holo_trojan::Target), pump-thread client over REAL loopback UDP, per-peer-addr QuicRelayEchoServer (probe->dial + multi-client routing pinned by tests), CUBIC congestion feedback via take_congestion_events (acked-bytes computed pre-drain in LossEngine::on_ack — the drained ranges bug made the seam report 0), profile_scid derived from the PSK, OS-random client CIDs fail-closed; engine 'quic' driver arm (secret param 64-hex fail-closed, probe = full handshake); bring-up defects fixed by named tests: EOF-survives-drain (monotonic delivered-total), FIN-ACK on pump exit (relay completes its close), reader-gone ingestion gating, PIGGYBACK-ONLY ACK DEADLOCK (ACK-only datagrams per RFC 9000 B — was throttling to one burst per ~120ms), interleaved transmit (the 5ms server pause collapsed CUBIC to a permanent 8400B window); +4 named e2e over real UDP: full_chain_ipc_socks_quic_upstream (2.85s local), quic_connect_refuses_profiles_without_secret, performance_throughput_quic_relay_loopback (8MB > 0.1 MB/s debug floor; local 0.11, CI ~3x faster per the trojan precedent), memory_stays_bounded_under_quic_relay (Linux-only, 64MB relayed, RSS +2720KB < D-0015 8MB ceiling); +2 direct driver tests (echo roundtrip, probe-then-dial reset); journal 2026-12-01-s3-layer7 + graph +SES-2026-12-01a/+T-quic-loss-regressions/+T-quic-conn/+T-quic-driver (209/188, check+RAG smoke green); lock v4 regen caught and restored to v3; holo-quic 25 tests (charter ~25 met), workspace green (trojan perf parallel-load variance documented, solo-verified) (maniesh-NR, 2026-12-01)
### Commit: 2e98e45 - holo-quic: layer 7 production connection module (conn.rs) — the layer-6 endpoint machinery lifted from cfg(test) into transport-agnostic production code per docs/S3-LAYER7-TEST-PLAN.md (binding, written before implementation): caller-driven on_datagram/poll_transmit with injected time; RFC 9001 5.2 Initial keys real (server derives them lazily from the first packet's DCID), Handshake/1-RTT secrets from a 32-byte profile PSK via real HKDF-Expand-Label (holo relay profile v1 labels — the disclosed PSK-model boundary, NOT an RFC 8446 handshake); scripted flights keep the pinned multi-packet sizes with HKDF-derived bytes; stream FIN/EOF with monotonic delivered-total (EOF survives app reads — found+fixed in test); IW10 packet cap default + appdata byte-window seam for CUBIC; lossy_link.rs now drives RelayConn (the seed-42 charter acceptance runs the PRODUCTION path, pinned ceilings + determinism held); +2 conn tests (lossless echo+FIN/EOF both directions; server lazy Initial-key derivation); holo-quic 25 tests (charter ~25 met) (maniesh-NR, 2026-12-01)
### Commit: 124dec1 - holo-quic: PTO deadline disarmed when no ack-eliciting packet is in flight (RFC 9002 sec 6.2.2/A.3) — owner-directed audit found pto_deadline_ms stayed armed after all ack-eliciting packets were acked (time_of_last_ack_eliciting keeps the historical send time; the harness on_timers then fired spurious PTO: backoff inflation + empty probe_pending); fix returns None when unacked_in_flight == 0; +3 regression tests: disarm-on-full-ack (re-arm proven, non-ack-eliciting sends never arm), per-space disarm isolation (connection-wide RTT re-derivation pinned), duplicate-ACK-advances-largest-without-newly-tracked never triggers loss detection (conservative profile semantics documented); seed-42 lossy-link charter acceptance re-verified green; holo-quic 23 tests (maniesh-NR, 2026-12-01)
```
