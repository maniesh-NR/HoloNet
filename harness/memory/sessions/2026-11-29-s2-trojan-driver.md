# Session journal — 2026-11-29 (claude.ai, owner-directed; z.ai cron paused): S2 driver — Trojan over holo-tls (D-0040)

Stacked on PR #2 (branch `r05-interop-openssl`; base origin/main 93838e1 still
unmoved). Branch `s2-trojan-driver`, 5 commits, each building and green on its own.

## Steps (each committed separately)
1. holo-crypto: SHA-224 (+ NIST/boundary vectors, cross-checked with hashlib).
2. holo-tls: `ClientConn::split()` (shared write keys behind a Mutex held across
   seal+send), `ClientReader`/`ClientWriter`, close_notify on writer drop;
   concurrent 200 KB echo test.
3. holo-trojan crate: dialer, header builder, in-process test server, 6 tests;
   `loopback_cert_der()` made pub (public cert only).
4. Engine: dispatch on `profile.driver`; trojan needs `pin`; connect-time
   probe; importer `pin`/`pinSHA256`; 3 integration tests (full chain, wrong
   pin, missing pin) + importer unit test.
5. Real-peer: holo-trojan vs sing-box 1.14.6 Trojan inbound (3 ignored tests) + CI step.

## Notes
- First engine-test run failed on MY test assumptions (stats read raced the
  relay's last counter update: 290 816/300 000 at that instant; JSON-RPC errors
  arrive as responses, not Err). Fixed in the tests; the data path was correct
  (300 KB byte-identical). One assertion initially used a non-existent
  `session.get` (vacuous) — replaced with `state.get` after checking the method list.
- Nothing needed fixing in holo-tls/holo-trojan for sing-box: the Go TLS 1.3
  server (which sends NewSessionTickets) interoperated on the first run, the
  first independent confirmation of D-0038's ticket handling on a second stack.

## Evidence (local, rustc 1.80.1, lock v3)
Workspace **217 passed / 0 failed / 28 ignored** (204 + 13: split 1, trojan 6,
engine 3, importer 1, sha224 2; ignored +3 trojan interop). Interop: trojan vs
sing-box 3/3. NOT verified: GitHub CI; doctests (no rustdoc here).
Expected CI ledger once pushed (on top of PR #2): 217 Linux / 216 macOS / 216 Windows.

## Open
KeyUpdate receive (RFC 8446 §4.6.3); Trojan UDP ASSOCIATE; SHA-384/0x1302;
gate 0005 (S2 -> S3) may now be convened; owner decisions from PR #2 (v0.3.2,
ratify 0x1302 drop).
