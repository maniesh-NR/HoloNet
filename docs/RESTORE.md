# Engine restoration plan (post-recycle)

The protocol engine was previously built and tested (197 tests) across two
sessions. A sandbox recycle wiped the tree; a later session rebuilt the
compact core (util/proto/config/links/engine/theme/bins) plus the full
Material You system (see docs/MATERIAL_YOU.md).

## v0.3.0 — REBUILT AND GREEN (this release)

The v0.3.0 session rebuilt the crypto foundation and the first live data
plane — 71 workspace tests, all green:

1. **holo-crypto** — SHA-256/1/MD5, HMAC-SHA256/1, HKDF-SHA256/1, ChaCha20,
   Poly1305 (3-limb, u128 schoolbook, fold **only at 2^130 — never 2^128**;
   RFC clamp applied as ONE 128-bit number), ChaCha20-Poly1305 AEAD,
   HChaCha20/XChaCha20, AES (S-box generated, not transcribed), AES-GCM
   (NIST TC3/TC4 bit-exact), EVP_BytesToKey. 17 vector tests — OpenSSL
   cross-checks during pre-harness development are self-attested only;
   no recorded evidence survives (record 0003, A1-F3).
2. **holo-net** — RFC 6298 RTT/RTO, token bucket, DRR fair queuing,
   CoDel AQM, CUBIC + HyStart++, BBR (model portion), padding policies,
   ProbeGuard, BufferPool. 9 tests incl. deterministic link-sim CC
   convergence. See docs/TECHNIQUES.md for the full citations.
3. **holo-ss** — Shadowsocks AEAD (SIP004) data plane: client dialer +
   server relay, 3 ciphers, salt-then-frames ordering (send the server
   salt BEFORE decrypting anything — wrong-password clients must never
   deadlock), strict-fail anti-probing, split tunnel halves with
   independent nonce sequences per direction. 6 tests.
4. **holo-socks** — RFC 1928/1929 SOCKS5 server (note: RFC 1929 reads
   ver+ulen in ONE 2-byte read — a second ulen read consumes the username
   as a length and deadlocks), DRR-fair shaping over a shared token
   bucket, pooled relay. 5 tests incl. a full auth+refusal roundtrip.
5. **holo-engine wiring** — `session.connect` starts the live SS (and, since
   S2, trojan-over-holo-tls) data
   plane (reachability probe, then local SOCKS on `proxy_listen`),
   `stats.get`, honest per-driver milestone errors for everything else.
   6 end-to-end integration tests over real loopback TCP (import →
   connect → SOCKS → AEAD tunnel → echo → stats → disconnect), including
   throughput and memory-bounding (64 MB relayed; RSS growth observed
   +88–376 KB, asserted bound < 2 MB — tightened at gate 0001).

The pieces below are the REST of the original engine, captured in detail
for future sessions — each was debugged to green in the earlier sessions,
pitfalls included.

## Status classification (gate-0005 remediation, A4-C4)

"Previously built & tested" below is a HISTORICAL claim about sessions
whose tree no longer exists; it is NOT evidence that any component is
present or verified in this repository. Present-tree evidence is only
what `engine/` contains today with its CI-run test results:

| Component | Status in THIS tree |
|---|---|
| holo-crypto core + extensions (BLAKE2s, X25519, AES-CFB128, TLS 1.3 schedule, bignum/RSA verify, SHA-224) | PRESENT — in-tree, CI-verified (at `aaa9f98` / run 46356239320) |
| holo-tls (TLS 1.3 client, SPKI pinning, loopback server) | PRESENT — in-tree, CI-verified (at `aaa9f98` / run 46356239320) |
| holo-trojan (trojan-gfw over holo-tls) | PRESENT — in-tree, CI-verified (at `aaa9f98` / run 46356239320) |
| holo-config importers (7 share-link schemes) | PRESENT — in-tree, CI-verified; the REST of S4 (Clash YAML, V2Ray/sing-box JSON, WireGuard INI) is REBUILD PLAN — ABSENT |
| holo-quic | ABSENT — historical rebuild plan only; no source, no verification artifacts in this repo |
| holo-provider | ABSENT — historical rebuild plan only; no source, no verification artifacts in this repo |
| System crates (bonding, DNS/adblock, killswitch, split tunnel, TUN, platform classification, Salamander) | ABSENT — historical rebuild plan only; no source, no verification artifacts in this repo |
| Frontends + packaging (Flutter/KMP/Qt ports, flatpak/AppImage/NSIS) | PARTIAL — Material You settings/ports in-tree; packaging CI ABSENT |

Absent components stay classified as rebuild work until their source and
verification evidence are restored in-tree; gate records must not treat
the historical build claims as shipped evidence. Scope note (gate-0006
A4-C1): in this table, "CI-verified" means verified at the run-15
remediation HEAD `aaa9f98` (CI run 46356239320, 9/9 SUCCESS) — any later
tree state is evidenced by ITS OWN green CI run, not by this label.

## Previously built & tested (rebuild in this order — HISTORICAL descriptions of the pre-recycle sessions, not the current tree)

1. **holo-crypto (extensions)** — BLAKE2s/b (RFC 7693 — ROTR not ROTL!),
   TLS 1.3 ExpandLabel, AES-CFB, X25519 (RFC 7748; a24 = 121665, invert
   exponent = p−2 = 0xffffffeb… limb 0). (ChaCha/Poly/AEAD/GCM/HKDF/SHA
   are DONE in v0.3.0 — see above.)
2. **holo-tls** — from-scratch TLS 1.3 client (RFC 8446): X25519, suites
   0x1301/02/03, HRR cookie, RSA CertVerify (PKCS#1 v1.5 + PSS via a
   bignum with CIOS Montgomery — remember the final carry limb), SPKI
   pinning, SNI masking, hostname match, in-crate loopback server with an
   embedded RSA-2048 cert. ~18 tests. (HISTORICAL — the current tree's
   holo-tls offers 0x1301/0x1303 only: 0x1302 was removed at the gate-0005
   remediation (A2-C1) and SNI masking was CUT by D-0033.)
3. **holo-quic** — from-scratch QUIC v1 (RFC 9000/9001/9221): Initial salt
   38762cf7f55934b34d179ae6a4c80cadccbb7f0a; header protection (AES mask /
   ChaCha 5-byte, sample after the pn field); pn decode window seeded from
   the FIRST packet (not u64::MAX — the bug that dropped packets ≥ 128);
   CRYPTO reassembly by offset; server flight in Handshake packets; test
   server keyed by SCID alias map. ~25 tests incl. 100KB loopback echo.
4. **holo-config importers** — Clash YAML (reality-opts, ws-opts),
   V2Ray/sing-box JSON (incl. classic wireguard `local_address`), share
   links (ss SIP002 + legacy, vmess b64 JSON, vless reality, trojan, hy2,
   tuic, wg), WireGuard/AmneziaWG INI (Jc/Jmin/Jmax… → amneziawg),
   base64 subscriptions. ~40 tests. YAML: inline `[2001:db8::1]:443` is a
   scalar, not a flow list.
5. **holo-provider** — Opera/SurfEasy digest-auth RPC (api2.sec-tunnel.com
   /v4/*, se0316 creds, 4h cache), VPN Gate CSV + mirror, Cloudflare WARP
   registration (v0a4005/reg, client_id → reserved bytes) → warp_wg +
   warp_masque + dualpath profiles, Mozilla Guardian, Proton, Tor,
   Obscura, Lantern. ~51 tests.
6. **System crates** — bonding (Dual-Path Active Tuning: hot-standby,
   stripe, mirror; intent scoring), DNS + adblock filter matcher,
   killswitch (nftables), split tunnel, TUN (Linux ioctl; wintun/utun
   staged), platform classification, Salamander obfuscation.
7. **Frontends + packaging** — Flutter/KMP/Qt (now Material You —
   this session), CI matrix (Rust 1.77.2 pins for Win7/Catalina),
   flatpak/AppImage/NSIS.

## Reference material still valid

- the holo-proto Params flat string-map registry (docs/ARCHITECTURE.md,
  "driver SPI") — the importers' target format
- The Material You settings keys are already wired: `theme_mode`,
  `seed_color`, `dynamic_color` (holo-config Settings + theme.get).
