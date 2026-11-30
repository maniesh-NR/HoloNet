# HoloNet Architecture

HoloNet is a cross-platform privacy and censorship-resistance client. One
**Rust** engine (`holonetd`) implements the control plane, the Material You
theme service and the JSON-RPC IPC; three native frontends (Flutter for
Android, Compose Multiplatform for macOS, Qt 6/QML for Windows and Linux)
render Material You UIs over it. GPL-3.0, zero external crates.

## System overview

```
Flutter (Android)   Compose (macOS)   Qt6/QML (Win+Linux)
        └───────────────┼──────────────────┘
      Material You: one seed → 33 M3 roles on every OS
             NDJSON JSON-RPC 2.0 (127.0.0.1:7977, token auth)
                        │
                   holonetd (Rust)
        theme.get / settings.set / profiles / events
```

## Current workspace

```
engine/crates/
  holo-util/     hex, base64, JSON model, randomness (fail-closed os_fill
                 + non-security splitmix; entropy policy D-0008)
  holo-crypto/   ChaCha20/Poly1305/AEAD/XChaCha20/AES-256-GCM/SHA-2/HMAC/
                 HKDF/EVP_BytesToKey/BLAKE2s/X25519/AES-CFB128/TLS 1.3
                 key schedule/bignum(CIOS Montgomery)+RSA verify/
                 QUIC packet-protection primitives (RFC 9001 §5.4 hp
                 mask + RFC 9000 §17.1 pn window + §5.2 initial
                 secrets/§5.1 quic key-iv-hp derivation) —
                 RFC/NIST vectors (70 test fns: 68 default + 2
                 release-mode-ignored per D-0032)
  holo-theme/    Material You color engine (reference, 10 tests + goldens)
  holo-proto/    driver SPI: Params, Conn/Dialer/Driver/Registry
  holo-config/   Profile/Settings/Store + share-link importer for all 7
                 schemes, 0600 at rest (10 tests)
  holo-net/      RTT/RTO, token bucket, DRR, CoDel, CUBIC+HyStart++, BBR-
                 model, padding, ProbeGuard, BufferPool (10 tests)
  holo-ss/       Shadowsocks AEAD SIP004 data plane + anti-probing (13 unit
                 tests [count corrected at gate-0005 remediation, A1-C1]
                 + R-05 subprocess-oracle interop suite: 10 #[ignore]d
                 tests vs shadowsocks-rust v1.25.0 + sing-box v1.14.6,
                 both directions × chacha20/xchacha20/aes-256-gcm)
  holo-tls/      TLS 1.3 client (RFC 8446), SPKI pinning, loopback test
                 server (63 tests)
  holo-trojan/   trojan-gfw framing over holo-tls, SPKI-pinned fail-closed
                 (9 tests incl. loopback e2e + parser-truncation fuzz)
  holo-quic/     QUIC v1 client-relay profile (RFC 9000/9001/9221;
                 S3, in progress — test plan docs/S3-TEST-PLAN.md),
                 layer 1 varint codec (6 tests) + layer 4 header
                 codecs + pn window (RFC 9000 §17, 5 tests) + layer 5
                 CRYPTO reassembly + CID alias map (§7.5/§5.1.1, 3 tests)
                 + layer 6 loss recovery on injected logical time
                 (RFC 9002 §6/A) + the seeded lossy-link charter
                 harness (test-only; 6 tests, retransmission ceilings
                 pinned at 3× ideal)
  holo-socks/    RFC 1928/1929 SOCKS5 relay, DRR shaping (10 tests)
  holo-engine/   IPC server/client, theme bridge, live SS + trojan session
                 wiring, milestone errors (2 unit + 10 integration tests:
                 8 e2e + throughput/RSS regressions for BOTH relay paths)
  holonetd/      daemon binary
  holonetctl/    CLI (state/list/import/theme/seed/connect)
app_flutter/     Android: material_you.dart + M3 UI + Monet channel
app_kmp/         macOS: MaterialYou.kt + Compose M3 UI
app_qt/          Win/Linux: materialyou.{h,cpp} + QML M3 UI
harness/         binding workflow, adversarial gates, memory, backups
docs/            MATERIAL_YOU.md · RESTORE.md · TECHNIQUES.md ·
                 THREAT-MODEL.md · BUILDING.md · this file
```

The live data planes: `session.connect` → reachability probe (full
pinned TLS handshake for trojan) → local SOCKS5 → Shadowsocks AEAD or
trojan-over-holo-tls tunnel (end-to-end integration tests over real
loopback TCP for both drivers). The remaining planes (TLS 1.3, QUIC,
provider-fed profiles, system crates) are staged in
`harness/memory/ROADMAP.md`; every not-yet-live protocol honestly
reports a per-driver milestone error at connect — nothing fakes
success. Windows entropy comes from the chartered RtlGenRandom FFI —
the workspace's sole `unsafe` (D-0008/D-0018, S1 item 0, landed
2026-11-20) — fail-closed on any entropy error.

## Material You data flow

1. Seed (`seed_color`) persists in the daemon settings store.
2. `theme.get {osTheme}` → holo-theme derives light/dark roles → 33-role
   hex map (+ `_mode`, `_seed`, `_dynamic` metadata).
3. Frontends re-derive locally with their own port of the same engine
   (offline-first) and reconcile with the daemon on connect.
4. `settings.set` reseeds → every frontend on every OS follows.

See docs/MATERIAL_YOU.md for the full cross-platform color contract.

## Platform matrix

| OS | Arch | Frontend | Notes |
|---|---|---|---|
| Windows 7–11 | x86, x64 | Qt 5.15 (Win7) / Qt 6 | wintun (staged) |
| macOS 10.15+ | x64, arm64 | Compose Multiplatform | utun (staged) |
| Linux Mint 20/21/22 | x64, arm64 | Qt 6 | /dev/net/tun, nftables |
| Android 8.0+ | armv7, arm64 | Flutter + Monet (12+) | VpnService fd attach |
