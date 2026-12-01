//! holo-crypto — hand-written, std-only cryptographic primitives.
//!
//! Everything here is implemented from the specifications and validated
//! against official test vectors:
//! - SHA-256 / SHA-1 / MD5 (FIPS 180-4, RFC 1321)
//! - BLAKE2s (RFC 7693) — unkeyed hash + native keyed MAC
//! - X25519 (RFC 7748) — Montgomery-ladder DH, constant-time checklist documented
//! - HMAC-SHA256 (RFC 4231) and HMAC-SHA1
//! - HKDF-SHA256 / HKDF-SHA1 (RFC 5869)
//! - ChaCha20 (RFC 8439 §2), Poly1305 (RFC 8439 §2.5),
//!   ChaCha20-Poly1305 AEAD (RFC 8439 §2.8), XChaCha20 (draft-irtf-cfrg-xchacha)
//! - AES-128/192/256 encryption (FIPS-197) + GCM (NIST SP 800-38D)
//! - AES-CFB128 stream mode (NIST SP 800-38A §6.3) — PRIVATE primitive,
//!   mechanically enforced by the `cfb_usage_audit` test (record-0003 A2-C4)
//! - RSA signature VERIFICATION — RSASSA-PKCS1-v1_5 + RSASSA-PSS, SHA-256
//!   (RFC 8017 §8.1.2/§8.2.2/§9.1/§9.2) — over the hand-written `bignum`
//!   module (little-endian u64 limbs, CIOS Montgomery multiplication)
//! - OpenSSL `EVP_BytesToKey` (the classic Shadowsocks password KDF)
//! - QUIC packet-protection primitives (RFC 9001 §5.4) + packet-number
//!   window (RFC 9000 §17.1/A.2/A.3) — S3 layer 2, `quic` module
//!
//! Design notes for future sessions (the pitfalls that cost time before):
//! - Poly1305 uses 3×u64 limbs with u128 schoolbook products and the
//!   reduction identity 2^130 ≡ 5 (mod p); the accumulator stays < 2^128
//!   between blocks, so no final reduction is needed before adding `s`.
//! - The RFC 8439 §2.8.2 AEAD tag vector validates ChaCha20 keystream,
//!   Poly1305, the pad16 framing AND AAD handling end-to-end in one test.
//! - The AES S-box is *generated* (GF(2^8) inverse + affine transform),
//!   never transcribed — transcription errors are invisible until GCM breaks.
#![forbid(unsafe_code)]

// ---------------------------------------------------------------------------
// SHA-2 (SHA-256 / SHA-224, FIPS 180-4)
// ---------------------------------------------------------------------------

/// The SHA-2 (SHA-256 family) message-schedule + compression round for one
/// 64-byte block (FIPS 180-4 §6.2.2) — shared by SHA-256 and SHA-224.
fn sha2_compress(h: &mut [u32; 8], block: &[u8]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
        (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

/// Message padding (FIPS 180-4 §5.1.1): 0x80, zeros to ≡56 (mod 64), then the
/// 64-bit big-endian bit length.
fn sha2_pad(data: &[u8]) -> Vec<u8> {
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    msg
}

pub mod sha256 {
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        for block in crate::sha2_pad(data).chunks(64) {
            crate::sha2_compress(&mut h, block);
        }
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
        }
        out
    }

    pub fn hex(data: &[u8]) -> String {
        crate::to_hex(&digest(data))
    }
}

// ---------------------------------------------------------------------------
// SHA-224 (FIPS 180-4: the §5.3.2 IV with §6.2.2 compression, 28-byte
// truncation) — the trojan password digest (trojan-gfw/trojan: the request
// header opens with hex(SHA224(password))).
// ---------------------------------------------------------------------------

pub mod sha224 {
    pub fn digest(data: &[u8]) -> [u8; 28] {
        let mut h: [u32; 8] = [
            0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7,
            0xbefa4fa4,
        ];
        for block in crate::sha2_pad(data).chunks(64) {
            crate::sha2_compress(&mut h, block);
        }
        let mut out = [0u8; 28];
        for i in 0..7 {
            out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
        }
        out
    }

    pub fn hex(data: &[u8]) -> String {
        crate::to_hex(&digest(data))
    }
}

// ---------------------------------------------------------------------------
// SHA-1 (FIPS 180-4) — needed for HKDF-SHA1 (the Shadowsocks subkey KDF)
// ---------------------------------------------------------------------------

pub mod sha1 {
    pub fn digest(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
        let mut msg = data.to_vec();
        let bitlen = (data.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bitlen.to_be_bytes());

        for block in msg.chunks(64) {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    block[4 * i],
                    block[4 * i + 1],
                    block[4 * i + 2],
                    block[4 * i + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
            for t in 0..80 {
                let (f, k) = match t {
                    0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                    20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                    _ => (b ^ c ^ d, 0xca62c1d6),
                };
                let tmp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(w[t]);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = tmp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for i in 0..5 {
            out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
        }
        out
    }
}

// ---------------------------------------------------------------------------
// MD5 (RFC 1321) — only used by EVP_BytesToKey (Shadowsocks password KDF)
// ---------------------------------------------------------------------------

pub mod md5 {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    pub fn digest(data: &[u8]) -> [u8; 16] {
        let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = data.to_vec();
        let bitlen = (data.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bitlen.to_le_bytes()); // MD5 pads length little-endian

        for block in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    block[4 * i],
                    block[4 * i + 1],
                    block[4 * i + 2],
                    block[4 * i + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
                b = b.wrapping_add(sum.rotate_left(S[i]));
                a = tmp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_le_bytes());
        }
        out
    }
}

// ---------------------------------------------------------------------------
// HMAC (RFC 2104 / vectors RFC 4231)
// ---------------------------------------------------------------------------

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hmac_bytes(
        &|d| sha256::digest(d).to_vec(),
        32,
        64,
        key,
        data,
    ));
    out
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out.copy_from_slice(&hmac_bytes(
        &|d| sha1::digest(d).to_vec(),
        20,
        64,
        key,
        data,
    ));
    out
}

fn hmac_bytes<F>(hash: &F, out_len: usize, block: usize, key: &[u8], data: &[u8]) -> Vec<u8>
where
    F: Fn(&[u8]) -> Vec<u8>,
{
    let mut k = vec![0u8; block];
    if key.len() > block {
        let d = hash(key);
        k[..d.len()].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = ipad;
    inner.extend_from_slice(data);
    let ih = hash(&inner);
    let mut outer = opad;
    outer.extend_from_slice(&ih);
    hash(&outer)[..out_len].to_vec()
}

// ---------------------------------------------------------------------------
// HKDF (RFC 5869)
// ---------------------------------------------------------------------------

pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let prk = hmac_sha256(salt, ikm);
    expand(&|k, d| hmac_sha256(k, d).to_vec(), 32, &prk, info, out_len)
}

/// Bare HKDF-SHA256 **expand phase** (RFC 5869 §2.3): a caller-supplied PRK
/// is stretched into `out_len` bytes of OKM with `info`. The TLS 1.3 key
/// schedule (see the `tls13` module below) works in exactly this shape —
/// HKDF-Extract is applied separately with per-stage salts and the `info`
/// blob is an encoded HkdfLabel — so it needs the expand half of
/// [`hkdf_sha256`] on its own. Implemented by the crate's one private
/// `expand` helper shared with `hkdf_sha256`/`hkdf_sha1` (no duplicated
/// HKDF logic).
pub fn hkdf_sha256_expand(prk: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    expand(&|k, d| hmac_sha256(k, d).to_vec(), 32, prk, info, out_len)
}

/// HKDF-SHA1 — the Shadowsocks AEAD session-subkey KDF (info = "ss-subkey").
pub fn hkdf_sha1(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let prk = hmac_sha1(salt, ikm);
    expand(&|k, d| hmac_sha1(k, d).to_vec(), 20, &prk, info, out_len)
}

fn expand<F>(hmac_fn: &F, hlen: usize, prk: &[u8], info: &[u8], out_len: usize) -> Vec<u8>
where
    F: Fn(&[u8], &[u8]) -> Vec<u8>,
{
    assert!(out_len <= 255 * hlen, "hkdf: requested too much output");
    let mut okm = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut input = t.clone();
        input.extend_from_slice(info);
        input.push(counter);
        t = hmac_fn(prk, &input);
        okm.extend_from_slice(&t);
        counter += 1;
    }
    okm.truncate(out_len);
    okm
}

// ---------------------------------------------------------------------------
// TLS 1.3 key schedule (RFC 8446 §7.1)
// ---------------------------------------------------------------------------

/// TLS 1.3 key-schedule helpers (RFC 8446 §7.1), SHA-256 only (Hash.length
/// = 32). RFC 8446 §7.1 defines, verbatim:
///
/// ```text
///    HKDF-Expand-Label(Secret, Label, Context, Length) =
///         HKDF-Expand(Secret, HkdfLabel, Length)
///
///    Where HkdfLabel is specified as:
///
///    struct {
///        uint16 length = Length;
///        opaque label<7..255> = "tls13 " + Label;
///        opaque context<0..255> = Context;
///    } HkdfLabel;
///
///    Derive-Secret(Secret, Label, Messages) =
///         HKDF-Expand-Label(Secret, Label,
///                           Transcript-Hash(Messages), Hash.length)
/// ```
///
/// ("0" in the schedule diagram is a string of Hash.length zero bytes;
/// HKDF-Extract takes Salt from the current secret state and IKM from the
/// new secret — RFC 8446 §7.1.) Every function here is validated against
/// the official RFC 8448 §3 "Simple 1-RTT Handshake" trace in the tests.
pub mod tls13 {
    use super::hkdf_sha256_expand;

    /// The `"tls13 "` prefix RFC 8446 §7.1 prepends to every label. The
    /// RFC's labels are all ASCII and carry no trailing NUL byte (§7.1).
    pub const LABEL_PREFIX: &[u8] = b"tls13 ";

    /// Encode the `HkdfLabel` struct of RFC 8446 §7.1 exactly as it goes on
    /// the wire (it *is* the HKDF-Expand `info` argument):
    ///
    /// ```text
    ///    struct {
    ///        uint16 length = Length;
    ///        opaque label<7..255> = "tls13 " + Label;
    ///        opaque context<0..255> = Context;
    ///    } HkdfLabel;
    /// ```
    ///
    /// Layout: u16be(out_len) || u8(6 + label.len()) || "tls13 " || label
    /// || u8(context.len()) || context. The label field must satisfy its
    /// <7..255> bound (i.e. `label` is non-empty) and `context` its
    /// <0..255> bound.
    pub fn encode_hkdf_label(label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
        assert!(
            out_len <= u16::MAX as usize,
            "tls13: HkdfLabel.length does not fit in uint16"
        );
        let full_label_len = LABEL_PREFIX.len() + label.len();
        assert!(
            (7..=255).contains(&full_label_len),
            "tls13: label field must be 7..255 bytes (\"tls13 \" + Label)"
        );
        assert!(context.len() <= 255, "tls13: context too long for HkdfLabel");
        let mut out = Vec::with_capacity(4 + full_label_len + context.len());
        out.extend_from_slice(&(out_len as u16).to_be_bytes());
        out.push(full_label_len as u8);
        out.extend_from_slice(LABEL_PREFIX);
        out.extend_from_slice(label);
        out.push(context.len() as u8);
        out.extend_from_slice(context);
        out
    }

    /// HKDF-Expand-Label (RFC 8446 §7.1): HKDF-Expand(Secret, HkdfLabel,
    /// Length) with the HkdfLabel wire encoding from [`encode_hkdf_label`].
    pub fn hkdf_expand_label(
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        out_len: usize,
    ) -> Vec<u8> {
        let info = encode_hkdf_label(label, context, out_len);
        hkdf_sha256_expand(secret, &info, out_len)
    }

    /// Derive-Secret (RFC 8446 §7.1): HKDF-Expand-Label(Secret, Label,
    /// Transcript-Hash(Messages), Hash.length) — so the output is always
    /// Hash.length = 32 bytes of SHA-256 output.
    ///
    /// NOTE: `transcript_hash` is the ALREADY-HASHED transcript. The caller
    /// computes it with [`crate::sha256::digest`] over the concatenation of
    /// the indicated handshake messages (type + length fields included,
    /// record layer headers excluded — RFC 8446 §7.1 Transcript-Hash). The
    /// tests pin this end-to-end against the RFC 8448 §3 trace, which
    /// publishes both the raw messages and the resulting hashes.
    pub fn derive_secret(secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        hkdf_expand_label(secret, label, transcript_hash, 32)
    }
}

// ---------------------------------------------------------------------------
// BLAKE2s (RFC 7693)
// ---------------------------------------------------------------------------

/// BLAKE2s — the 32-bit BLAKE2 hash/MAC (RFC 7693), landed as the S1b
/// primitive for the S2 WireGuard transport (Noise-IK hashing and the
/// keyed-MAC construction). Rotations are RIGHT (`rotate_right`, R1..R4
/// = 16, 12, 8, 7) — RFC 7693 §3.1 `>>>`, NOT the ChaCha family's left
/// rotations.
pub mod blake2s {
    /// Initialization vector (RFC 7693 §2.6 — the SHA-256 IV).
    const IV: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    /// Message-word schedule SIGMA (RFC 7693 §2.7), taken from the §2.7
    /// table AND cross-checked verbatim against the `sigma[10][16]` table
    /// of the blake2s.c reference source in RFC Appendix D — two
    /// independent in-document sources, never a from-memory transcription
    /// (record-0003 A1-F5 / D-0020: one mis-transcribed SIGMA[3][8] killed
    /// the crashed session's orphan while its short-input KATs still
    /// passed). Guarded mechanically in the test module: the row
    /// permutation check (structure), the full Appendix B round trace
    /// (function, round-exact), and the Appendix E self-test (function,
    /// 48 digests including keyed and lengths ≥ 31 bytes).
    pub(crate) const SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];

    /// One-shot BLAKE2s (RFC 7693 §3.3). `key` up to 32 bytes (empty =
    /// unkeyed); `out_len` 1..=32. When keyed, the zero-padded key block
    /// is d[0]; non-final blocks get t = (i+1)*64 over the global block
    /// index (key block included), the final block gets t = ll (+64 when
    /// keyed); an unkeyed empty message hashes one all-zero block, t = 0.
    pub fn hash(key: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
        assert!(key.len() <= 32, "blake2s: key too long");
        assert!((1..=32).contains(&out_len), "blake2s: bad out_len");
        let ll = data.len() as u64;
        let kk = key.len();
        let mut h = IV;
        // Parameter block p[0] = 0x0101kknn (RFC 7693 §2.5, §3.3).
        h[0] ^= 0x0101_0000 ^ ((kk as u32) << 8) ^ (out_len as u32);

        let keyed = kk > 0;
        let data_blocks = if data.is_empty() { 0 } else { (data.len() + 63) / 64 };
        let mut block = [0u8; 64];

        if keyed {
            block[..kk].copy_from_slice(key); // zero-padded to bb (§3.3)
            if data_blocks == 0 {
                // keyed empty message: the key block IS the final block.
                compress(&mut h, &block, ll + 64, true, None);
            } else {
                compress(&mut h, &block, 64, false, None);
            }
        }
        for (j, chunk) in data.chunks(64).enumerate() {
            block = [0u8; 64];
            block[..chunk.len()].copy_from_slice(chunk);
            let last = j + 1 == data_blocks;
            let t: u64 = if last {
                ll + if keyed { 64 } else { 0 }
            } else {
                (((keyed as usize) + j + 1) * 64) as u64
            };
            compress(&mut h, &block, t, last, None);
        }
        if !keyed && data_blocks == 0 {
            compress(&mut h, &[0u8; 64], 0, true, None);
        }

        // First out_len bytes of h, little-endian (§3.3).
        let mut out = Vec::with_capacity(out_len);
        for word in h.iter() {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.truncate(out_len);
        out
    }

    /// Unkeyed BLAKE2s-256.
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let v = hash(&[], data, 32);
        v.try_into().unwrap()
    }

    /// Unkeyed BLAKE2s-256 as lowercase hex.
    pub fn hex(data: &[u8]) -> String {
        crate::to_hex(&digest(data))
    }

    /// Keyed BLAKE2s-256 — RFC 7693's native MAC construction (the
    /// WireGuard `BLAKE2s(key, ..)` shape; keys are 32 bytes).
    pub fn mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
        let v = hash(key, data, 32);
        v.try_into().unwrap()
    }

    /// Compression function F (RFC 7693 §3.2). `trace` collects v[0..15]
    /// before round 0 and after each of the 10 rounds — the exact shape
    /// of the RFC's Appendix B trace; production passes `None`, so the
    /// trace test exercises the one and only compression code path.
    fn compress(
        h: &mut [u32; 8],
        block: &[u8; 64],
        t: u64,
        last: bool,
        mut trace: Option<&mut Vec<[u32; 16]>>,
    ) {
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u32; // low word of the offset counter
        v[13] ^= (t >> 32) as u32; // high word
        if last {
            v[14] = !v[14]; // f0 = ~0
        }
        if let Some(tr) = trace.as_deref_mut() {
            tr.push(v);
        }
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        for r in 0..10 {
            let s = SIGMA[r];
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
            if let Some(tr) = trace.as_deref_mut() {
                tr.push(v);
            }
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    /// Mixing function G (RFC 7693 §3.1) — rotations are RIGHT.
    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }

    /// Test-only: F over one block, returning (h', the 11 traced v states).
    #[cfg(test)]
    pub(crate) fn compress_round_trace(
        h: &[u32; 8],
        block: &[u8; 64],
        t: u64,
        last: bool,
    ) -> ([u32; 8], Vec<[u32; 16]>) {
        let mut hh = *h;
        let mut states = Vec::with_capacity(11);
        compress(&mut hh, block, t, last, Some(&mut states));
        (hh, states)
    }
}

// ---------------------------------------------------------------------------
// ChaCha20 (RFC 8439)
// ---------------------------------------------------------------------------

pub mod chacha20 {
    /// One ChaCha20 block: 64 bytes of keystream for (key, counter, nonce).
    pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
        let mut st = [0u32; 16];
        st[0] = 0x61707865;
        st[1] = 0x3320646e;
        st[2] = 0x79622d32;
        st[3] = 0x6b206574;
        for i in 0..8 {
            st[4 + i] =
                u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        st[12] = counter;
        for i in 0..3 {
            st[13 + i] = u32::from_le_bytes([
                nonce[4 * i],
                nonce[4 * i + 1],
                nonce[4 * i + 2],
                nonce[4 * i + 3],
            ]);
        }
        let init = st;
        for _ in 0..10 {
            quarter(&mut st, 0, 4, 8, 12);
            quarter(&mut st, 1, 5, 9, 13);
            quarter(&mut st, 2, 6, 10, 14);
            quarter(&mut st, 3, 7, 11, 15);
            quarter(&mut st, 0, 5, 10, 15);
            quarter(&mut st, 1, 6, 11, 12);
            quarter(&mut st, 2, 7, 8, 13);
            quarter(&mut st, 3, 4, 9, 14);
        }
        let mut out = [0u8; 64];
        for i in 0..16 {
            out[4 * i..4 * i + 4].copy_from_slice(&st[i].wrapping_add(init[i]).to_le_bytes());
        }
        out
    }

    pub(crate) fn quarter(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        st[a] = st[a].wrapping_add(st[b]);
        st[d] ^= st[a];
        st[d] = st[d].rotate_left(16);
        st[c] = st[c].wrapping_add(st[d]);
        st[b] ^= st[c];
        st[b] = st[b].rotate_left(12);
        st[a] = st[a].wrapping_add(st[b]);
        st[d] ^= st[a];
        st[d] = st[d].rotate_left(8);
        st[c] = st[c].wrapping_add(st[d]);
        st[b] ^= st[c];
        st[b] = st[b].rotate_left(7);
    }

    /// XOR `data` with the ChaCha20 keystream starting at `counter`.
    /// (RFC 8439 §2.5.2 layout: RFC 8439 nonces are 12 bytes.)
    pub fn xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
        let mut ctr = counter;
        for chunk in data.chunks_mut(64) {
            let ks = block(key, ctr, nonce);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
            ctr = ctr.wrapping_add(1);
        }
    }
}

/// HChaCha20 (draft-irtf-cfrg-xchacha §2.2): derive a 32-byte subkey from a
/// 16-byte nonce. No final addition of the initial state; output words
/// 0..3 and 12..15 serialized little-endian.
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut st = [0u32; 16];
    st[0] = 0x61707865;
    st[1] = 0x3320646e;
    st[2] = 0x79622d32;
    st[3] = 0x6b206574;
    for i in 0..8 {
        st[4 + i] =
            u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    for i in 0..4 {
        st[12 + i] = u32::from_le_bytes([
            nonce[4 * i],
            nonce[4 * i + 1],
            nonce[4 * i + 2],
            nonce[4 * i + 3],
        ]);
    }
    for _ in 0..10 {
        chacha20::quarter(&mut st, 0, 4, 8, 12);
        chacha20::quarter(&mut st, 1, 5, 9, 13);
        chacha20::quarter(&mut st, 2, 6, 10, 14);
        chacha20::quarter(&mut st, 3, 7, 11, 15);
        chacha20::quarter(&mut st, 0, 5, 10, 15);
        chacha20::quarter(&mut st, 1, 6, 11, 12);
        chacha20::quarter(&mut st, 2, 7, 8, 13);
        chacha20::quarter(&mut st, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[4 * i..4 * i + 4].copy_from_slice(&st[i].to_le_bytes());
        out[16 + 4 * i..20 + 4 * i].copy_from_slice(&st[12 + i].to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Poly1305 (RFC 8439 §2.5)
// ---------------------------------------------------------------------------

pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    // RFC 8439 clamp: r &= 0x0ffffffc0ffffffc0ffffffc0fffffff as ONE
    // 128-bit number over the little-endian key bytes (this clears bytes
    // 3,7,11,15 low nibbles and bytes 4,8,12 high bits — verified against
    // the RFC 8439 §2.5.2 worked example "Clamped r: 806d5400e52447c0…").
    let r128 = u128::from_le_bytes(key[0..16].try_into().unwrap())
        & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
    let r0 = r128 as u64;
    let r1 = (r128 >> 64) as u64;
    let s = u128::from_le_bytes(key[16..32].try_into().unwrap());

    // accumulator: h = h0 + h1·2^64 + h2·2^128, h < 2^130 and h < p between
    // blocks (h2 ≤ 3). p = 2^130 − 5, so only 2^130 (and higher powers that
    // reduce to it) may be folded — NEVER 2^128.
    let (mut h0, mut h1, mut h2): (u64, u64, u64) = (0, 0, 0);

    let mut i = 0;
    while i < msg.len() {
        let l = (msg.len() - i).min(16);
        let full = l == 16;
        // RFC 8439: n = le128(block) + 2^128 for full blocks; for a final
        // partial block n = le128(block || 0x01 || zeros).
        let (n0, n1, top) = if full {
            (
                u64::from_le_bytes(msg[i..i + 8].try_into().unwrap()),
                u64::from_le_bytes(msg[i + 8..i + 16].try_into().unwrap()),
                1u64,
            )
        } else {
            let mut pad = [0u8; 16];
            pad[..l].copy_from_slice(&msg[i..i + l]);
            pad[l] = 1;
            (
                u64::from_le_bytes(pad[0..8].try_into().unwrap()),
                u64::from_le_bytes(pad[8..16].try_into().unwrap()),
                0u64,
            )
        };
        // h += n + top·2^128 (exact limb-wise add)
        let (a, c1) = h0.overflowing_add(n0);
        h0 = a;
        let (b, c2) = h1.overflowing_add(n1);
        let (b, c3) = b.overflowing_add(c1 as u64);
        h1 = b;
        h2 += top + c2 as u64 + c3 as u64; // h2 ≤ 6 here

        // h = (h * r) mod p — schoolbook, 3 limbs × 2 limbs → 4+ limbs.
        // r < 2^127 (new clamp), so the top column can exceed 64 bits.
        let a0 = h0 as u128;
        let a1 = h1 as u128;
        let a2 = h2 as u128;
        let (r0b, r1b) = (r0 as u128, r1 as u128);
        let p00 = a0 * r0b;
        let c0 = p00 >> 64;
        let c1w = a0 * r1b + a1 * r0b + c0; // < 2^128
        let c2w = a1 * r1b + a2 * r0b + (c1w >> 64); // < 2^128
        let c3w = a2 * r1b + (c2w >> 64); // < 2^66 → may exceed 64 bits
        let s0 = p00 as u64;
        let s1 = c1w as u64;
        let s2 = c2w as u64;
        let s3 = (c3w & u64::MAX as u128) as u64;
        let hi3 = (c3w >> 64) as u64; // ≤ 3

        // fold mod p, only at 2^130 (≡ 5):
        //   s3·2^192 ≡ 5·s3·2^62 and hi3·2^256 ≡ 5·hi3·2^126 (mod p).
        // Each folded term can reach ~2^129, so it is split by position
        // into a part inside `lo` (< 2^128) and carries into `hi`.
        let mut lo: u128 = (s0 as u128) | ((s1 as u128) << 64);
        let mut hi: u128 = s2 as u128;

        // term 1: 5·s3·2^62
        let u = 5u128 * (s3 as u128); // < 2^67
        let pa = (u & 3) << 62; // < 2^64
        let w = u >> 2; // < 2^65
        let w_lo = w & u64::MAX as u128;
        let w_hi = w >> 64; // ≤ 1
        let (l1, c1) = lo.overflowing_add(pa);
        let (l2, c2) = l1.overflowing_add(w_lo << 64);
        lo = l2;
        hi += w_hi + c1 as u128 + c2 as u128;

        // term 2: 20·hi3·2^124 (= 5·hi3·2^126; hi3 ≤ 3 → < 2^128)
        let v = 20u128 * (hi3 as u128); // ≤ 60
        let (l3, c3) = lo.overflowing_add((v & 15) << 124);
        lo = l3;
        hi += (v >> 4) + c3 as u128;

        // now value = lo + hi·2^128 ≡ prod (mod p)
        while hi > 3 {
            let t = hi >> 2; // 2^130 units → ×5
            hi &= 3;
            let add = 5 * t;
            let (nl, ov) = lo.overflowing_add(add);
            lo = nl;
            if ov {
                hi += 1;
            }
        }
        // value = lo + hi·2^128 with hi ≤ 3 → value < 4·2^128 = 2^130.
        // p = 2^130 − 5 → value ≥ p only when hi == 3 and lo ≥ 2^128 − 5.
        if hi == 3 && lo >= u128::MAX - 4 {
            lo = lo.wrapping_add(5); // value − p
            hi = 0;
        }
        h0 = lo as u64;
        h1 = (lo >> 64) as u64;
        h2 = hi as u64;
        i += 16;
    }

    // h < p (fully reduced). tag = (h + s) mod 2^128.
    let tag = ((h0 as u128) | ((h1 as u128) << 64)).wrapping_add(s);
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 AEAD (RFC 8439 §2.8)
// ---------------------------------------------------------------------------

pub const POLY_TAG: usize = 16;

/// AEAD-encrypt: returns ciphertext || tag.
pub fn aead_chacha20poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let pk = poly_key(key, nonce);
    let mut ct = plaintext.to_vec();
    chacha20::xor(key, 1, nonce, &mut ct);
    let tag = poly1305(&pk, &mac_data(aad, &ct));
    let mut out = ct;
    out.extend_from_slice(&tag);
    out
}

/// AEAD-decrypt: constant-time tag check, then plaintext (without tag).
pub fn aead_chacha20poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ct_and_tag.len() < POLY_TAG {
        return Err("aead: truncated ciphertext");
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - POLY_TAG);
    let pk = poly_key(key, nonce);
    let expect = poly1305(&pk, &mac_data(aad, ct));
    if !ct_eq(&expect, tag) {
        return Err("aead: tag mismatch");
    }
    let mut pt = ct.to_vec();
    chacha20::xor(key, 1, nonce, &mut pt);
    Ok(pt)
}

/// XChaCha20-Poly1305: 24-byte nonce. First 16 bytes → HChaCha20 subkey;
/// effective nonce = 0x00000000 || nonce[16..24].
pub fn aead_xchacha20poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut sub = [0u8; 32];
    sub.copy_from_slice(&hchacha20(key, nonce[0..16].try_into().unwrap()));
    let n12 = zero_prefixed_nonce(&nonce[16..24]);
    aead_chacha20poly1305_encrypt(&sub, &n12, aad, plaintext)
}

pub fn aead_xchacha20poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let mut sub = [0u8; 32];
    sub.copy_from_slice(&hchacha20(key, nonce[0..16].try_into().unwrap()));
    let n12 = zero_prefixed_nonce(&nonce[16..24]);
    aead_chacha20poly1305_decrypt(&sub, &n12, aad, ct_and_tag)
}

fn zero_prefixed_nonce(last8: &[u8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(last8);
    n
}

fn poly_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let blk = chacha20::block(key, 0, nonce);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&blk[..32]);
    pk
}

/// RFC 8439 §2.8 MAC input: aad || pad16 || ct || pad16 || le64(len_aad) || le64(len_ct).
/// pad16 pads to a multiple of 16 — for an input that IS a multiple of 16
/// (including empty) it adds NOTHING. Indexing PAD16[len % 16..] instead
/// prepended 16 spurious zero bytes for every empty AAD — which is every
/// shadowsocks AEAD chunk — breaking wire compat with every reference
/// peer for chacha20/xchacha20 while passing the §2.8.2 vector (whose AAD
/// is 12 bytes). Found by the R-05 subprocess-oracle interop harness.
fn mac_data(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(aad.len() + ct.len() + 32);
    m.extend_from_slice(aad);
    m.extend_from_slice(&PAD16[..(16 - aad.len() % 16) % 16]);
    m.extend_from_slice(ct);
    m.extend_from_slice(&PAD16[..(16 - ct.len() % 16) % 16]);
    m.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    m.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    m
}

const PAD16: [u8; 16] = [0u8; 16];

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// AES (FIPS-197) — encryption only (GCM needs no block decryption)
// ---------------------------------------------------------------------------

pub(crate) mod aes {
    /// S-box generated from the GF(2^8) inverse + FIPS-197 affine transform
    /// (computed once, then cached — never transcribed by hand).
    fn sbox() -> &'static [u8; 256] {
        static SBOX: std::sync::OnceLock<[u8; 256]> = std::sync::OnceLock::new();
        SBOX.get_or_init(|| {
            let mut inv = [0u8; 256];
            for a in 1..256u16 {
                for b in 1..256u16 {
                    if gf_mul(a as u8, b as u8) == 1 {
                        inv[a as usize] = b as u8;
                        break;
                    }
                }
            }
            let mut box_ = [0u8; 256];
            for x in 0..256usize {
                let v = inv[x];
                let s = v
                    ^ v.rotate_left(1)
                    ^ v.rotate_left(2)
                    ^ v.rotate_left(3)
                    ^ v.rotate_left(4)
                    ^ 0x63;
                box_[x] = if x == 0 { 0x63 } else { s };
            }
            box_
        })
    }

    fn gf_mul(a: u8, b: u8) -> u8 {
        let mut a = a;
        let mut b = b;
        let mut p = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        p
    }

    pub struct Aes {
        pub round_keys: Vec<[u8; 16]>, // Nr+1 round keys
    }

    impl Aes {
        pub fn new(key: &[u8]) -> Aes {
            assert!(matches!(key.len(), 16 | 24 | 32), "aes: key size");
            let nk = key.len() / 4;
            let nr = nk + 6;
            let sbox = sbox();
            let mut w = [[0u8; 4]; 60]; // max 4*(Nr+1) words
            for i in 0..nk {
                w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
            }
            const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
            for i in nk..(4 * (nr + 1)) {
                let mut temp = w[i - 1];
                if i % nk == 0 {
                    // RotWord([a0,a1,a2,a3]) = [a1,a2,a3,a0], then SubWord
                    temp.rotate_left(1);
                    for b in temp.iter_mut() {
                        *b = sbox[*b as usize];
                    }
                    temp[0] ^= RCON[i / nk - 1];
                } else if nk > 6 && i % nk == 4 {
                    for b in temp.iter_mut() {
                        *b = sbox[*b as usize];
                    }
                }
                for j in 0..4 {
                    w[i][j] = w[i - nk][j] ^ temp[j];
                }
            }
            let mut round_keys = Vec::with_capacity(nr + 1);
            for r in 0..=(nr) {
                let mut rk = [0u8; 16];
                for i in 0..4 {
                    rk[4 * i..4 * i + 4].copy_from_slice(&w[4 * r + i]);
                }
                round_keys.push(rk);
            }
            Aes { round_keys }
        }

        pub fn encrypt_block(&self, block: &mut [u8; 16]) {
            let sbox = sbox();
            let nr = self.round_keys.len() - 1;
            add_round_key(block, &self.round_keys[0]);
            for r in 1..nr {
                // SubBytes
                for b in block.iter_mut() {
                    *b = sbox[*b as usize];
                }
                // ShiftRows
                shift_rows(block);
                // MixColumns
                mix_columns(block);
                add_round_key(block, &self.round_keys[r]);
            }
            for b in block.iter_mut() {
                *b = sbox[*b as usize];
            }
            shift_rows(block);
            add_round_key(block, &self.round_keys[nr]);
        }
    }

    fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
        for i in 0..16 {
            state[i] ^= rk[i];
        }
    }

    /// State is column-major: state[r + 4c] is row r, column c.
    fn shift_rows(state: &mut [u8; 16]) {
        let s = *state;
        // row 1: shift left 1
        for r in 1..4usize {
            for c in 0..4usize {
                state[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
            }
        }
    }

    fn mix_columns(state: &mut [u8; 16]) {
        for c in 0..4 {
            let col = [
                state[4 * c],
                state[4 * c + 1],
                state[4 * c + 2],
                state[4 * c + 3],
            ];
            state[4 * c] = gf_mul(col[0], 2) ^ gf_mul(col[1], 3) ^ col[2] ^ col[3];
            state[4 * c + 1] = col[0] ^ gf_mul(col[1], 2) ^ gf_mul(col[2], 3) ^ col[3];
            state[4 * c + 2] = col[0] ^ col[1] ^ gf_mul(col[2], 2) ^ gf_mul(col[3], 3);
            state[4 * c + 3] = gf_mul(col[0], 3) ^ col[1] ^ col[2] ^ gf_mul(col[3], 2);
        }
    }
}

// ---------------------------------------------------------------------------
// AES-GCM (NIST SP 800-38D)
// ---------------------------------------------------------------------------

pub mod gcm {
    use super::aes::Aes;
    use super::{ct_eq, POLY_TAG};

    const BLOCK: usize = 16;

    /// GF(2^128) multiplication per NIST SP 800-38D §6.3 (reflected-bit form).
    pub(crate) fn gmult(x: [u64; 2], y: [u64; 2]) -> [u64; 2] {
        let mut z = [0u64; 2];
        let mut v = y;
        for i in 0..128usize {
            // bit i of X counted from the MSB
            let bit = if i < 64 {
                (x[0] >> (63 - i)) & 1
            } else {
                (x[1] >> (127 - i)) & 1
            };
            if bit == 1 {
                z[0] ^= v[0];
                z[1] ^= v[1];
            }
            // V = V >> 1, with R = 0xe1 || 0^120 applied when LSB was set
            let lsb = v[1] & 1;
            v[1] = (v[1] >> 1) | ((v[0] & 1) << 63);
            v[0] >>= 1;
            if lsb == 1 {
                v[0] ^= 0xe100000000000000;
            }
        }
        z
    }

    fn be_blocks(data: &[u8]) -> Vec<[u64; 2]> {
        let padded = BLOCK - (data.len() % BLOCK);
        let mut d = data.to_vec();
        if padded != BLOCK {
            d.extend(std::iter::repeat(0u8).take(padded));
        }
        d.chunks(BLOCK)
            .map(|c| {
                [
                    u64::from_be_bytes(c[0..8].try_into().unwrap()),
                    u64::from_be_bytes(c[8..16].try_into().unwrap()),
                ]
            })
            .collect()
    }

    fn ghash(h: [u64; 2], aad: &[u8], ct: &[u8]) -> [u64; 2] {
        let mut y = [0u64; 2];
        for b in be_blocks(aad).into_iter().chain(be_blocks(ct)) {
            y[0] ^= b[0];
            y[1] ^= b[1];
            y = gmult(y, h);
        }
        // length block: bit lengths of aad and ct (big-endian u64s)
        let aad_bits = (aad.len() as u64) * 8;
        let ct_bits = (ct.len() as u64) * 8;
        let lb = [aad_bits, ct_bits];
        y[0] ^= lb[0];
        y[1] ^= lb[1];
        gmult(y, h)
    }

    fn inc32(b: &mut [u8; 16]) {
        let mut ctr = u32::from_be_bytes(b[12..16].try_into().unwrap());
        ctr = ctr.wrapping_add(1);
        b[12..16].copy_from_slice(&ctr.to_be_bytes());
    }

    pub fn encrypt(key: &[u8], iv: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        let aes = Aes::new(key);
        // H = E(K, 0^128)
        let hblk = enc_block(&aes, &[0u8; 16]);
        let h = [
            u64::from_be_bytes(hblk[0..8].try_into().unwrap()),
            u64::from_be_bytes(hblk[8..16].try_into().unwrap()),
        ];
        // J0 = IV || 0x00000001 (IV is 96 bits)
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        // CTR from inc32(J0)
        let mut ctr = j0;
        let mut ct = Vec::with_capacity(pt.len() + POLY_TAG);
        for chunk in pt.chunks(BLOCK) {
            inc32(&mut ctr);
            let ks = enc_block(&aes, &ctr);
            for (i, b) in chunk.iter().enumerate() {
                ct.push(b ^ ks[i]);
            }
        }
        let s = ghash(h, aad, &ct);
        // tag = E(K, J0) XOR S
        let e0 = enc_block(&aes, &j0);
        let s_bytes = [
            e0[0] ^ (s[0] >> 56) as u8,
            e0[1] ^ (s[0] >> 48) as u8,
            e0[2] ^ (s[0] >> 40) as u8,
            e0[3] ^ (s[0] >> 32) as u8,
            e0[4] ^ (s[0] >> 24) as u8,
            e0[5] ^ (s[0] >> 16) as u8,
            e0[6] ^ (s[0] >> 8) as u8,
            e0[7] ^ s[0] as u8,
            e0[8] ^ (s[1] >> 56) as u8,
            e0[9] ^ (s[1] >> 48) as u8,
            e0[10] ^ (s[1] >> 40) as u8,
            e0[11] ^ (s[1] >> 32) as u8,
            e0[12] ^ (s[1] >> 24) as u8,
            e0[13] ^ (s[1] >> 16) as u8,
            e0[14] ^ (s[1] >> 8) as u8,
            e0[15] ^ s[1] as u8,
        ];
        ct.extend_from_slice(&s_bytes);
        ct
    }

    pub fn decrypt(
        key: &[u8],
        iv: &[u8; 12],
        aad: &[u8],
        ct_tag: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if ct_tag.len() < POLY_TAG {
            return Err("gcm: truncated");
        }
        let (ct, tag) = ct_tag.split_at(ct_tag.len() - POLY_TAG);
        let aes = Aes::new(key);
        let hblk = enc_block(&aes, &[0u8; 16]);
        let h = [
            u64::from_be_bytes(hblk[0..8].try_into().unwrap()),
            u64::from_be_bytes(hblk[8..16].try_into().unwrap()),
        ];
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        // tag' = E(J0) ⊕ GHASH(H, aad, ct) — computed over the ciphertext
        // itself (never re-encrypt: that would double-apply CTR).
        let s = ghash(h, aad, ct);
        let e0 = enc_block(&aes, &j0);
        let mut expect = [0u8; 16];
        for i in 0..16 {
            let sb = if i < 8 {
                e0[i] ^ ((s[0] >> (56 - 8 * i)) as u8)
            } else {
                e0[i] ^ ((s[1] >> (120 - 8 * i)) as u8)
            };
            expect[i] = sb;
        }
        if !ct_eq(&expect, tag) {
            return Err("gcm: tag mismatch");
        }
        // CTR-decrypt with the same keystream as encryption
        let mut ctr = j0;
        let mut pt = Vec::with_capacity(ct.len());
        for chunk in ct.chunks(BLOCK) {
            inc32(&mut ctr);
            let ks = enc_block(&aes, &ctr);
            for (i, b) in chunk.iter().enumerate() {
                pt.push(b ^ ks[i]);
            }
        }
        Ok(pt)
    }

    fn enc_block(aes: &Aes, b: &[u8; 16]) -> [u8; 16] {
        let mut blk = *b;
        aes.encrypt_block(&mut blk);
        blk
    }
}

// ---------------------------------------------------------------------------
// AES-CFB128 (NIST SP 800-38A §6.3, Appendix F.3) — PRIVATE stream primitive
// ---------------------------------------------------------------------------
//
// Record-0003 A2-C4 (mechanical usage enforcement): raw CFB encrypt/decrypt
// types are NOT `pub` outside the authenticated wrapper module. CFB128 is
// unauthenticated and byte-malleable by design, so until a pub authenticated
// wrapper exists nothing outside this single-file crate may even name the
// primitive. Enforcement has two halves, verifiable independently:
// - compile failure: `cfb128` and its functions are `pub(crate)` — invisible
//   to every other crate in the workspace, so any external use cannot link;
// - CI audit: the `cfb_usage_audit` test at the bottom of this file fails if
//   ANY other workspace .rs file references `cfb` at all.
// A future consumer gets access ONLY through a pub wrapper API that itself
// authenticates; enabling one means extending that audit's allowlist with a
// justification comment + a DECISIONS.md record — the visible, journaled
// path (same discipline as holo-util's rand_split_audit).
pub(crate) mod cfb128 {
    use super::aes::Aes;

    fn enc_block(aes: &Aes, b: &[u8; 16]) -> [u8; 16] {
        let mut blk = *b;
        aes.encrypt_block(&mut blk);
        blk
    }

    // S1 scope = primitive + enforcement; the consumer (the authenticated
    // wrapper) arrives later, so a non-test build legitimately sees these
    // two functions as dead code. It is the cfb_usage_audit test — not
    // reachability — that keeps usage honest.
    #[cfg_attr(not(test), allow(dead_code))]
    /// CFB128 encryption in place (SP 800-38A §6.3): O = E_K(C_prev);
    /// C_i = P_i XOR leftmost_bytes(O). Stream mode — arbitrary lengths;
    /// a partial final block consumes only its own bytes of the keystream
    /// block. AES *encryption* is used in both directions; `iv` seeds the
    /// 16-byte feedback register.
    pub(crate) fn encrypt(aes: &Aes, iv: &[u8; 16], data: &mut [u8]) {
        let mut prev = *iv;
        for chunk in data.chunks_mut(16) {
            let out = enc_block(aes, &prev);
            for (i, b) in chunk.iter_mut().enumerate() {
                *b ^= out[i];
            }
            // chunk now holds C_i — feed it back (full blocks only; a
            // partial final chunk ends the loop).
            if chunk.len() == 16 {
                prev.copy_from_slice(chunk);
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    /// CFB128 decryption in place: P_i = C_i XOR E_K(C_{i-1}). The feedback
    /// is the *received* ciphertext, so it must be captured BEFORE the
    /// in-place XOR overwrites the block with plaintext.
    pub(crate) fn decrypt(aes: &Aes, iv: &[u8; 16], data: &mut [u8]) {
        let mut prev = *iv;
        for chunk in data.chunks_mut(16) {
            let out = enc_block(aes, &prev);
            if chunk.len() == 16 {
                prev.copy_from_slice(chunk); // still C_i here — snapshot first
            }
            for (i, b) in chunk.iter_mut().enumerate() {
                *b ^= out[i];
            }
        }
    }
}

// ---------------------------------------------------------------------------
// EVP_BytesToKey (OpenSSL) — the Shadowsocks password KDF (MD5, count=1)
// ---------------------------------------------------------------------------

pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut input = prev.clone();
        input.extend_from_slice(password);
        prev = md5::digest(&input).to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

pub fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

pub fn from_hex(s: &str) -> Vec<u8> {
    let s = s.trim();
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

// ---------------------------------------------------------------------------
// tests — official vectors
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Minimal big-integer arithmetic (support layer for RSA, below)
// ---------------------------------------------------------------------------

/// Minimal big-unsigned-integer arithmetic over little-endian `Vec<u64>`
/// limbs, with Montgomery multiplication (CIOS) and modular exponentiation.
/// Octet-string conversion follows RFC 8017 §4.1/§4.2 (`os2ip`/`i2osp`,
/// big-endian). Limb vectors are kept trimmed — the integer zero is the
/// EMPTY vector.
///
/// CONSTANT-TIME STATUS — RECORDED DECISION (A3-C6/F13 bar): every operation
/// in this module processes PUBLIC data only — signatures, public keys, the
/// exponent e, message hashes and salts are all attacker-visible in the
/// verification path — so variable-time behaviour (bit-branching `mont_pow`,
/// the data-dependent final subtraction, the operand-shape-dependent `rem`)
/// is an ACCEPTED RISK for this stage, not an oversight. No secret-operand
/// operation is in scope here. A future consumer that routes SECRET operands
/// through this module (e.g. S2 client-side operations holding RSA private
/// keys) MUST treat constant-time execution as its own requirement; this
/// code does not provide it.
pub mod bignum {
    use std::cmp::Ordering;

    /// Drop leading (most significant) zero limbs.
    fn trim(mut v: Vec<u64>) -> Vec<u64> {
        while v.last() == Some(&0) {
            v.pop();
        }
        v
    }

    /// RFC 8017 §4.2 OS2IP: big-endian octet string → integer (limbs LE).
    pub fn os2ip(bytes: &[u8]) -> Vec<u64> {
        let mut out = vec![0u64; (bytes.len() + 7) / 8];
        for (i, b) in bytes.iter().rev().enumerate() {
            out[i / 8] |= (*b as u64) << (8 * (i % 8));
        }
        out
    }

    /// RFC 8017 §4.1 I2OSP: integer → big-endian octet string of exactly
    /// `len` octets; `Err` ("integer too large") when the value does not fit.
    pub fn i2osp(x: &[u64], len: usize) -> Result<Vec<u8>, &'static str> {
        if bit_len(x).div_ceil(8) > len {
            return Err("i2osp: integer too large");
        }
        let mut out = vec![0u8; len];
        for (i, b) in out.iter_mut().rev().enumerate() {
            *b = if i / 8 < x.len() {
                (x[i / 8] >> (8 * (i % 8))) as u8
            } else {
                0
            };
        }
        Ok(out)
    }

    /// Number of significant bits (0 for the zero integer).
    pub fn bit_len(x: &[u64]) -> usize {
        match x.iter().rposition(|&l| l != 0) {
            None => 0,
            Some(top) => 64 * top + (64 - x[top].leading_zeros() as usize),
        }
    }

    /// Three-way compare (operands are trimmed first, so leading zero limbs
    /// and the empty-vector zero compare correctly).
    pub fn cmp(a: &[u64], b: &[u64]) -> Ordering {
        let (a, b) = (trim(a.to_vec()), trim(b.to_vec()));
        if a.len() != b.len() {
            return a.len().cmp(&b.len());
        }
        for i in (0..a.len()).rev() {
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        Ordering::Equal
    }

    /// a + b.
    pub fn add(a: &[u64], b: &[u64]) -> Vec<u64> {
        let n = a.len().max(b.len()) + 1;
        let mut out = Vec::with_capacity(n);
        let mut carry = 0u64;
        for i in 0..n {
            let x = *a.get(i).unwrap_or(&0) as u128;
            let y = *b.get(i).unwrap_or(&0) as u128;
            let s = x + y + carry as u128;
            out.push(s as u64);
            carry = (s >> 64) as u64;
        }
        trim(out)
    }

    /// a − b. Returns `None` on underflow (a < b) — the documented choice:
    /// callers that cannot underflow (`rem`, the Montgomery final subtract)
    /// use guarded/`expect` calls, verification code maps it to errors.
    pub fn sub(a: &[u64], b: &[u64]) -> Option<Vec<u64>> {
        if cmp(a, b) == Ordering::Less {
            return None;
        }
        let n = a.len().max(b.len());
        let mut out = Vec::with_capacity(n);
        let mut borrow = 0u64;
        for i in 0..n {
            let x = *a.get(i).unwrap_or(&0);
            let y = *b.get(i).unwrap_or(&0);
            let (d1, br1) = x.overflowing_sub(y);
            let (d2, br2) = d1.overflowing_sub(borrow);
            out.push(d2);
            borrow = (br1 as u64) | (br2 as u64);
        }
        debug_assert_eq!(borrow, 0, "sub: inputs checked, borrow must cancel");
        Some(trim(out))
    }

    /// Schoolbook multiplication with u128 products. No u128 overflow is
    /// possible: the accumulate step is bounded by (2^64−1)² + 2·(2^64−1)
    /// = 2^128 − 1 (same argument as Poly1305 above).
    pub fn mul(a: &[u64], b: &[u64]) -> Vec<u64> {
        if a.is_empty() || b.is_empty() {
            return Vec::new();
        }
        let mut out = vec![0u64; a.len() + b.len()];
        for (i, &ai) in a.iter().enumerate() {
            let mut carry: u128 = 0;
            for (j, &bj) in b.iter().enumerate() {
                let cur = (out[i + j] as u128) + (ai as u128) * (bj as u128) + carry;
                out[i + j] = cur as u64;
                carry = cur >> 64;
            }
            let mut idx = i + b.len();
            while carry > 0 {
                let cur = (out[idx] as u128) + carry;
                out[idx] = cur as u64;
                carry = cur >> 64;
                idx += 1;
            }
        }
        trim(out)
    }

    /// a mod m via MSB-first binary long division, O(bits(a)·limbs(m)).
    /// Used once per `modpow` call for base reduction — not on hot loops.
    /// `m` must be nonzero.
    pub fn rem(a: &[u64], m: &[u64]) -> Vec<u64> {
        let m = trim(m.to_vec());
        debug_assert!(!m.is_empty(), "rem: zero modulus");
        let a = trim(a.to_vec());
        if cmp(&a, &m) == Ordering::Less {
            return a;
        }
        let mut r: Vec<u64> = Vec::new();
        for i in (0..bit_len(&a)).rev() {
            let bit = (a[i / 64] >> (i % 64)) & 1;
            // r = 2·r + bit (MSB-first shift-add)
            let mut carry = bit;
            for limb in r.iter_mut() {
                let next = (*limb << 1) | carry;
                carry = *limb >> 63;
                *limb = next;
            }
            if carry != 0 {
                r.push(carry);
            }
            r = trim(r);
            if cmp(&r, &m) != Ordering::Less {
                r = sub(&r, &m).expect("rem: r < 2m ⇒ single subtract cannot underflow");
            }
        }
        r
    }

    /// Montgomery context number n0′ = −n⁻¹ mod 2^64 for an odd modulus
    /// (read from n[0] once per modulus). Newton iteration on the low bits:
    /// if x ≡ n0⁻¹ (mod 2^m) then x·(2 − n0·x) ≡ n0⁻¹ (mod 2^2m); seed
    /// x = 1 (correct mod 2 because n0 is odd) and double the precision six
    /// times to reach mod 2^64, then negate.
    pub fn montgomery_context(n: &[u64]) -> u64 {
        let n0 = *n.first().expect("montgomery_context: empty modulus");
        debug_assert!(n0 & 1 == 1, "Montgomery requires an odd modulus");
        let mut x: u64 = 1;
        for _ in 0..6 {
            x = x.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(x)));
        }
        x.wrapping_neg()
    }

    /// Coarse Integrated Operand Scanning (CIOS) Montgomery multiplication
    /// (Koç/Acar/Kaliski): returns a·b·R⁻¹ mod n for a, b < n, with
    /// R = 2^(64·k) and k = limbs of the (odd, normalized) modulus n.
    /// Every per-limb accumulation runs in u128 with the carry split by
    /// shift/mask, so nothing overflows (max intermediate
    /// (2^64−1)² + 2·(2^64−1) = 2^128 − 1).
    ///
    /// FINAL-CARRY-LIMB PITFALL (documented): after the last outer
    /// iteration the accumulator T — kept as k+1 limbs, with t[k+1] as the
    /// extra carry slot a naive k-limb layout loses — satisfies T < 2n and
    /// may still be ≥ n. Exactly ONE conditional subtraction of n brings it
    /// below n; T < 2n is what makes a single subtract sufficient.
    pub fn mont_mul(a: &[u64], b: &[u64], n: &[u64], n0p: u64) -> Vec<u64> {
        let k = n.len();
        debug_assert!(k > 0, "mont_mul: empty modulus");
        debug_assert!(n[k - 1] != 0, "mont_mul: modulus must be normalized");
        debug_assert!(n[0] & 1 == 1, "mont_mul: modulus must be odd");
        let ap = trim(a.to_vec());
        let bp = trim(b.to_vec());
        debug_assert!(cmp(&ap, n) == Ordering::Less, "a >= n");
        debug_assert!(cmp(&bp, n) == Ordering::Less, "b >= n");
        let at = |i: usize| *ap.get(i).unwrap_or(&0);
        let bt = |i: usize| *bp.get(i).unwrap_or(&0);

        let mut t = vec![0u64; k + 2];
        for i in 0..k {
            // product-and-accumulate: t += a·b[i]
            let mut c: u64 = 0;
            let bi = bt(i);
            for j in 0..k {
                let v = (at(j) as u128) * (bi as u128) + (t[j] as u128) + (c as u128);
                t[j] = v as u64;
                c = (v >> 64) as u64;
            }
            let v = (t[k] as u128) + (c as u128);
            t[k] = v as u64;
            t[k + 1] = (v >> 64) as u64;

            // reduction: t += m·n, then shift one whole limb down
            let m = t[0].wrapping_mul(n0p);
            let v = (t[0] as u128) + (m as u128) * (n[0] as u128);
            t[0] = v as u64;
            let mut c2 = (v >> 64) as u64;
            for j in 1..k {
                let v = (t[j] as u128) + (m as u128) * (n[j] as u128) + (c2 as u128);
                t[j - 1] = v as u64;
                c2 = (v >> 64) as u64;
            }
            let v = (t[k] as u128) + (c2 as u128);
            t[k - 1] = v as u64;
            c2 = (v >> 64) as u64;
            t[k] = t[k + 1] + c2; // both ≤ 1 ⇒ no overflow
            t[k + 1] = 0;
        }

        // T = t[0..=k] is < 2n: subtract n once if T ≥ n. (T == 0 compares
        // Less because n[k−1] ≠ 0, so the zero case never "subtracts".)
        let mut ge = Ordering::Equal;
        for i in (0..=k).rev() {
            let ti = t[i];
            let ni = if i < k { n[i] } else { 0 };
            if ti != ni {
                ge = ti.cmp(&ni);
                break;
            }
        }
        if ge != Ordering::Less {
            let mut borrow = 0u64;
            for i in 0..=k {
                let ni = if i < k { n[i] } else { 0 };
                let (d1, b1) = t[i].overflowing_sub(ni);
                let (d2, b2) = d1.overflowing_sub(borrow);
                t[i] = d2;
                borrow = (b1 as u64) | (b2 as u64);
            }
            debug_assert_eq!(borrow, 0, "T < 2n ⇒ single subtract must cancel");
        }
        trim(t[..k].to_vec())
    }

    /// x + x mod n for x < n (helper for building R mod n / R² mod n:
    /// x < n ⇒ 2x < 2n, one conditional subtraction suffices).
    fn double_mod(x: &[u64], n: &[u64]) -> Vec<u64> {
        let s = add(x, x);
        if cmp(&s, n) == Ordering::Less {
            s
        } else {
            sub(&s, n).expect("double_mod: s < 2n ⇒ single subtract cannot underflow")
        }
    }

    /// Modular exponentiation base^exp mod modulus, MSB-first square-and-
    /// multiply over Montgomery form (the task-spec API name). `ctx` is the
    /// Montgomery context number `montgomery_context(n)` — computed once per
    /// modulus by the caller (see `modpow` for the one-call convenience
    /// wrapper). `base` may be any size (reduced first); `exp` is walked
    /// bit-by-bit with a plain branch — see the module-level constant-time
    /// note (public-operand operation, ACCEPTED RISK). Requirements: modulus
    /// odd and > 1 (any RSA modulus n = p·q of odd primes qualifies).
    pub fn mont_pow(x: &[u64], e: &[u64], n: &[u64], ctx: u64) -> Vec<u64> {
        let n = trim(n.to_vec());
        debug_assert!(!n.is_empty(), "mont_pow: zero modulus");
        debug_assert!(n[0] & 1 == 1, "mont_pow: odd modulus required (Montgomery)");
        if n == vec![1u64] {
            return Vec::new(); // x mod 1 == 0
        }
        let e = trim(e.to_vec());
        if e.is_empty() {
            return vec![1u64]; // anything^0 == 1 mod n, n > 1
        }
        let x_r = rem(x, &n);
        let k = n.len();
        let n0p = ctx;
        // R mod n and R² mod n, by 64·k doublings each.
        let mut r_mod_n = vec![1u64];
        for _ in 0..64 * k {
            r_mod_n = double_mod(&r_mod_n, &n);
        }
        let mut r2_mod_n = r_mod_n.clone();
        for _ in 0..64 * k {
            r2_mod_n = double_mod(&r2_mod_n, &n);
        }
        let x_mont = mont_mul(&x_r, &r2_mod_n, &n, n0p);
        let mut acc = mont_mul(&[1u64], &r2_mod_n, &n, n0p); // 1 in Montgomery form
        for i in (0..bit_len(&e)).rev() {
            acc = mont_mul(&acc, &acc, &n, n0p);
            if (e[i / 64] >> (i % 64)) & 1 == 1 {
                acc = mont_mul(&acc, &x_mont, &n, n0p);
            }
        }
        // Leave Montgomery form: acc·1·R⁻¹ mod n.
        let mut one = vec![0u64; k];
        one[0] = 1;
        mont_mul(&acc, &one, &n, n0p)
    }

    /// Convenience wrapper: `modpow(base, exp, modulus)` computes the
    /// Montgomery context itself and delegates to `mont_pow`. Kept because
    /// the RSA verify path (§8.1.2/§8.2.2 step 2b, RSAVP1) uses it.
    pub fn modpow(base: &[u64], exp: &[u64], modulus: &[u64]) -> Vec<u64> {
        let n = trim(modulus.to_vec());
        debug_assert!(!n.is_empty(), "modpow: zero modulus");
        mont_pow(base, exp, &n, montgomery_context(&n))
    }
}

// ---------------------------------------------------------------------------
// RSA signature verification — RSASSA-PKCS1-v1_5 + RSASSA-PSS, SHA-256 only
// (RFC 8017 §8.1.2, §8.2.2, §9.1, §9.2). Verify-only by design: the HoloNet
// engine never signs, so no CRT / private-key code exists here.
// ---------------------------------------------------------------------------

pub mod rsa {
    use super::bignum;
    use super::sha256;
    use crate::ct_eq;
    use std::cmp::Ordering;

    /// hLen for SHA-256.
    const H_LEN: usize = 32;
    /// EMSA-PSS trailer field octet (RFC 8017 §9.1 note 1, step 12 / step 4).
    const PSS_TRAILER: u8 = 0xbc;

    /// DER encoding T of the SHA-256 DigestInfo WITHOUT the hash octets —
    /// RFC 8017 §9.2 note 1: "SHA-256: (0x)30 31 30 0d 06 09 60 86 48 01 65
    /// 03 04 02 01 05 00 04 20 || H". Copied verbatim from the fetched RFC
    /// text and cross-checked byte-for-byte against a hand-assembled
    /// SEQUENCE{SEQUENCE{OID 2.16.840.1.101.3.4.2.1, NULL}, OCTET STRING(32)}
    /// in the Python cross-check (bignum_report.md).
    pub const DIGEST_INFO_SHA256: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x01, 0x05, 0x00, 0x04, 0x20,
    ];

    /// tLen = len(T): 19 prefix bytes + 32 hash bytes.
    const T_LEN: usize = DIGEST_INFO_SHA256.len() + H_LEN;

    /// Common §8.1.2/§8.2.2 step 1 length checking + RSAVP1 (§5.2.2) range
    /// check: non-empty odd modulus, signature exactly k octets,
    /// representative s < n. Returns (n, s, k).
    fn public_key_checks(
        n: &[u8],
        e: &[u8],
        sig: &[u8],
    ) -> Result<(Vec<u64>, Vec<u64>, usize), &'static str> {
        if n.is_empty() {
            return Err("rsa: empty modulus");
        }
        if n[n.len() - 1] & 1 == 0 {
            return Err("rsa: modulus must be odd");
        }
        // Degenerate-exponent guard (gate-0004 A2-C1): an attacker-supplied
        // key with e = 1 (or e = 0/2) would otherwise "verify" sig = EM
        // verbatim. RFC 8017 §3.1 requires e to be an odd integer ≥ 3.
        let e_big = bignum::os2ip(e);
        if bignum::cmp(&e_big, &[3]) == Ordering::Less || e[e.len() - 1] & 1 == 0 {
            return Err("rsa: public exponent must be an odd integer >= 3");
        }
        if sig.len() != n.len() {
            return Err("rsa: signature length != modulus length");
        }
        let n_big = bignum::os2ip(n);
        let s = bignum::os2ip(sig);
        if bignum::cmp(&s, &n_big) != Ordering::Less {
            return Err("rsa: signature representative out of range");
        }
        Ok((n_big, s, n.len()))
    }

    /// RSASSA-PKCS1-v1_5-VERIFY (RFC 8017 §8.2.2) for SHA-256. `n`/`e` are
    /// the big-endian modulus/exponent, `message_hash` is H = Hash(M) (32
    /// bytes; the caller hashes, §9.2 step 1 embeds it in DigestInfo), and
    /// `sig` is S. Distinct error string per failure stage.
    pub fn verify_pkcs1_v1_5_sha256(
        n: &[u8],
        e: &[u8],
        message_hash: &[u8],
        sig: &[u8],
    ) -> Result<(), &'static str> {
        let (n_big, s, k) = public_key_checks(n, e, sig)?;
        if message_hash.len() != H_LEN {
            return Err("rsa: expected a 32-byte SHA-256 message hash");
        }
        // §8.2.2 step 2b: RSAVP1 — m = s^e mod n.
        let m = bignum::modpow(&s, &bignum::os2ip(e), &n_big);
        // §8.2.2 step 2c: EM = I2OSP(m, k).
        let em = bignum::i2osp(&m, k).map_err(|_| "rsa: integer too large")?;
        // §8.2.2 step 3: EM' = EMSA-PKCS1-V1_5-ENCODE(M, k) (§9.2):
        //   EM = 0x00 || 0x01 || PS (0xff × (k − tLen − 3), ≥ 8) || 0x00 || T
        if k < T_LEN + 11 {
            return Err("rsa: modulus too short for PKCS#1 v1.5");
        }
        let mut em_prime = Vec::with_capacity(k);
        em_prime.push(0x00);
        em_prime.push(0x01);
        em_prime.extend(std::iter::repeat(0xff).take(k - T_LEN - 3));
        em_prime.push(0x00);
        em_prime.extend_from_slice(&DIGEST_INFO_SHA256);
        em_prime.extend_from_slice(message_hash);
        debug_assert_eq!(em_prime.len(), k);
        // §8.2.2 step 4: compare EM and EM' (constant-time byte compare).
        if ct_eq(&em, &em_prime) {
            Ok(())
        } else {
            Err("rsa: PKCS#1 v1.5 encoded message mismatch")
        }
    }

    /// RSASSA-PSS-VERIFY (RFC 8017 §8.1.2) with EMSA-PSS-VERIFY (§9.1.2) and
    /// MGF1-SHA256, for SHA-256. `salt_len` is the sLen parameter — the
    /// verifier must be configured with the signer's salt length (typical:
    /// hLen = 32 or 0). `message_hash` is H = Hash(M) (32 bytes). Distinct
    /// error string per failure stage.
    pub fn verify_pss_sha256(
        n: &[u8],
        e: &[u8],
        salt_len: usize,
        message_hash: &[u8],
        sig: &[u8],
    ) -> Result<(), &'static str> {
        let (n_big, s, _k) = public_key_checks(n, e, sig)?;
        if message_hash.len() != H_LEN {
            return Err("rsa: expected a 32-byte SHA-256 message hash");
        }
        // §8.1.2 step 2b: RSAVP1 — m = s^e mod n.
        let m = bignum::modpow(&s, &bignum::os2ip(e), &n_big);
        // §8.1.2 step 2c: EM = I2OSP(m, emLen), emLen = ⌈(modBits − 1)/8⌉ —
        // emLen is k − 1 when modBits − 1 is divisible by 8, k otherwise.
        let mod_bits = bignum::bit_len(&n_big);
        let em_bits = mod_bits - 1;
        let em_len = em_bits.div_ceil(8);
        let em = bignum::i2osp(&m, em_len).map_err(|_| "rsa: integer too large")?;

        // EMSA-PSS-VERIFY (§9.1.2), hLen = 32:
        // step 3: emLen ≥ hLen + sLen + 2.
        if em_len < H_LEN + salt_len + 2 {
            return Err("rsa/pss: encoded message too short for salt length");
        }
        // step 4: rightmost octet is the 0xbc trailer.
        if em[em_len - 1] != PSS_TRAILER {
            return Err("rsa/pss: bad trailer byte (not 0xbc)");
        }
        // step 5: maskedDB = leftmost emLen − hLen − 1 octets, H the next 32.
        let db_len = em_len - H_LEN - 1;
        let h = &em[db_len..db_len + H_LEN];
        // step 6: the leftmost 8·emLen − emBits bits of maskedDB must be zero.
        let top_bits = 8 * em_len - em_bits;
        debug_assert!(top_bits < 8);
        if top_bits > 0 && em[0] >> (8 - top_bits) != 0 {
            return Err("rsa/pss: leftmost bits of maskedDB not zero");
        }
        // steps 7–8: DB = maskedDB xor MGF1(H, emLen − hLen − 1).
        let db_mask = mgf1_sha256(h, db_len);
        let mut db: Vec<u8> = em[..db_len]
            .iter()
            .zip(db_mask)
            .map(|(x, y)| x ^ y)
            .collect();
        // step 9: set the same leftmost bits of DB to zero.
        if top_bits > 0 {
            db[0] &= 0xff >> top_bits;
        }
        // step 10: the emLen − hLen − sLen − 2 leftmost octets are zero and
        // the octet at position emLen − hLen − sLen − 1 (leftmost = 1) is 0x01.
        let ps_len = em_len - H_LEN - salt_len - 2;
        if db[..ps_len].iter().any(|&b| b != 0) {
            return Err("rsa/pss: DB padding zeros corrupted");
        }
        if db[ps_len] != 0x01 {
            return Err("rsa/pss: DB separator byte (0x01) missing");
        }
        // step 11: salt = last sLen octets of DB.
        let salt = &db[db_len - salt_len..];
        // steps 12–13: H' = Hash(0x00…00 (8 octets) || mHash || salt).
        let mut m_prime = Vec::with_capacity(8 + H_LEN + salt_len);
        m_prime.extend_from_slice(&[0u8; 8]);
        m_prime.extend_from_slice(message_hash);
        m_prime.extend_from_slice(salt);
        let h_prime = sha256::digest(&m_prime);
        // step 14: H = H' ?
        if ct_eq(&h_prime, h) {
            Ok(())
        } else {
            Err("rsa/pss: recomputed H' does not match H")
        }
    }

    /// MGF1 with SHA-256 (RFC 8017 B.2.1): plain SHA-256 over
    /// `seed || counter` (32-bit big-endian counter), concatenated and
    /// truncated — NOT HMAC.
    fn mgf1_sha256(seed: &[u8], mask_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(mask_len + H_LEN);
        let mut counter: u32 = 0;
        while out.len() < mask_len {
            let mut input = Vec::with_capacity(seed.len() + 4);
            input.extend_from_slice(seed);
            input.extend_from_slice(&counter.to_be_bytes());
            out.extend_from_slice(&sha256::digest(&input));
            counter = counter.wrapping_add(1);
        }
        out.truncate(mask_len);
        out
    }
}



// ---------------------------------------------------------------------------
// Workspace grep-audit — record-0003 A2-C4 mechanical enforcement (cfb half)
// ---------------------------------------------------------------------------

/// The raw CFB128 primitive must stay private (record-0003 A2-C4: raw CFB
/// encrypt/decrypt types are not pub outside the authenticated wrapper
/// module). Compile-failure half: `cfb128` and its functions are
/// `pub(crate)` in this single-file crate, so no other crate can name them
/// at all. This test is the audit half: ANY `cfb` reference (case-
/// insensitive) in any other workspace .rs file fails CI. When the pub
/// authenticated wrapper arrives, its consumer files extend ALLOWLIST
/// below — each entry with a justification comment and a DECISIONS.md
/// record, the visible journaled path (same pattern as holo-util's
/// rand_split_audit, gate-0001 A2-C3).
#[cfg(test)]
mod cfb_audit {
    use std::path::{Path, PathBuf};

    /// Paths relative to the workspace root where `cfb` may legitimately
    /// appear. Exactly one entry: this file (primitive + KAT tests + this
    /// audit). Extend ONLY with a justification + DECISIONS.md record.
    const ALLOWLIST: &[&str] = &["crates/holo-crypto/src/lib.rs"];

    fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return,
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue; // hidden dirs (.git, .cargo)
            }
            if p.is_dir() {
                if name == "target" {
                    continue; // build artifacts
                }
                collect_rs(&p, out);
            } else if name.ends_with(".rs") {
                out.push(p);
            }
        }
    }

    /// Matches of "cfb" that sit WHOLLY inside a run of hexadecimal
    /// characters at least `HEX_RUN` long are DATA, not code: protocol/DER
    /// test fixtures embed certificates and vectors as hex `&str`
    /// constants, and chance alone places "cfb" inside those nibble
    /// streams (D-0037: three spki.rs cert fixtures tripped the raw
    /// substring scan at lib.rs:436/439/444 of the merged tree). Real CODE
    /// references always carry non-hex context (`::`, `_`, `mod`, a space)
    /// and can never satisfy this predicate, so audit sensitivity is
    /// preserved: every non-hex occurrence — including comments — still
    /// trips the audit. Threshold 12: the shortest real identifier-shaped
    /// false positive would be a 12+-char hex-only token, which no Rust
    /// naming style produces and no fixture snippet shorter than a DER
    /// span carries.
    const HEX_RUN: usize = 12;

    fn match_in_hex(line: &str, idx: usize, len: usize) -> bool {
        let bytes = line.as_bytes();
        let hex = |b: u8| b.is_ascii_hexdigit();
        let mut start = idx;
        while start > 0 && hex(bytes[start - 1]) {
            start -= 1;
        }
        let mut end = idx + len;
        while end < bytes.len() && hex(bytes[end]) {
            end += 1;
        }
        end - start >= HEX_RUN
    }

    /// True when the line contains "cfb" OUTSIDE a long hex run — i.e. in
    /// code context (imports, paths, `mod cfb128`, comments). All-hex
    /// matches are fixture DATA and are ignored (D-0037).
    fn line_has_code_context_cfb(line: &str) -> bool {
        let needle = "cfb";
        let mut pos = 0;
        while let Some(off) = line[pos..].find(needle) {
            let at = pos + off;
            if !match_in_hex(line, at, needle.len()) {
                return true;
            }
            pos = at + needle.len();
        }
        false
    }

    /// No exemptions beyond the allowlist — not even integration-test
    /// directories: an unauthenticated raw-CFB reference is a violation
    /// wherever it lives.
    #[test]
    fn cfb_usage_audit() {
        // manifest dir = <root>/crates/holo-crypto → workspace root is two
        // ancestors up; keeps the audit correct in any checkout path.
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = manifest
            .ancestors()
            .nth(2)
            .expect("workspace root above crates/<name>")
            .to_path_buf();

        let mut files = Vec::new();
        collect_rs(&root, &mut files);
        // Guard against scanning the wrong (empty) root: the workspace has
        // 17 .rs files today and must only grow.
        assert!(
            files.len() >= 15,
            "workspace scan found only {} .rs files — wrong root?",
            files.len()
        );

        let mut hits: Vec<String> = Vec::new();
        for f in &files {
            let rel = f
                .strip_prefix(&root)
                .expect("scanned path is under root")
                .to_string_lossy()
                .replace('\\', "/");
            if ALLOWLIST.contains(&rel.as_str()) {
                continue;
            }
            let src = match std::fs::read_to_string(f) {
                Ok(s) => s,
                Err(_) => continue,
            };
            for (i, line) in src.lines().enumerate() {
                if line_has_code_context_cfb(&line.to_lowercase()) {
                    hits.push(format!("{}:{}: matched \"cfb\" (code context)", rel, i + 1));
                }
            }
        }

        assert!(
            hits.is_empty(),
            "cfb-usage violation (record-0003 A2-C4): raw CFB128 is private to \
             crates/holo-crypto/src/lib.rs and may only be exposed through a pub \
             authenticated wrapper API. Offenders:\n  {}\nIf a consumer is genuinely \
             needed, extend the audit ALLOWLIST with a justification comment and \
             a DECISIONS.md record — never reach around the wrapper. (Matches inside \
             long hex runs are DATA per D-0037 and do not count.)",
            hits.join("\n  ")
        );
    }

}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sha224_vectors() {
        assert_eq!(
            sha224::hex(b"abc"),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            sha224::hex(b""),
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(
            sha224::hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"
        );
        // FIPS 180-4 multi-million-'a' stress vector (1e6 × 'a')
        assert_eq!(
            sha224::hex(&vec![b'a'; 1_000_000]),
            "20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67"
        );
    }

    #[test]
    fn sha224_is_truncated_sha256_domain_separation() {
        // SHA-224 is NOT a truncation of SHA-256: the IV differs (FIPS 180-4
        // §5.3.2 vs §5.3.3). Pin that property so the two can never be
        // conflated (a hex(SHA256(pw)[..28]) trojan hash would fail auth).
        assert_ne!(
            &sha224::digest(b"x")[..],
            &sha256::digest(b"x")[..28]
        );
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            sha256::hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256::hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // two-block message
        assert_eq!(
            sha256::hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha1_vectors() {
        assert_eq!(
            to_hex(&sha1::digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            to_hex(&sha1::digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }

    #[test]
    fn md5_vectors() {
        assert_eq!(
            to_hex(&md5::digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            to_hex(&md5::digest(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            to_hex(&md5::digest(b"The quick brown fox jumps over the lazy dog")),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231() {
        // TC2: key "Jefe", data "what do ya want for nothing?" (verified vs
        // Python hmac/hashlib — the reference value below is authoritative)
        let t = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_hex(&t),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // TC1: key 0x0b x 20, data "Hi There"
        let t1 = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(
            to_hex(&t1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn hkdf_sha256_rfc5869_tc1() {
        let okm = hkdf_sha256(
            &from_hex("000102030405060708090a0b0c"),
            &[0x0b; 22],
            &from_hex("f0f1f2f3f4f5f6f7f8f9"),
            42,
        );
        assert_eq!(
            to_hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hkdf_sha1_sanity() {
        // HKDF-SHA1 has no memorized vector here; assert determinism + length
        let a = hkdf_sha1(b"salt", b"ikm", b"ss-subkey", 32);
        let b = hkdf_sha1(b"salt", b"ikm", b"ss-subkey", 32);
        assert_eq!(a.len(), 32);
        assert_eq!(a, b);
        assert_ne!(a, hkdf_sha1(b"salt", b"ikm", b"other", 32));
    }

    #[test]
    fn chacha20_rfc8439_2_5_2() {
        // NOTE: RFC 7539 §2.4.2 printed a different ciphertext for this
        // example; RFC 8439 corrected it. Verified against OpenSSL and a
        // from-spec pure-Python implementation: 6e2e359a…0d6981 is correct.
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut ct = pt.to_vec();
        chacha20::xor(&key, 1, &nonce, &mut ct);
        assert_eq!(to_hex(&ct[..16]), "6e2e359a2568f98041ba0728dd0d6981");
        // decrypts back
        chacha20::xor(&key, 1, &nonce, &mut ct);
        assert_eq!(ct.as_slice(), &pt[..]);
    }

    #[test]
    fn poly1305_rfc8439_2_4_2() {
        let key = from_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let mut key_arr = [0u8; 32];
        key_arr.copy_from_slice(&key);
        let tag = poly1305(&key_arr, b"Cryptographic Forum Research Group");
        // Verified verbatim against RFC 8439 §2.5.2 (rfc-editor.org):
        assert_eq!(to_hex(&tag), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    #[test]
    fn poly1305_block_boundaries() {
        // exercise every block length 0..=47 — must decrypt-consistently and
        // never panic (the limb/2^128 edge cases live at block boundaries)
        let mut key = [0u8; 32];
        key[..32].copy_from_slice(&from_hex(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        ));
        for l in 0..48usize {
            let msg: Vec<u8> = (0..l).map(|i| (i * 37 + 11) as u8).collect();
            let t1 = poly1305(&key, &msg);
            let mut m2 = msg.clone();
            m2.push(0);
            let t2 = poly1305(&key, &m2[..l]); // same logical message via buffer
            assert_eq!(t1, t2, "length {}", l);
        }
    }

    #[test]
    fn aead_rfc8439_2_8_2() {
        // Validates ChaCha20 keystream + Poly1305 + pad16 + AAD, end-to-end.
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let out = aead_chacha20poly1305_encrypt(&key, &nonce, &aad, pt);
        let (ct, tag) = out.split_at(out.len() - 16);
        assert_eq!(ct.len(), pt.len());
        assert_eq!(to_hex(tag), "1ae10b594f09e26a7e902ecbd0600691");
        let back = aead_chacha20poly1305_decrypt(&key, &nonce, &aad, &out).unwrap();
        assert_eq!(back.as_slice(), &pt[..]);
    }

    #[test]
    fn aead_chacha20poly1305_empty_and_aligned_aad() {
        // pad16(∅) and pad16(16-byte AAD) must add ZERO bytes. The §2.8.2
        // vector (12-byte AAD) cannot catch a pad16 defect that fires only
        // when len % 16 == 0 — exactly the case of every shadowsocks AEAD
        // chunk (empty AAD). Ground truth cross-verified against an
        // independent RFC 8439 reference implementation (Python); the
        // defect shipped until the R-05 interop harness caught it live
        // (shadowsocks-rust 1.25.0: "decrypt length failed").
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let out = aead_chacha20poly1305_encrypt(&key, &nonce, b"", pt);
        assert_eq!(
            to_hex(&out),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61166a23a4681fd59456aea1d29f82477216"
        );
        let aad16 = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0x50, 0x51,
            0x52, 0x53,
        ];
        let out16 = aead_chacha20poly1305_encrypt(&key, &nonce, &aad16, pt);
        assert_eq!(
            to_hex(&out16),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116ebf9a59fdcecf97aa9a6f0fec8b09c20"
        );
        // identical ciphertext (same keystream), distinct tags — the AAD
        // length block is the only domain separation
        assert_eq!(&out[..pt.len()], &out16[..pt.len()]);
    }

    #[test]
    fn aead_tamper_and_truncate() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let out = aead_chacha20poly1305_encrypt(&key, &nonce, b"hdr", b"payload here");
        let mut bad = out.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(aead_chacha20poly1305_decrypt(&key, &nonce, b"hdr", &bad).is_err());
        // wrong AAD → auth failure
        assert!(aead_chacha20poly1305_decrypt(&key, &nonce, b"hdr2", &out).is_err());
        // truncated → error, not panic
        assert!(aead_chacha20poly1305_decrypt(&key, &nonce, b"hdr", &out[..10]).is_err());
    }

    #[test]
    fn xchacha20_roundtrip() {
        let key = [42u8; 32];
        let nonce: [u8; 24] = core::array::from_fn(|i| i as u8);
        let pt: Vec<u8> = (0..500).map(|i| (i % 251) as u8).collect();
        let ct = aead_xchacha20poly1305_encrypt(&key, &nonce, b"aad", &pt);
        let back = aead_xchacha20poly1305_decrypt(&key, &nonce, b"aad", &ct).unwrap();
        assert_eq!(back, pt);
        // tamper → fail
        let mut bad = ct.clone();
        let last = bad.len() - 3;
        bad[last] ^= 1;
        assert!(aead_xchacha20poly1305_decrypt(&key, &nonce, b"aad", &bad).is_err());
    }

    #[test]
    fn hchacha20_draft_xchacha_2_2_1() {
        // draft-irtf-cfrg-xchacha-03 §2.2.1 (verbatim from the IETF
        // archive): key = 00..1f, nonce = 00000009 0000004a 00000000
        // 31415927 → subkey = words 0..3 and 12..15 of the final state,
        // each serialized little-endian.
        let key: [u8; 32] = from_hex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .try_into()
        .unwrap();
        let nonce: [u8; 16] = from_hex("000000090000004a0000000031415927")
            .try_into()
            .unwrap();
        let sub = hchacha20(&key, &nonce);
        assert_eq!(
            to_hex(&sub),
            "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
        );
    }

    #[test]
    fn xchacha20_draft_a_2_1_keystream() {
        // draft-irtf-cfrg-xchacha-03 A.2.1 (block counter = 0): composed
        // exactly as the draft's §2.3.1 pseudocode — subkey = HChaCha20 over
        // IV[0..16], inner nonce = 4 NUL bytes || IV[16..24], keystream from
        // counter 0. NOTE: this vector's IV ends ...54 55 56 58 (0x58, not
        // 0x57) — transcribed verbatim, not from memory.
        let key: [u8; 32] = from_hex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .try_into()
        .unwrap();
        let iv24: [u8; 24] =
            from_hex("404142434445464748494a4b4c4d4e4f5051525354555658")
                .try_into()
                .unwrap();
        let sub = hchacha20(&key, iv24[0..16].try_into().unwrap());
        let mut n12 = [0u8; 12];
        n12[4..12].copy_from_slice(&iv24[16..24]);
        // 256 bytes = the draft's first four keystream rows (000–0ff)
        let want = from_hex(
            "1131ce9a2a20ae0d67c8935c7789fa1025c9e5bb720fb96f11354fb97af0bd9a\
             adec0863ba60cac8582c48f86cdfc48edd46a48642c5de62ccf11c7b21bf337d\
             29624b4b1b140ace53740e405b2168540fd7d630c1f536fecd722fc3cddba7f4\
             cca98cf9e47e5e64d115450f9b125b54449ff76141ca620a1f9cfcab2a1a8a25",
        );
        for (i, want_block) in want.chunks(64).enumerate() {
            let ks = chacha20::block(&sub, i as u32, &n12);
            assert_eq!(&ks[..], want_block, "keystream block {}", i);
        }
    }

    #[test]
    fn aead_xchacha20poly1305_draft_a_1() {
        // draft-irtf-cfrg-xchacha-03 A.1: the RFC 8439 §2.8.2 example lifted
        // to a 24-byte IV. Asserts ciphertext AND tag AND the published
        // intermediate Poly1305 key (= block 0 of subkey/inner-nonce), which
        // pins every layer of the construction at once.
        let key: [u8; 32] = from_hex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .try_into()
        .unwrap();
        let iv: [u8; 24] =
            from_hex("404142434445464748494a4b4c4d4e4f5051525354555657")
                .try_into()
                .unwrap();
        let aad = from_hex("50515253c0c1c2c3c4c5c6c7");
        let pt: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sub = hchacha20(&key, iv[0..16].try_into().unwrap());
        let mut n12 = [0u8; 12];
        n12[4..12].copy_from_slice(&iv[16..24]);
        assert_eq!(
            to_hex(&poly_key(&sub, &n12)),
            "7b191f80f361f099094f6f4b8fb97df847cc6873a8f2b190dd73807183f907d5"
        );
        let out = aead_xchacha20poly1305_encrypt(&key, &iv, &aad, pt);
        let (ct, tag) = out.split_at(out.len() - 16);
        assert_eq!(
            to_hex(ct),
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e"
        );
        assert_eq!(to_hex(tag), "c0875924c1c7987947deafd8780acf49");
        let back = aead_xchacha20poly1305_decrypt(&key, &iv, &aad, &out).unwrap();
        assert_eq!(back.as_slice(), pt);
    }

    #[test]
    fn aes128_fips197_c1() {
        let key = from_hex("000102030405060708090a0b0c0d0e0f");
        let aes = aes::Aes::new(&key);
        let mut blk = from_hex("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        aes.encrypt_block(&mut blk);
        assert_eq!(to_hex(&blk), "69c4e0d86a7b0430d8cdb78070b4c55a");
    }

    #[test]
    fn gcm_nist_aes256_tc3_tc4() {
        // NIST GCM test cases 3 & 4 (AES-256, all-zero key and IV)
        let key = [0u8; 32];
        let iv = [0u8; 12];
        // TC3: empty plaintext
        let out3 = gcm::encrypt(&key, &iv, b"", b"");
        assert_eq!(to_hex(&out3), "530f8afbc74536b9a963b4f1c4cb738b");
        // TC4: 16 zero bytes
        let out4 = gcm::encrypt(&key, &iv, b"", &[0u8; 16]);
        assert_eq!(
            to_hex(&out4),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
        let back = gcm::decrypt(&key, &iv, b"", &out4).unwrap();
        assert_eq!(back, vec![0u8; 16]);
    }

    #[test]
    fn gcm_roundtrip_multi_block_and_tamper() {
        let key: [u8; 32] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let iv: [u8; 12] = core::array::from_fn(|i| (i * 3 + 1) as u8);
        let aad = b"associated data";
        // multi-block, non-aligned lengths exercise GHASH padding paths
        for l in [0usize, 1, 15, 16, 17, 31, 32, 100, 4096] {
            let pt: Vec<u8> = (0..l).map(|i| (i * 13 + 7) as u8).collect();
            let ct = gcm::encrypt(&key, &iv, aad, &pt);
            assert_eq!(ct.len(), pt.len() + 16, "len {}", l);
            let back = gcm::decrypt(&key, &iv, aad, &ct).unwrap();
            assert_eq!(back, pt, "roundtrip len {}", l);
        }
        let ct = gcm::encrypt(&key, &iv, aad, b"hello world");
        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(gcm::decrypt(&key, &iv, aad, &bad).is_err());
        assert!(gcm::decrypt(&key, &iv, b"other aad", &ct).is_err());
    }

    // -----------------------------------------------------------------------
    // CFB128 (NIST SP 800-38A Appendix F.3) — vector source: pdftotext of
    // nistspecialpublication800-38a.pdf, transcribed verbatim from
    // sections F.3.13–F.3.17; every tuple independently re-verified in
    // BOTH directions with OpenSSL 3.5.7 (`openssl enc -aes-{n}-cfb`,
    // per-segment checks via prefix-stream technique — command transcript
    // in the run report).
    // -----------------------------------------------------------------------

    /// The four SP 800-38A Appendix F plaintext blocks shared by all
    /// CFB128 examples (F.3.13 through F.3.18).
    #[cfg(test)]
    const SP800_38A_PT4: [&str; 4] = [
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710",
    ];

    /// Shared F.3 runner: each of the 4 segments is encrypted AND decrypted
    /// in its own call, feeding the previous ciphertext back as the IV
    /// (exactly the chaining the NIST example models); finally the whole
    /// 4-block message in one call must match the concatenation of the
    /// four expected ciphertexts (multi-block chunking path).
    #[cfg(test)]
    fn cfb128_kat(key: &[u8], iv: &[u8; 16], cts: &[&str; 4]) {
        let aes = aes::Aes::new(key);
        let mut prev = *iv;
        let mut want = String::new();
        for (i, pt) in SP800_38A_PT4.iter().enumerate() {
            let mut buf = from_hex(pt);
            cfb128::encrypt(&aes, &prev, &mut buf);
            assert_eq!(to_hex(&buf), cts[i], "F.3 encrypt segment #{}", i + 1);
            cfb128::decrypt(&aes, &prev, &mut buf);
            assert_eq!(to_hex(&buf), *pt, "F.3 decrypt segment #{}", i + 1);
            prev = from_hex(cts[i]).try_into().unwrap();
            want.push_str(cts[i]);
        }
        let mut whole = Vec::new();
        for pt in SP800_38A_PT4.iter() {
            whole.extend_from_slice(&from_hex(pt));
        }
        cfb128::encrypt(&aes, iv, &mut whole);
        assert_eq!(to_hex(&whole), want, "F.3 four-block single-stream");
    }

    /// F.3.13 CFB128-AES128.Encrypt / F.3.14 CFB128-AES128.Decrypt
    #[test]
    fn cfb128_sp800_38a_aes128() {
        cfb128_kat(
            &from_hex("2b7e151628aed2a6abf7158809cf4f3c"),
            &from_hex("000102030405060708090a0b0c0d0e0f")
                .try_into()
                .unwrap(),
            &[
                "3b3fd92eb72dad20333449f8e83cfb4a",
                "c8a64537a0b3a93fcde3cdad9f1ce58b",
                "26751f67a3cbb140b1808cf187a4f4df",
                "c04b05357c5d1c0eeac4c66f9ff7f2e6",
            ],
        );
    }

    /// F.3.15 CFB128-AES192.Encrypt / F.3.16 CFB128-AES192.Decrypt
    #[test]
    fn cfb128_sp800_38a_aes192() {
        cfb128_kat(
            &from_hex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
            &from_hex("000102030405060708090a0b0c0d0e0f")
                .try_into()
                .unwrap(),
            &[
                "cdc80d6fddf18cab34c25909c99a4174",
                "67ce7f7f81173621961a2b70171d3d7a",
                "2e1e8a1dd59b88b1c8e60fed1efac4c9",
                "c05f9f9ca9834fa042ae8fba584b09ff",
            ],
        );
    }

    /// F.3.17 CFB128-AES256.Encrypt / F.3.18 CFB128-AES256.Decrypt
    #[test]
    fn cfb128_sp800_38a_aes256() {
        cfb128_kat(
            &from_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
            &from_hex("000102030405060708090a0b0c0d0e0f")
                .try_into()
                .unwrap(),
            &[
                "dc7e84bfda79164b7ecd8486985d3860",
                "39ffed143b28b1c832113c6331e5407b",
                "df10132415e54b92a13ed0a8267ae2f9",
                "75a385741ab9cef82031623d55b1e471",
            ],
        );
    }

    /// Stream-mode roundtrips at awkward lengths (1, 15, 17, 31, 33 —
    /// partial final blocks of 1..15 bytes), plus an OpenSSL 3.5.7
    /// cross-check constant for one odd length: the 17-byte input is
    /// F.3.13's block #1 plus the first byte of block #2, and its
    /// ciphertext is `openssl enc -aes-128-cfb -K
    /// 2b7e151628aed2a6abf7158809cf4f3c -iv 000102030405060708090a0b0c0d0e0f`
    /// over that input (the first 16 bytes must equal the F.3.13 block #1
    /// ciphertext; the 17th byte continues the stream). xxd is absent in
    /// the sandbox, so the OpenSSL transcript used python3 bytes.fromhex /
    /// od -An -tx1 for hex conversion — full transcript in the run report.
    #[test]
    fn cfb128_stream_arbitrary_lengths() {
        let key = from_hex("2b7e151628aed2a6abf7158809cf4f3c");
        let aes = aes::Aes::new(&key);
        let iv: [u8; 16] = from_hex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        for l in [1usize, 15, 17, 31, 33] {
            let pt: Vec<u8> = (0..l).map(|i| (i * 13 + 7) as u8).collect();
            let mut buf = pt.clone();
            cfb128::encrypt(&aes, &iv, &mut buf);
            assert_eq!(buf.len(), l, "ct length {}", l);
            cfb128::decrypt(&aes, &iv, &mut buf);
            assert_eq!(buf, pt, "roundtrip len {}", l);
        }
        let mut buf = from_hex("6bc1bee22e409f96e93d7e117393172aae");
        cfb128::encrypt(&aes, &iv, &mut buf);
        assert_eq!(
            to_hex(&buf),
            "3b3fd92eb72dad20333449f8e83cfb4ac8",
            "17-byte OpenSSL cross-check"
        );
    }

    #[test]
    fn evp_bytes_to_key_shape() {
        let k = evp_bytes_to_key(b"password", 32);
        assert_eq!(k.len(), 32);
        let k2 = evp_bytes_to_key(b"password", 32);
        assert_eq!(k, k2);
        assert_ne!(k, evp_bytes_to_key(b"Password", 32));
        // longer than one MD5 block: chains correctly
        let k3 = evp_bytes_to_key(b"password", 48);
        assert_eq!(k3.len(), 48);
        assert_eq!(&k3[..32], &k[..]);
    }

    #[test]
    fn ct_eq_and_hex() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert_eq!(to_hex(&[0x01, 0xff]), "01ff");
        assert_eq!(from_hex("01ff"), vec![0x01, 0xff]);
    }

    // -----------------------------------------------------------------------
    // BLAKE2s (RFC 7693)
    // -----------------------------------------------------------------------

    #[test]
    fn blake2s_sigma_rows_are_permutations() {
        for (r, row) in blake2s::SIGMA.iter().enumerate() {
            let mut seen = [false; 16];
            for &v in row {
                assert!(v < 16, "SIGMA[{r}] value {v} out of range");
                assert!(!seen[v], "SIGMA[{r}] duplicates {v}");
                seen[v] = true;
            }
            assert!(seen.iter().all(|&s| s), "SIGMA[{r}] is not a permutation");
        }
    }

    /// RFC 7693 Appendix B: the unkeyed BLAKE2s-256 trace of "abc",
    /// replayed v[16]-state by v[16]-state — before round 0 and after each
    /// of the 10 rounds, then the final h[8]. A wrong SIGMA row or G
    /// rotation diverges at the exact round where it first acts.
    #[test]
    fn blake2s_rfc7693_appendix_b_trace() {
        fn words<const N: usize>(s: &str) -> [u32; N] {
            let mut out = [0u32; N];
            for (w, t) in out.iter_mut().zip(s.split_whitespace()) {
                *w = u32::from_str_radix(t, 16).unwrap();
            }
            out
        }
        let expected = [
            words::<16>("6B08E647 BB67AE85 3C6EF372 A54FF53A 510E527F 9B05688C 1F83D9AB 5BE0CD19 6A09E667 BB67AE85 3C6EF372 A54FF53A 510E527C 9B05688C E07C2654 5BE0CD19"),
            words::<16>("16A3242E D7B5E238 CE8CE24B 927AEDE1 A7B430D9 93A4A14E A44E7C31 41D4759B 95BF33D3 9A99C181 608A3A6B B666383E 7A8DD50F BE378ED7 353D1EE6 3BB44C6B"),
            words::<16>("3AE30FE3 0982A96B E88185B4 3E339B16 F24338CD 0E66D326 E005ED0C D591A277 180B1F3A FCF43914 30DB62D6 4847831C 7F00C58E FB847886 C544E836 524AB0E2"),
            words::<16>("7A3BE783 997546C1 D45246DF EDB5F821 7F98A742 10E864E2 D4AB70D0 C63CB1AB 6038DA9E 414594B0 F2C218B5 8DA0DCB7 D7CD7AF5 AB4909DF 85031A52 C4EDFC98"),
            words::<16>("2A8B8CB7 1ACA82B2 14045D7F CC7258ED 383CF67C E090E7F9 3025D276 57D04DE4 994BACF0 F0982759 F17EE300 D48FC2D5 DC854C10 523898A9 C03A0F89 47D6CD88"),
            words::<16>("C4AA2DDB 111343A3 D54A700A 574A00A9 857D5A48 B1E11989 6F5C52DF DD2C53A3 678E5F8E 9718D4E9 622CB684 92976076 0E41A517 359DC2BE 87A87DDD 643F9CEC"),
            words::<16>("3453921C D7595EE1 592E776D 3ED6A974 4D997CB3 DE9212C3 35ADF5C9 9916FD65 96562E89 4EAD0792 EBFC2712 2385F5B2 F34600FB D7BC20FB EB452A7B ECE1AA40"),
            words::<16>("BE851B2D A85F6358 81E6FC3B 0BB28000 FA55A33A 87BE1FAD 4119370F 1E2261AA A1318FD3 F4329816 071783C2 6E536A8D 9A81A601 E7EC80F1 ACC09948 F849A584"),
            words::<16>("07E5B85A 069CC164 F9DE3141 A56F4680 9E440AD2 9AB659EA 3C84B971 21DBD9CF 46699F8C 765257EC AF1D998C 75E4C3B6 523878DC 30715015 397FEE81 4F1FA799"),
            words::<16>("435148C4 A5AA2D11 4B354173 D543BC9E BDA2591C BF1D2569 4FCB3120 707ADA48 565B3FDE 32C9C916 EAF4A1AB B1018F28 8078D978 68ADE4B5 9778FDA3 2863B92E"),
            words::<16>("D9C994AA CFEC3AA6 700D0AB2 2C38670E AF6A1F66 1D023EF3 1D9EC27D 945357A5 3E9FFEBD 969FE811 EF485E21 A632797A DEEF082E AF3D80E1 4E86829B 4DEAFD3A"),
        ];
        // h before F = the first 8 words of the (i=0) trace state — the
        // RFC prints v[0..8] = h after the parameter-block XOR.
        let h: [u32; 8] = expected[0][..8].try_into().unwrap();
        let mut block = [0u8; 64];
        block[..3].copy_from_slice(b"abc");
        let (h_final, states) = blake2s::compress_round_trace(&h, &block, 3, true);
        assert_eq!(states.len(), 11);
        for (i, st) in states.iter().enumerate() {
            assert_eq!(st, &expected[i], "Appendix B trace diverges at state i={i}");
        }
        let expect_h: [u32; 8] =
            words::<8>("8C5E8C50 E2147C32 A32BA7E1 2F45EB4E 208B4537 293AD69E 4C9B994D 82596786");
        assert_eq!(h_final, expect_h);
        assert_eq!(
            blake2s::hex(b"abc"),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    /// Official BLAKE2s KAT, unkeyed (D-0020 orphan's expectations,
    /// re-verified this run against Python hashlib.blake2s AND OpenSSL
    /// 3.5.7 `dgst -blake2s256`). Input = bytes 0..len-1.
    #[test]
    fn blake2s_kat_unkeyed() {
        let cases: &[(usize, &str)] = &[
            (0, "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"),
            (1, "e34d74dbaf4ff4c6abd871cc220451d2ea2648846c7757fbaac82fe51ad64bea"),
            (3, "e8f91c6ef232a041452ab0e149070cdd7dd1769e75b3a5921be37876c45c9900"),
            (64, "56f34e8b96557e90c1f24b52d0c89d51086acf1b00f634cf1dde9233b8eaaa3e"),
            (65, "1b53ee94aaf34e4b159d48de352c7f0661d0a40edff95a0b1639b4090e974472"),
            (127, "f18417b39d617ab1c18fdf91ebd0fc6d5516bb34cf39364037bce81fa04cecb1"),
            (128, "1fa877de67259d19863a2a34bcc6962a2b25fcbf5cbecd7ede8f1fa36688a796"),
            (255, "f03f5789d3336b80d002d59fdf918bdb775b00956ed5528e86aa994acb38fe2d"),
        ];
        for (len, expect) in cases {
            let input: Vec<u8> = (0u8..(*len as u8)).collect();
            assert_eq!(&blake2s::hex(&input), expect, "blake2s unkeyed inlen {len}");
        }
    }

    /// Official BLAKE2s KAT, keyed with 00..1f — pins the RFC 7693 §3.3
    /// keyed counter semantics (final block t = ll + bb, key block first).
    #[test]
    fn blake2s_kat_keyed() {
        let key: Vec<u8> = (0u8..32).collect();
        let key: &[u8; 32] = key[..].try_into().unwrap();
        let cases: &[(usize, &str)] = &[
            (0, "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49"),
            (1, "40d15fee7c328830166ac3f918650f807e7e01e177258cdc0a39b11f598066f1"),
            (3, "1d220dbe2ee134661fdf6d9e74b41704710556f2f6e5a091b227697445dbea6b"),
            (64, "8975b0577fd35566d750b362b0897a26c399136df07bababbde6203ff2954ed4"),
            (65, "21fe0ceb0052be7fb0f004187cacd7de67fa6eb0938d927677f2398c132317a8"),
            (127, "ddbfea75cc467882eb3483ce5e2e756a4f4701b76b445519e89f22d60fa86e06"),
            (128, "0c311f38c35a4fb90d651c289d486856cd1413df9b0677f53ece2cd9e477c60a"),
            (255, "3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd"),
        ];
        for (len, expect) in cases {
            let input: Vec<u8> = (0u8..(*len as u8)).collect();
            let out = blake2s::mac(key, &input);
            assert_eq!(&to_hex(&out), expect, "blake2s keyed inlen {len}");
        }
    }

    /// RFC 7693 Appendix E `blake2s_selftest()`: 4 output lengths × 6
    /// input lengths × (unkeyed + keyed with keylen == outlen); the grand
    /// hash of all 48 digests must equal `blake2s_res`. This is the RFC's
    /// own exhaustive functional vector — it covers empty input, 3, 64,
    /// 65, 255 and 1024 bytes (multi-block, partial final block, the
    /// ≥31-byte inputs that exposed the orphan's SIGMA[3][8] defect) in
    /// both unkeyed and keyed modes.
    #[test]
    fn blake2s_selftest_rfc7693_appendix_e() {
        // Deterministic sequence generator (Appendix E, Fibonacci):
        fn selftest_seq(out: &mut [u8], seed: u32) {
            let mut a = 0xDEAD4BADu32.wrapping_mul(seed);
            let mut b = 1u32;
            for slot in out.iter_mut() {
                let t = a.wrapping_add(b);
                a = b;
                b = t;
                *slot = (t >> 24) as u8;
            }
        }
        let md_len = [16usize, 20, 28, 32];
        let in_len = [0usize, 3, 64, 65, 255, 1024];
        let mut ctx_input = Vec::new();
        for &outlen in &md_len {
            for &inlen in &in_len {
                let mut input = vec![0u8; inlen];
                selftest_seq(&mut input, inlen as u32);
                let md = blake2s::hash(&[], &input, outlen);
                ctx_input.extend_from_slice(&md);
                let mut key = vec![0u8; outlen];
                selftest_seq(&mut key, outlen as u32);
                let md = blake2s::hash(&key, &input, outlen);
                ctx_input.extend_from_slice(&md);
            }
        }
        assert_eq!(
            blake2s::hex(&ctx_input),
            "6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe",
            "RFC 7693 Appendix E blake2s grand hash of hashes"
        );
    }

    // -----------------------------------------------------------------------
    // TLS 1.3 key schedule (RFC 8446 §7.1, trace RFC 8448 §3)
    //
    // Every hex string below was extracted mechanically (whitespace-stripped)
    // from the fetched https://www.rfc-editor.org/rfc/rfc8448.txt §3 "Simple
    // 1-RTT Handshake" transcript — never transcribed from memory. The trace
    // step names in the comments are the literal "{server}/{client} ..." step
    // titles of the RFC; the page numbers are the RFC's own page breaks.
    // -----------------------------------------------------------------------

    /// RFC 8446 §7.1 HkdfLabel wire structure. RFC 8448 §3 prints the exact
    /// `info` blobs fed to HKDF-Expand — each one IS an encoded HkdfLabel —
    /// so the structure is checked against official bytes, not hand-built
    /// ones. The bare HKDF-Expand half is pinned against RFC 5869 §A.1 TC1.
    #[test]
    fn tls13_rfc8446_7_1_expand_label_structure() {
        // RFC 8448 §3 "{server} derive secret for handshake "tls13 derived":"
        // (p.5): info (49 octets) = HkdfLabel(32, "tls13 derived", SHA256("")).
        // The empty-transcript hash is also published there ("hash (32
        // octets):  e3 b0 ...").
        let empty_hash = sha256::digest(b"");
        assert_eq!(
            to_hex(&empty_hash),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let enc = tls13::encode_hkdf_label(b"derived", &empty_hash, 32);
        assert_eq!(
            to_hex(&enc),
            "00200d746c733133206465726976656420\
             e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // RFC 8448 §3 "{server} derive secret "tls13 c hs traffic":" (pp.5-6):
        // info (54 octets) = HkdfLabel(32, "tls13 c hs traffic",
        // Transcript-Hash(ClientHello..ServerHello)).
        let th_ch_sh = from_hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
        let enc2 = tls13::encode_hkdf_label(b"c hs traffic", &th_ch_sh, 32);
        assert_eq!(
            to_hex(&enc2),
            "002012746c7331332063206873207472616666696320\
             860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"
        );
        // RFC 8448 §3 "{server} calculate finished "tls13 finished":" (p.8):
        // info (18 octets) = HkdfLabel(32, "tls13 finished", "").
        let enc3 = tls13::encode_hkdf_label(b"finished", &[], 32);
        assert_eq!(to_hex(&enc3), "00200e746c7331332066696e697368656400");
        // Bare expand phase (RFC 5869 §A.1 TC1): PRK = HMAC-Hash(Salt, IKM)
        // with the §A.1 13-octet salt 000102030405060708090a0b0c (same salt
        // the existing hkdf_sha256_rfc5869_tc1 test uses), expanded directly
        // to the §A.1 OKM.
        let prk = hmac_sha256(&from_hex("000102030405060708090a0b0c"), &[0x0b; 22]);
        let okm = hkdf_sha256_expand(&prk, &from_hex("f0f1f2f3f4f5f6f7f8f9"), 42);
        assert_eq!(
            to_hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        );
    }

    /// RFC 8448 §3 "Simple 1-RTT Handshake": the full SHA-256 secret chain
    /// replayed through the tls13 helpers. HKDF-Extract steps are plain
    /// HMAC-SHA256 per RFC 5869 §2.2 (RFC 8446 §7.1 draws Extract with Salt
    /// on top, IKM on the left; "0" = Hash.length zero bytes).
    #[test]
    fn tls13_rfc8448_secret_chain() {
        // {server} extract secret "early" (p.4): salt = 0, IKM = 0.
        let zeros = [0u8; 32];
        let early = hmac_sha256(&zeros, &zeros);
        assert_eq!(
            to_hex(&early),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );

        // {server} derive secret for handshake "tls13 derived" (p.5):
        // hash = SHA-256("") (empty transcript), expanded = 6f26….
        let empty_hash = sha256::digest(b"");
        let derived_hs = tls13::derive_secret(&early, b"derived", &empty_hash);
        assert_eq!(
            to_hex(&derived_hs),
            "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
        );

        // {server} extract secret "handshake" (p.5): salt = derived_hs,
        // IKM = the (EC)DHE shared secret published in the trace.
        let ecdhe = from_hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let handshake = hmac_sha256(&derived_hs, &ecdhe);
        assert_eq!(
            to_hex(&handshake),
            "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"
        );

        // {server} derive secret "tls13 c hs traffic" (pp.5-6) and
        // "{server} derive secret "tls13 s hs traffic" (p.6): both over
        // Transcript-Hash(ClientHello..ServerHello), recomputed from the raw
        // messages published in §3 and cross-checked against the published
        // "hash (32 octets):  86 0c …".
        let ch = from_hex(
            "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283\
             024dece7000006130113031302010000910000000b0009000006736572766572ff01\
             000100000a00140012001d0017001800190100010101020103010400230000003300\
             260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d541369\
             1e529aaf2c002b0003020304000d0020001e04030503060302030804080508060401\
             0501060102010402050206020202002d00020101001c00024001",
        );
        assert_eq!(ch.len(), 196, "RFC 8448 §3: ClientHello (196 octets)");
        let sh = from_hex(
            "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772e\
             d3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e1\
             56d6cc253b833df1dd69b1b04e751f0f002b00020304",
        );
        assert_eq!(sh.len(), 90, "RFC 8448 §3: ServerHello (90 octets)");
        let th_ch_sh = sha256::digest(&[&ch[..], &sh[..]].concat());
        assert_eq!(
            to_hex(&th_ch_sh),
            "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8",
            "recomputed TH(ClientHello..ServerHello) == published hash"
        );
        let c_hs = tls13::derive_secret(&handshake, b"c hs traffic", &th_ch_sh);
        assert_eq!(
            to_hex(&c_hs),
            "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"
        );
        let s_hs = tls13::derive_secret(&handshake, b"s hs traffic", &th_ch_sh);
        assert_eq!(
            to_hex(&s_hs),
            "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"
        );

        // {server} derive secret for master "tls13 derived" (p.6):
        // PRK = handshake secret, hash = SHA-256("") again.
        let derived_ms = tls13::derive_secret(&handshake, b"derived", &empty_hash);
        assert_eq!(
            to_hex(&derived_ms),
            "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4"
        );

        // {server} extract secret "master" (p.6): salt = derived_ms, IKM = 0.
        let master = hmac_sha256(&derived_ms, &zeros);
        assert_eq!(
            to_hex(&master),
            "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
        );

        // {server} send handshake record (pp.8-10): payload (657 octets) =
        // EncryptedExtensions || Certificate || CertificateVerify || Finished
        // — the server flight, verbatim.
        let srv_flight = from_hex(
            "080000240022000a00140012001d00170018001901000101010201030104001c\
             00024001000000000b0001b9000001b50001b0308201ac30820115a003020102\
             020102300d06092a864886f70d01010b0500300e310c300a0603550403130372\
             7361301e170d3136303733303031323335395a170d3236303733303031323335\
             395a300e310c300a0603550403130372736130819f300d06092a864886f70d01\
             0101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c\
             0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19e\
             aa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e2\
             2a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a\
             8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304\
             023000300b0603551d0f0404030205a0300d06092a864886f70d01010b050003\
             81810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594\
             365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd\
             335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb\
             2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b4\
             2b4de100000f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f82\
             4cd484145ab3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef78\
             0c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671\
             459e46445c9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda\
             65cdf5aea20d53dfacd42f74f3140000209b9b141d906337fbd2cbdce71df4de\
             da4ab42c309572cb7fffee5454b78f0718",
        );
        assert_eq!(
            srv_flight.len(),
            657,
            "RFC 8448 §3: server flight payload (657 octets)"
        );
        // Transcript-Hash(ClientHello..server Finished) recomputed from the
        // raw messages and cross-checked against the hash RFC 8448 §3
        // publishes in the "tls13 c ap traffic" step (p.10).
        let th_srv_fin = sha256::digest(&[&ch[..], &sh[..], &srv_flight[..]].concat());
        assert_eq!(
            to_hex(&th_srv_fin),
            "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13",
            "recomputed TH(ClientHello..server Finished) == published hash"
        );
        let c_ap = tls13::derive_secret(&master, b"c ap traffic", &th_srv_fin);
        assert_eq!(
            to_hex(&c_ap),
            "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"
        );
        let s_ap = tls13::derive_secret(&master, b"s ap traffic", &th_srv_fin);
        assert_eq!(
            to_hex(&s_ap),
            "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"
        );
        let exp_master = tls13::derive_secret(&master, b"exp master", &th_srv_fin);
        assert_eq!(
            to_hex(&exp_master),
            "fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50"
        );

        // {server} calculate finished "tls13 finished" (p.8): finished_key =
        // HKDF-Expand-Label(s_hs, "finished", "", 32) per RFC 8446 §4.4.4
        // ("finished_key = HKDF-Expand-Label(BaseKey, "finished", "",
        // Hash.length)").
        let s_finished_key = tls13::hkdf_expand_label(&s_hs, b"finished", &[], 32);
        assert_eq!(
            to_hex(&s_finished_key),
            "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8"
        );
        // verify_data = HMAC(finished_key, Transcript-Hash(Handshake Context,
        // Certificate*, CertificateVerify*)) (RFC 8446 §4.4.4); the server
        // Finished handshake context is "ClientHello ... later of
        // EncryptedExtensions/CertificateRequest" (RFC 8446 §4.4 table) plus
        // Certificate/CertificateVerify — here ClientHello..CertificateVerify.
        let th_to_cert_verify =
            sha256::digest(&[&ch[..], &sh[..], &srv_flight[..srv_flight.len() - 36]].concat());
        let s_verify = hmac_sha256(&s_finished_key, &th_to_cert_verify);
        assert_eq!(
            to_hex(&s_verify),
            "9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718"
        );

        // {client} calculate finished "tls13 finished" (pp.12-13):
        // finished_key = Expand-Label(c_hs, "finished", "", 32);
        // verify_data = HMAC(finished_key, Transcript-Hash(ClientHello..
        // server Finished)) — the client Finished handshake context is
        // "ClientHello ... later of server Finished/EndOfEarlyData"
        // (RFC 8446 §4.4 table).
        let c_finished_key = tls13::hkdf_expand_label(&c_hs, b"finished", &[], 32);
        assert_eq!(
            to_hex(&c_finished_key),
            "b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4"
        );
        let c_verify = hmac_sha256(&c_finished_key, &th_srv_fin);
        assert_eq!(
            to_hex(&c_verify),
            "a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61"
        );

        // {client} construct a Finished handshake message (p.13):
        // Finished (36 octets) — the client flight's handshake message.
        let cli_finished = from_hex(
            "14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2\
             edd5ce61",
        );
        assert_eq!(
            cli_finished.len(),
            36,
            "RFC 8448 §3: Finished (36 octets)"
        );

        // {client} derive secret "tls13 res master" (p.13): PRK = master
        // secret, over Transcript-Hash(ClientHello..client Finished),
        // recomputed and cross-checked against the published "hash (32
        // octets):  20 91 …".
        let th_cli_fin =
            sha256::digest(&[&ch[..], &sh[..], &srv_flight[..], &cli_finished[..]].concat());
        assert_eq!(
            to_hex(&th_cli_fin),
            "209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d",
            "recomputed TH(ClientHello..client Finished) == published hash"
        );
        let res_master = tls13::derive_secret(&master, b"res master", &th_cli_fin);
        assert_eq!(
            to_hex(&res_master),
            "7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c"
        );
    }

    /// One Derive-Secret checked end-to-end INCLUDING the transcript hashing
    /// step: RFC 8448 §3 publishes both the raw ClientHello (196 octets) and
    /// ServerHello (90 octets) handshake messages AND the resulting
    /// transcript hash, so we hash the concatenated messages ourselves with
    /// `sha256::digest` and drive Derive-Secret from the recomputed hash.
    #[test]
    fn tls13_derive_secret_matches_rfc8448() {
        // RFC 8448 §3 "{client} construct a ClientHello handshake message:"
        // (p.3), ClientHello (196 octets), verbatim:
        let ch = from_hex(
            "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283\
             024dece7000006130113031302010000910000000b0009000006736572766572ff01\
             000100000a00140012001d0017001800190100010101020103010400230000003300\
             260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d541369\
             1e529aaf2c002b0003020304000d0020001e04030503060302030804080508060401\
             0501060102010402050206020202002d00020101001c00024001",
        );
        assert_eq!(ch.len(), 196, "RFC 8448 §3: ClientHello (196 octets)");
        // RFC 8448 §3 "{server} construct a ServerHello handshake message:"
        // (p.4), ServerHello (90 octets), verbatim:
        let sh = from_hex(
            "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772e\
             d3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e1\
             56d6cc253b833df1dd69b1b04e751f0f002b00020304",
        );
        assert_eq!(sh.len(), 90, "RFC 8448 §3: ServerHello (90 octets)");

        // Recompute Transcript-Hash(ClientHello..ServerHello) and check it
        // against the hash RFC 8448 §3 publishes in the "tls13 c hs traffic"
        // step (pp.5-6), "hash (32 octets):  86 0c …".
        let th = sha256::digest(&[&ch[..], &sh[..]].concat());
        assert_eq!(
            to_hex(&th),
            "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8",
            "recomputed transcript hash must equal RFC 8448 §3 published hash"
        );

        // Rebuild the handshake secret through the chain (early → derived →
        // Extract with the published ECDHE IKM, all values from §3), then
        // Derive-Secret from OUR hash and compare with the published
        // "tls13 c hs traffic" expanded value.
        let zeros = [0u8; 32];
        let early = hmac_sha256(&zeros, &zeros);
        let empty_hash = sha256::digest(b"");
        let derived_hs = tls13::derive_secret(&early, b"derived", &empty_hash);
        let ecdhe = from_hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let handshake = hmac_sha256(&derived_hs, &ecdhe);
        let c_hs = tls13::derive_secret(&handshake, b"c hs traffic", &th);
        assert_eq!(
            to_hex(&c_hs),
            "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"
        );
    }


    // -----------------------------------------------------------------------
    // -----------------------------------------------------------------------
    // bignum + RSA (RFC 8017 §8.1.2 / §8.2.2 / §9.1 / §9.2)
    //
    // Ground truth (generated BEFORE the implementation was frozen):
    // /home/z/my-project/scratch/rsa_ground_truth.py — Python 3.12 big
    // ints + OpenSSL 3.5.7 cross-check; FULL transcript in
    // /home/z/my-project/scratch/bignum_report.md.
    //
    // DEVIATION NOTE (recorded): the task pointed at an "RFC 8017 §A.1.1
    // example 1024-bit key" — RFC 8017 §A.1.1 ("RSA Public Key Syntax")
    // defines ASN.1 SYNTAX only and contains no key material (verified by
    // grep on the fetched rfc8017.txt; same for rfc3447/rfc2437). The
    // "never transcribe constants from memory" rule is honoured by
    // GENERATING the test key deterministically (sha256-seeded candidate
    // scan + fixed-basis Miller-Rabin in the ground-truth script; p and q
    // confirmed with `openssl prime`), and requiring the Python pow()
    // signatures to be byte-identical with OpenSSL 3.5.7 signatures before
    // embedding (v1.5: `pkeyutl` over the raw DigestInfo + `dgst -sha256
    // -sign`; PSS: an OpenSSL-produced PSS signature is decoded by the same
    // Python EMSA-PSS-VERIFY and its recovered salt checked).
    //
    // Key facts: n is 1023 bits → k = 128 octets = 16 u64 limbs; PSS runs
    // with emBits = 1022, emLen = 128 (the leftmost 2 bits are checked).
    // Test hash h1 = bytes 0..31 (000102…1f); PSS salt = 32 × 0xA5.
    // All hex below is big-endian, as produced by the ground-truth run.

    /// deterministic test modulus n = p·q (see ground-truth script)
    const RSA_N: &str = "4000000000000000000000000000000000000000000000000000000000000000\
    163981027bdb16cc22cc6ece7114cdfe22bcb1d41feb80dec7d8ae2a4bcba87b\
    01ed8391a59c3c6d945f356eacf709e9741d39a14b6636182c32302ff8295fd9\
    c3326cd222ba3435c91c58c5257cfa26d74b8113979b087189066b0410c8fe35";

    const RSA_E: &str = "010001";

    /// Test hash h1 = bytes 0..31 (the pre-hashed message; the verify API
    /// takes H directly, RFC 8017 §8.2.2 step 1 / §9.2 step 1).
    const RSA_MHASH: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    /// PKCS#1 v1.5 signature over EM(h1) — Python pow(em, d, n),
    /// byte-identical to the OpenSSL 3.5.7 `pkeyutl` raw-DigestInfo signature
    const RSA_SIG_PKCS15: &str = "06235b6053193a407370e3e89295b1bd5af82adefb9852df0d04e3e481b57b13\
    a51ea8dcc65a0eb4b8475459afc119a60ec376782e34acf531170b65d21c0671\
    c29fa954a7c88dec29fdb913cdd9ca597f00374c46927c36af86d0b29c1984cb\
    824739217598d27869dfca8c6e38e3c6ffe479cf96addf42624b066b2918f317";

    /// RSA_SIG_PKCS15 with the last byte's LSB flipped (s′ = s+1 < n)
    const RSA_SIG_PKCS15_FLIP: &str = "06235b6053193a407370e3e89295b1bd5af82adefb9852df0d04e3e481b57b13\
    a51ea8dcc65a0eb4b8475459afc119a60ec376782e34acf531170b65d21c0671\
    c29fa954a7c88dec29fdb913cdd9ca597f00374c46927c36af86d0b29c1984cb\
    824739217598d27869dfca8c6e38e3c6ffe479cf96addf42624b066b2918f316";

    /// PSS signature over EMSA-PSS(h1, salt = 32 × 0xA5) — Python
    /// pow(em, d, n); roundtrip-decoded to recover exactly that salt
    const RSA_SIG_PSS: &str = "2435a8ff3b7710ff47cbd6379925e4a5e0dda7ed2f537084c308f9ec3442a913\
    f9f0685faa76a681533ceeeae8c69ec3d0bd53afbccdd2e54ed0285cfe8fb7b2\
    be0a36a5b5c504bd4fd567edbf70b89e7185b5196ce73db420ba65e9f5d6f490\
    a236da7ae44a0a9880b5cdb923ba4104ee4bf9942e78f08afc55d3c7e511e1c9";

    /// EMSA-PKCS1-v1_5 encoding of h1 (what sig^e mod n must equal)
    const RSA_EM_PKCS15: &str = "0001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
    ffffffffffffffffffffffff003031300d060960864801650304020105000420\
    000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    /// sha256("wrong hash") — a valid but different digest.
    const RSA_WRONG_HASH: &str = "e385e5689bb882cc7f9fb31c192bcc5010b61d4dc38390080af8be3a3783c5fe";
    #[test]
    fn bignum_os2ip_i2osp_roundtrip() {
        // roundtrip arbitrary byte strings of every length 0..70
        for len in 0..70usize {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 89 + 7) as u8).collect();
            let x = bignum::os2ip(&bytes);
            assert_eq!(bignum::i2osp(&x, len).unwrap(), bytes, "roundtrip len {len}");
        }
        // leading zero octets do not change the value
        assert_eq!(bignum::os2ip(&[0x00, 0x00, 0x01, 0x00]), bignum::os2ip(&[0x01, 0x00]));
        // i2osp zero-pads and rejects oversized values ("integer too large")
        let x = bignum::os2ip(&from_hex("0001ff"));
        assert_eq!(bignum::i2osp(&x, 8).unwrap(), vec![0, 0, 0, 0, 0, 0, 1, 0xff]);
        assert_eq!(bignum::i2osp(&x, 1).unwrap_err(), "i2osp: integer too large");
        assert_eq!(bignum::i2osp(&bignum::os2ip(&[]), 5).unwrap(), vec![0u8; 5]);
        // add/sub sanity — sub is Option, None on underflow (documented)
        let a = bignum::os2ip(&from_hex("01ffffffffffffffff"));
        let sum = bignum::add(&a, &bignum::os2ip(&[0x02]));
        assert_eq!(
            to_hex(&bignum::i2osp(&sum, 9).unwrap()),
            "020000000000000001"
        );
        let diff = bignum::sub(&sum, &bignum::os2ip(&[0x02])).unwrap();
        assert_eq!(
            to_hex(&bignum::i2osp(&diff, 9).unwrap()),
            "01ffffffffffffffff"
        );
        assert!(bignum::sub(&bignum::os2ip(&[0x02]), &sum).is_none());
        // cmp
        assert_eq!(bignum::cmp(&a, &sum), std::cmp::Ordering::Less);
        assert_eq!(bignum::cmp(&sum, &a), std::cmp::Ordering::Greater);
        assert_eq!(bignum::cmp(&sum, &sum), std::cmp::Ordering::Equal);
    }

    #[test]
    fn bignum_mul_schoolbook_vs_python() {
        // products computed independently with Python 3 big ints
        // (x*y hex values in the cross-check transcript)
        let cases: [(&str, &str, &str); 4] = [
            (
                "01",
                "ffffffffffffffff",
                "ffffffffffffffff",
            ),
            (
                "deadbeefcafebabe0123456789abcdef",
                "0123456789abcdefdeadbeefcafebabe",
                "fd5bdeeeb2a01e4069a26f490b6e279038f0d670e5ea427eb689f4ea447d62",
            ),
            (
                "8000000000000000000000000000000000000000000000000000000000000000\
                16df6978f2a93e8aac2d6940a30ef7a2f7ec96fbb0e138b71dabdb21ad8dbc25",
                "8000000000000000000000000000000000000000000000000000000000000000\
                1593988c050cef0d996b745c3f1aa4594d8cccac8ef5c90672058132ea0994d1",
                "4000000000000000000000000000000000000000000000000000000000000000\
                163981027bdb16cc22cc6ece7114cdfe22bcb1d41feb80dec7d8ae2a4bcba87b\
                01ed8391a59c3c6d945f356eacf709e9741d39a14b6636182c32302ff8295fd9\
                c3326cd222ba3435c91c58c5257cfa26d74b8113979b087189066b0410c8fe35",
            ),
            (
                "7fffffffffffffffffffffffffffffff",
                "fffffffffffffffffffffffffffffffe",
                "7ffffffffffffffffffffffffffffffe00000000000000000000000000000002",
            ),
        ];
        for (i, (x, y, xy)) in cases.iter().enumerate() {
            let prod = bignum::mul(&bignum::os2ip(&from_hex(x)), &bignum::os2ip(&from_hex(y)));
            let want = from_hex(xy);
            assert_eq!(
                bignum::i2osp(&prod, want.len()).unwrap(),
                want,
                "mul case {} ({} × {})",
                i,
                x,
                y
            );
        }
    }

    #[test]
    fn montgomery_cios_matches_plain_modmul() {
        let n = bignum::os2ip(&from_hex(RSA_N));
        // Python: n0' = -n^-1 mod 2^64 = fd932e3d99fb1be3
        let n0p = bignum::montgomery_context(&n);
        assert_eq!(n0p, 0xfd932e3d99fb1be3);
        // mont_mul computes x·y·R⁻¹ mod n; the expected values are
        // (x·y·R⁻¹) mod n with R = 2^1024, computed in Python by the
        // ground-truth script (which also simulates this CIOS limb-for-limb
        // and confirms T < 2n for every tuple). The three tuples are
        // sha256-seeded pseudo-random operands < n (limbs 1..3, exercising
        // the short-operand padding paths); n0' below is the Python value.
        let cases: [(&str, &str, &str); 3] = [
            (
                "f8cfab9ce960960379109c89fdc1748a0c9ff087a452d39f4a0be41660da530a",
                "e0042490088cfb1775a7a4dd84462a2d62cdd3a20aad4d3ec09b2cb02e816017",
                "060ecf6174d0af311df9116b49d739aa0f144203e0f931461197e07d8d047096\
                acb8667499bef66c54da01b453f632f862473f15d536e05fe43d592c5402f3ea\
                ea3fce9f6f3a4d53dff0c3e8aead09942df97cae7f67d3b3cf737c2bde553db5\
                ad5ed0f4600f115d691306ffa804bd46d96fbad1d63d36f9f3a63b18930298d6",
            ),
            (
                "08d33327959093d32a8136413ff469ce037bebb0753acd4ae563cd9dc248cb25",
                "151bb76f1f4cfa9186d0eb65ce4733532bc7289a23c5f05137eaa033783fd860",
                "01169f50239264500bc260459a8b83cef2e6ac26019b7b908717b86a3479601d\
                f5b1702545f5c442b18e54075add4f0aabfc147e2c25bfb8fe6db904fea8d9fe\
                4db64582e2930357f6f0144130f7450897a59c13a4bad9267df7ad3ec8881e45\
                40045a1da39b43dbb9638153f72b54b8fa6069472e24356617e0746d17925675",
            ),
            (
                "2d566f4eb9dc25cba5fe21d959b5e975f43c78a82878278a946d5cb0d6e919f5",
                "21170acadb726c53b48fb7bd84c9ac4adde4a7c86b2d100258595b898db1d42c",
                "21404b58e41648b3a991e0ff6730a47d2da47a164c6e9673f0d496a95932224f\
                dd0176b0d085593b9fc1b331b4d009ce06c7f57fc83032990aac002b565fbc58\
                3667f733fe6f244b7609af59f45d2c6a83c442c0d61346e952c552c955b756e8\
                a6c8a8fcfa53cf0571cff7e9080bcfe382608eb2ad18c9f224ae08ef65f836f8",
            ),
        ];
        for (i, (x, y, expected)) in cases.iter().enumerate() {
            let xl = bignum::os2ip(&from_hex(x));
            let yl = bignum::os2ip(&from_hex(y));
            let got = bignum::mont_mul(&xl, &yl, &n, n0p);
            assert_eq!(
                bignum::i2osp(&got, 128).unwrap(),
                from_hex(expected),
                "montgomery case {} (x={}, y={})",
                i,
                x,
                y
            );
        }
    }

    /// n − 1 (the EDGEX value from the cross-check).
    const RSA_N_MINUS_1: &str = "4000000000000000000000000000000000000000000000000000000000000000\
    163981027bdb16cc22cc6ece7114cdfe22bcb1d41feb80dec7d8ae2a4bcba87b\
    01ed8391a59c3c6d945f356eacf709e9741d39a14b6636182c32302ff8295fd9\
    c3326cd222ba3435c91c58c5257cfa26d74b8113979b087189066b0410c8fe34";
    /// (n−1)·(n−1)·R⁻¹ mod n — the EDGE expected result.
    const RSA_EDGE_RESULT: &str = "00f0045e4d3294d2f2ea696c292f44610f513aaaf3ae6aa57109b03eb10f0b25\
    eb6d8816f76be707e80edd2d0dd1c79d2ab0db1efbcab190725ee33ead804b12\
    a0bb732af655df48b2a43d153a7240413c1b15fed41a29c216ba50d085553ad0\
    503261f67404d7d5bad475cfefeeae6a382a1e7a00c7556eddd715f142741fbd";
    /// (n−1)·2·R⁻¹ mod n — the NOEDGE expected result.
    const RSA_NOEDGE_RESULT: &str = "3e1ff743659ad65a1a2b2d27ada1773de15d8aaa18a32ab51dec9f829de1e9b4\
    3f5e70d48d0348bc52aeb47455713ec3cd5afb9628561dbde31ae7acf0cb1255\
    c0769d3bb8f07ddc2f16bb4438128966fbe70da3a331e293febd8e8eed7eea39\
    22cda8e53ab0848a53736d25459f9d5266f7441f960c5d93cd583f218be0bebb";

    #[test]
    fn montgomery_cios_final_carry_edge() {
        // Pairs chosen so the Python CIOS simulation in the ground-truth
        // script (which mirrors this implementation limb-for-limb) confirms
        // the FINAL-CARRY-LIMB branch:
        //   EDGE:    x = y = n−1 → the k+1-limb accumulator BEFORE the final
        //            conditional subtract is
        //            T = 40f0045e4d3294d2f2ea696c292f44610f513aaaf3ae6aa57109b03eb10f0b2601a709197346fdd40adb4bfb7ee6959b4d6d8cf31bb6326f3a379168f94bf38da2a8f6bc9bf21bb647037283e7694a2ab0384fa01f805fda42ec81007d7e9aaa1364cec896bf0c0b83f0ce95156ba8910f759f8d98625de066dd80f5533d1df2
        //            (T ≥ n ⇒ the single final subtraction fires);
        //   NOEDGE:  x = n−1, y = 2 → T < n, no subtraction.
        // Both results equal Python's (x·y·R⁻¹) mod n.
        let n = bignum::os2ip(&from_hex(RSA_N));
        let n0p = bignum::montgomery_context(&n);
        let edge = bignum::mont_mul(
            &bignum::os2ip(&from_hex(RSA_N_MINUS_1)),
            &bignum::os2ip(&from_hex(RSA_N_MINUS_1)),
            &n,
            n0p,
        );
        assert_eq!(
            bignum::i2osp(&edge, 128).unwrap(),
            from_hex(RSA_EDGE_RESULT),
            "edge case: product ≥ n must survive the final subtract"
        );
        let noedge = bignum::mont_mul(
            &bignum::os2ip(&from_hex(RSA_N_MINUS_1)),
            &bignum::os2ip(&[0x02]),
            &n,
            n0p,
        );
        assert_eq!(
            bignum::i2osp(&noedge, 128).unwrap(),
            from_hex(RSA_NOEDGE_RESULT),
            "no-edge case: T < n, unchanged by the final subtract"
        );
    }

    #[test]
    fn rsa_pkcs1_v1_5_sha256_verify_rfc8017_key() {
        // Test-name note: RFC 8017 ships no example key (§A.1.1 is ASN.1
        // syntax only — see DEVIATION NOTE above); the embedded key/signature
        // pair is the deterministically generated one whose Python and
        // OpenSSL 3.5.7 signatures are byte-identical (PKCS#1 v1.5 is
        // deterministic).
        let n = from_hex(RSA_N);
        let e = from_hex(RSA_E);
        let mhash = from_hex(RSA_MHASH);
        let sig = from_hex(RSA_SIG_PKCS15);
        rsa::verify_pkcs1_v1_5_sha256(&n, &e, &mhash, &sig).unwrap();
        // direct primitive cross-check (exercises the spec-named API):
        // mont_pow(sig, e, n, ctx) must I2OSP to the exact EMSA-PKCS1-v1_5
        // encoding computed by Python (00 01 ff… 00 ||
        // 3031300d060960864801650304020105000420 || h1)
        let n_big = bignum::os2ip(&n);
        let ctx = bignum::montgomery_context(&n_big);
        let m = bignum::mont_pow(&bignum::os2ip(&sig), &bignum::os2ip(&e), &n_big, ctx);
        assert_eq!(
            bignum::i2osp(&m, n.len()).unwrap(),
            from_hex(RSA_EM_PKCS15),
            "modpow(sig, e, n) must decode to the Python-computed EM"
        );
    }

    #[test]
    fn rsa_pkcs1_v1_5_rejects_bitflip_and_wrong_hash() {
        let n = from_hex(RSA_N);
        let e = from_hex(RSA_E);
        let mhash = from_hex(RSA_MHASH);
        // last signature byte flipped (…aed4bc → …aed4bd): s changes ⇒ the
        // recovered EM cannot match ⇒ rejected at the EM-compare stage
        assert_eq!(
            rsa::verify_pkcs1_v1_5_sha256(&n, &e, &mhash, &from_hex(RSA_SIG_PKCS15_FLIP))
                .unwrap_err(),
            "rsa: PKCS#1 v1.5 encoded message mismatch"
        );
        // same signature against a different (valid) hash: EM' differs
        assert_eq!(
            rsa::verify_pkcs1_v1_5_sha256(&n, &e, &from_hex(RSA_WRONG_HASH), &from_hex(RSA_SIG_PKCS15))
                .unwrap_err(),
            "rsa: PKCS#1 v1.5 encoded message mismatch"
        );
    }

    #[test]
    fn rsa_pss_sha256_verify_fixed_salt() {
        let n = from_hex(RSA_N);
        let e = from_hex(RSA_E);
        let mhash = from_hex(RSA_MHASH);
        let sig = from_hex(RSA_SIG_PSS);
        // fixed salt = 32 × 0xA5, emBits = 1022: the Python pow() signature
        // roundtrip-decodes (public-key math) to exactly salt a5×32, and the
        // same Python EMSA-PSS-VERIFY also accepts an OpenSSL 3.5.7-produced
        // PSS signature (recovered salt, 32 bytes) — see ground truth.
        rsa::verify_pss_sha256(&n, &e, 32, &mhash, &sig).unwrap();
        // any corrupted signature must be rejected (stage unspecified)
        let mut bad = sig.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 0x01;
        assert!(rsa::verify_pss_sha256(&n, &e, 32, &mhash, &bad).is_err());
    }

    #[test]
    fn rsa_pss_rejects_wrong_salt_len() {
        // Distinct error per §9.1.2 stage, exactly as recorded in the
        // ground truth: the real DB is 62 zero octets, 0x01, salt.
        let n = from_hex(RSA_N);
        let e = from_hex(RSA_E);
        let mhash = from_hex(RSA_MHASH);
        let sig = from_hex(RSA_SIG_PSS);
        // sLen = 31: ps_len grows to 63 so the 0x01 lands inside the
        // checked-zero region
        assert_eq!(
            rsa::verify_pss_sha256(&n, &e, 31, &mhash, &sig).unwrap_err(),
            "rsa/pss: DB padding zeros corrupted"
        );
        // sLen = 33: ps_len shrinks to 61, DB[61] = 0x00 ≠ 0x01
        assert_eq!(
            rsa::verify_pss_sha256(&n, &e, 33, &mhash, &sig).unwrap_err(),
            "rsa/pss: DB separator byte (0x01) missing"
        );
        // sLen = 0: the whole DB including 0x01 must be zero ⇒ fails early
        assert_eq!(
            rsa::verify_pss_sha256(&n, &e, 0, &mhash, &sig).unwrap_err(),
            "rsa/pss: DB padding zeros corrupted"
        );
        // sLen = 200: emLen < hLen + sLen + 2 ⇒ length stage
        assert_eq!(
            rsa::verify_pss_sha256(&n, &e, 200, &mhash, &sig).unwrap_err(),
            "rsa/pss: encoded message too short for salt length"
        );
    }

    #[test]
    fn rsa_rejects_wrong_sig_length() {
        let n = from_hex(RSA_N);
        let e = from_hex(RSA_E);
        let mhash = from_hex(RSA_MHASH);
        let sig = from_hex(RSA_SIG_PKCS15);
        let sig_pss = from_hex(RSA_SIG_PSS);
        // §8.2.2 / §8.1.2 step 1: S must be exactly k = 128 octets
        assert_eq!(
            rsa::verify_pkcs1_v1_5_sha256(&n, &e, &mhash, &sig[..127]).unwrap_err(),
            "rsa: signature length != modulus length"
        );
        let mut long = sig.clone();
        long.push(0x00);
        assert_eq!(
            rsa::verify_pkcs1_v1_5_sha256(&n, &e, &mhash, &long).unwrap_err(),
            "rsa: signature length != modulus length"
        );
        assert_eq!(
            rsa::verify_pss_sha256(&n, &e, 32, &mhash, &sig_pss[..127]).unwrap_err(),
            "rsa: signature length != modulus length"
        );
        assert_eq!(
            rsa::verify_pss_sha256(&n, &e, 32, &mhash, &long).unwrap_err(),
            "rsa: signature length != modulus length"
        );
        // RSAVP1 §5.2.2 range check: s = n is in-range-length but out of
        // range ⇒ distinct error
        assert_eq!(
            rsa::verify_pkcs1_v1_5_sha256(&n, &e, &mhash, &n).unwrap_err(),
            "rsa: signature representative out of range"
        );
        assert_eq!(
            rsa::verify_pss_sha256(&n, &e, 32, &mhash, &n).unwrap_err(),
            "rsa: signature representative out of range"
        );
    }

    #[test]
    fn rsa_rejects_degenerate_exponent() {
        // Gate-0004 A2-C1: an attacker-supplied key with e = 1 (or e = 0/2)
        // must NOT verify sig = EM verbatim; RFC 8017 §3.1 requires an odd
        // integer >= 3. Distinct error string pinned by both verify fns.
        let n = from_hex(
            "c8a2064596d7b2f4c9b0a1e60d97f4ce2a1a4a0d45c3b0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f91",
        );
        let e_one = vec![0x01u8];
        let e_two = vec![0x02u8];
        let e_zero: Vec<u8> = Vec::new();
        let sig = vec![0x01u8; n.len()];
        let mhash = [0u8; 32];
        for bad_e in [&e_one, &e_two, &e_zero] {
            assert_eq!(
                rsa::verify_pkcs1_v1_5_sha256(&n, bad_e, &mhash, &sig).unwrap_err(),
                "rsa: public exponent must be an odd integer >= 3"
            );
            assert_eq!(
                rsa::verify_pss_sha256(&n, bad_e, 32, &mhash, &sig).unwrap_err(),
                "rsa: public exponent must be an odd integer >= 3"
            );
        }
        // e = 3 (odd, >= 3) passes the exponent gate; its failure mode is
        // downstream (not the exponent error):
        let e_three = vec![0x03u8];
        assert_ne!(
            rsa::verify_pkcs1_v1_5_sha256(&n, &e_three, &mhash, &sig).unwrap_err(),
            "rsa: public exponent must be an odd integer >= 3"
        );
    }
}

// ---------------------------------------------------------------------------
// X25519 (RFC 7748) — Montgomery ladder over GF(2^255 - 19)
// ---------------------------------------------------------------------------

/// X25519 per RFC 7748: a24 = 121665; the ladder follows RFC §4's
/// pseudocode exactly (x_2/z_2/x_3/z_3, conditional swap per §4's cswap);
/// the scalar clamps per §5's decodeScalar25519 (k[0]&=248, k[31]&=127,
/// k[31]|=64); the u-coordinate masks bit 255 and is NOT otherwise
/// canonicalized — RFC §5: "When receiving such an array, implementations
/// of X25519 (but not X448) MUST mask the most significant bit in the
/// final byte." (quoted verbatim; record-0003 A2-C3: non-canonical
/// u-coordinates are accepted as-is after the mandated decode steps).
///
/// CONTRIBUTORY-BEHAVIOR POLICY (recorded project decision, A2): the ONLY
/// rejection is the all-zero shared secret, TLS 1.3-style, checked with
/// the constant-time `crate::ct_eq` — RFC §6.1: "Both MAY check, without
/// leaking extra information about the value of K, whether K is the
/// all-zero value and abort if so"; §6.1 explains the check exists
/// because "the X25519 function produces that value if it operates on an
/// input corresponding to a point with small order".
///
/// CONSTANT-TIME CHECKLIST (progress review 0002 A3-C6/F13 bar — this is
/// the recorded criterion handed to A2 at the S1→S2 gate; vectors alone
/// do not prove constant-time):
/// - ladder arithmetic (fe_mul/fe_sq/fe_add/fe_sub/fe_mul_small): straight-
///   line, branch-free, fixed fold/carry round counts for every input;
/// - fe_cswap: XOR-mask selection per RFC §4/§5's own cswap definition
///   (mask = 0 - swap), no secret-dependent branch;
/// - scalar/u decode clamps+masking: branch-free bit masks;
/// - the ladder performs the same 255 iterations for every input;
/// - fe_invert branches ONLY on the bits of the PUBLIC constant p-2
///   (never on secret data) — square-and-multiply over a constant
///   exponent;
/// - the all-zero shared-secret check uses `crate::ct_eq` (no early
///   return on secret data);
/// - residual: portable std Rust, no SIMD/asm; §5.1's machine-instruction
///   caveat does not apply (no division on secret data anywhere).
///
/// Representation: five 51-bit limbs (u64), u128 intermediates — the same
/// limb style as this crate's Poly1305. Reduction uses 2^255 ≡ 19
/// (mod 2^255-19); Montgomery form is unnecessary at this limb width (the
/// 19-fold replaces it) — the chartered CIOS Montgomery multiplication
/// lives in `bignum` (RSA path).
pub mod x25519 {
    const MASK51: u64 = (1u64 << 51) - 1;
    /// RFC §4 (quoted verbatim): "The constant a24 is (486662 - 2) / 4 =
    /// 121665 for curve25519/X25519".
    const A24: u64 = 121665;
    /// p = 2^255 - 19 as five 51-bit limbs (derived programmatically:
    /// python `(2**255-19)` decomposed at radix 2^51 — see journal).
    const P: [u64; 5] = [
        0x7ffffffffffed,
        0x7ffffffffffff,
        0x7ffffffffffff,
        0x7ffffffffffff,
        0x7ffffffffffff,
    ];
    /// p - 2 = 2^255 - 21, little-endian bytes. The roadmap pins this as
    /// "inversion exponent p−2 with limb 0 0xffffffeb…": in the 2^64-radix
    /// little-endian rendering the low word is 0xffffffffffffffeb
    /// (asserted by x25519_p_minus_2_exponent_constant; derived with
    /// python `(2**255-21).to_bytes(32,'little')` during implementation).
    const P_MINUS_2: [u8; 32] = [
        0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];

    type Fe = [u64; 5];

    fn fe_zero() -> Fe {
        [0; 5]
    }

    fn fe_one() -> Fe {
        [1, 0, 0, 0, 0]
    }

    /// One carry-propagate pass: limbs masked to 51 bits, carry out of
    /// limb 4 returned (value = Σ limbs·2^51i + ret·2^255, unchanged).
    fn fe_carry(r: &mut Fe) -> u64 {
        let mut c = 0u64;
        for i in 0..5 {
            let v = r[i] + c;
            r[i] = v & MASK51;
            c = v >> 51;
        }
        c
    }

    /// Complete reduction to limbs < 2^51, value ≡ input (mod p): four
    /// UNCONDITIONAL (carry → fold 19·carry into limb 0) rounds — the
    /// carry bounds shrink geometrically (2^54 → ≤1 → ≤1 → 0), so the
    /// fixed round count is provably sufficient and the control flow is
    /// data-independent (CT checklist).
    fn fe_reduce(r: &mut Fe) {
        let mut c = fe_carry(r);
        r[0] += 19 * c; // c < 2^54 → r[0] < 2^59, fits u64
        c = fe_carry(r);
        r[0] += 19 * c; // c ≤ 2^8
        c = fe_carry(r);
        r[0] += 19 * c; // c ≤ 1
        c = fe_carry(r);
        r[0] += 19 * c; // c ≤ 1 (worst case r[0] ≤ 18 pre-fold → ≤ 37)
        let final_c = fe_carry(r); // provably 0 (bounded above)
        debug_assert_eq!(final_c, 0);
    }

    /// a + b mod p. Inputs' limbs < 2^51 → a_i + b_i < 2^52, no overflow.
    fn fe_add(a: &Fe, b: &Fe) -> Fe {
        let mut r = [0u64; 5];
        for i in 0..5 {
            r[i] = a[i] + b[i];
        }
        fe_reduce(&mut r);
        r
    }

    /// a - b mod p. 2·P[i] ≥ 2^52 - 2 > b_i (limbs < 2^51), so adding 2p
    /// first can never underflow.
    fn fe_sub(a: &Fe, b: &Fe) -> Fe {
        let mut r = [0u64; 5];
        for i in 0..5 {
            r[i] = a[i] + 2 * P[i] - b[i];
        }
        fe_reduce(&mut r);
        r
    }

    /// Full schoolbook product (limbs < 2^51 → u128 partials < 2^105)
    /// with the 19-fold applied inside the accumulation, then complete
    /// reduction. Branch-free on data.
    fn fe_mul(a: &Fe, b: &Fe) -> Fe {
        let mut t = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                let prod = (a[i] as u128) * (b[j] as u128);
                let k = i + j;
                if k < 5 {
                    t[k] += prod;
                } else {
                    t[k - 5] += 19 * prod;
                }
            }
        }
        let mut r = [0u64; 5];
        let mut c: u128 = 0;
        for i in 0..5 {
            let v = t[i] + c;
            r[i] = (v as u64) & MASK51;
            c = v >> 51;
        }
        // narrow-carry c < 2^54 fits u64; complete reduction from here:
        r[0] += 19 * (c as u64);
        let mut c2 = fe_carry(&mut r);
        r[0] += 19 * c2;
        c2 = fe_carry(&mut r);
        r[0] += 19 * c2;
        c2 = fe_carry(&mut r);
        r[0] += 19 * c2;
        c2 = fe_carry(&mut r);
        debug_assert_eq!(c2, 0);
        r
    }

    fn fe_sq(a: &Fe) -> Fe {
        fe_mul(a, a)
    }

    /// Small-constant multiply (a24 · E): limb-scalar products < 2^68 in
    /// u128, then the same complete reduction.
    fn fe_mul_small(a: &Fe, c: u64) -> Fe {
        let mut t = [0u128; 5];
        for i in 0..5 {
            t[i] = (a[i] as u128) * (c as u128);
        }
        let mut r = [0u64; 5];
        let mut c1: u128 = 0;
        for i in 0..5 {
            let v = t[i] + c1;
            r[i] = (v as u64) & MASK51;
            c1 = v >> 51;
        }
        r[0] += 19 * (c1 as u64); // c1 < 2^17
        let mut c2 = fe_carry(&mut r);
        r[0] += 19 * c2;
        c2 = fe_carry(&mut r);
        r[0] += 19 * c2;
        c2 = fe_carry(&mut r);
        debug_assert_eq!(c2, 0);
        r
    }

    /// Constant-time conditional swap per RFC §4/§5's own cswap
    /// definition: dummy = mask AND (a XOR b); a ^= dummy; b ^= dummy;
    /// mask = 0 - swap. No branch on swap.
    fn fe_cswap(a: &mut Fe, b: &mut Fe, swap: u8) {
        let m = 0u64.wrapping_sub(swap as u64);
        for i in 0..5 {
            let dummy = m & (a[i] ^ b[i]);
            a[i] ^= dummy;
            b[i] ^= dummy;
        }
    }

    /// Constant-time conditional subtract of p (borrow chain + masked
    /// selection): canonicalizes a value < 2^255 into [0, p).
    fn fe_canonicalize(x: &Fe) -> Fe {
        let mut borrow: u64 = 0;
        let mut d = [0u64; 5];
        for i in 0..5 {
            let bi = P[i] + borrow;
            let di = x[i].wrapping_sub(bi);
            borrow = di >> 63;
            d[i] = di & MASK51;
        }
        let m = 0u64.wrapping_sub(borrow); // all-ones if x < p (keep x)
        let mut out = [0u64; 5];
        for i in 0..5 {
            out[i] = (d[i] & !m) | (x[i] & m);
        }
        out
    }

    fn fe_from_bytes(s: &[u8; 32]) -> Fe {
        let w = |lo: usize| u64::from_le_bytes(s[lo..lo + 8].try_into().unwrap());
        let (w0, w1, w2, w3) = (w(0), w(8), w(16), w(24));
        [
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ]
    }

    /// Canonical little-endian serialization: complete reduction, then
    /// the constant-time conditional subtract of p.
    fn fe_to_bytes(x: &Fe) -> [u8; 32] {
        let mut r = *x;
        fe_reduce(&mut r);
        r = fe_canonicalize(&r);
        let mut out = [0u8; 32];
        let mut words = [0u64; 4];
        words[0] = r[0] | (r[1] << 51);
        words[1] = (r[1] >> 13) | (r[2] << 38);
        words[2] = (r[2] >> 26) | (r[3] << 25);
        words[3] = (r[3] >> 39) | (r[4] << 12);
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&words[i].to_le_bytes());
        }
        out
    }

    /// Modular inversion by exponentiation to p-2 (RFC §4: "Return x_2 *
    /// (z_2^(p - 2))"). Branches ONLY on the bits of the public constant
    /// exponent (see the module CT checklist).
    fn fe_invert(x: &Fe) -> Fe {
        let mut r = fe_one();
        for t in (0..255).rev() {
            r = fe_sq(&r);
            let bit = (P_MINUS_2[t / 8] >> (t % 8)) & 1;
            if bit == 1 {
                r = fe_mul(&r, x);
            }
        }
        r
    }

    /// RFC §5 decodeScalar25519: k[0] &= 248; k[31] &= 127; k[31] |= 64.
    fn clamp_scalar(scalar: &[u8; 32]) -> [u8; 32] {
        let mut k = *scalar;
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        k
    }

    /// X25519(k, u): returns None iff the shared secret is the all-zero
    /// value (constant-time check via crate::ct_eq — the recorded,
    /// TLS 1.3-style contributory policy; RFC §6.1 quoted in module docs).
    pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
        let k = clamp_scalar(scalar);
        // RFC §5 (verbatim in module docs): implementations of X25519
        // MUST mask the most significant bit in the final byte of u.
        let mut ub = *u;
        ub[31] &= 127;
        let x1 = fe_from_bytes(&ub);

        // RFC §4 ladder, bits = 255, t = bits-1 .. 0 (255 iterations).
        let mut x2 = fe_one();
        let mut z2 = fe_zero();
        let mut x3 = x1;
        let mut z3 = fe_one();
        let mut swap: u8 = 0;
        for t in (0..255).rev() {
            let kt = (k[t / 8] >> (t % 8)) & 1;
            let new_swap = swap ^ kt;
            fe_cswap(&mut x2, &mut x3, new_swap);
            fe_cswap(&mut z2, &mut z3, new_swap);
            swap = kt;

            let a = fe_add(&x2, &z2);
            let aa = fe_sq(&a);
            let b = fe_sub(&x2, &z2);
            let bb = fe_sq(&b);
            let e = fe_sub(&aa, &bb);
            let c = fe_add(&x3, &z3);
            let d = fe_sub(&x3, &z3);
            let da = fe_mul(&d, &a);
            let cb = fe_mul(&c, &b);
            let dacb_add = fe_add(&da, &cb);
            let dacb_sub = fe_sub(&da, &cb);
            x3 = fe_sq(&dacb_add);
            z3 = fe_mul(&x1, &fe_sq(&dacb_sub));
            x2 = fe_mul(&aa, &bb);
            let a24e = fe_mul_small(&e, A24);
            let aa_a24e = fe_add(&aa, &a24e);
            z2 = fe_mul(&e, &aa_a24e);
        }
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);

        let zinv = fe_invert(&z2);
        let out = fe_to_bytes(&fe_mul(&x2, &zinv));
        if crate::ct_eq(&out, &[0u8; 32]) {
            None
        } else {
            Some(out)
        }
    }

    /// Basepoint u = 9 ("a byte with value 9, followed by 31 zero bytes",
    /// RFC §6.1).
    pub const BASEPOINT: [u8; 32] = {
        let mut b = [0u8; 32];
        b[0] = 9;
        b
    };

    /// K_A = X25519(a, 9). The basepoint has order ℓ and a clamped scalar
    /// k = 2^254 + 8j (j < 2^251) satisfies k ≢ 0 (mod ℓ) — k < 2^255 <
    /// 8ℓ and ℓ is odd, so k = m·ℓ would force m ≡ 0 (mod 8), impossible
    /// for m < 8 — the all-zero output cannot occur; `expect` documents
    /// that invariant rather than silently mapping None.
    pub fn public_from_private(scalar: &[u8; 32]) -> [u8; 32] {
        x25519(scalar, &BASEPOINT).expect(
            "basepoint scalar-mult cannot yield all-zero for a clamped scalar (order argument)",
        )
    }

    // --------------------------- tests -----------------------------------

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{from_hex, to_hex};

        #[test]
        fn x25519_p_minus_2_exponent_constant() {
            // Roadmap pin: "inversion exponent p−2 with limb 0 0xffffffeb…".
            // p-2 little-endian = eb ff…ff 7f; the 2^64-radix low word is
            // 0xffffffffffffffeb; the 51-bit limb decomposition matches the
            // P constant layout. Derived programmatically (python:
            // (2**255-21).to_bytes(32,'little')) — see journal.
            let mut e = [0xffu8; 32];
            e[0] = 0xeb;
            e[31] = 0x7f;
            assert_eq!(P_MINUS_2, e);
            assert_eq!(
                u64::from_le_bytes(P_MINUS_2[0..8].try_into().unwrap()),
                0xffffffffffffffeb
            );
            assert_eq!(P[0], 0x7ffffffffffed);
        }

        #[test]
        fn x25519_rfc7748_5_2_vector1() {
            // RFC 7748 §5.2, first X25519 vector (copied verbatim from the
            // fetched RFC text; /tmp/rfc7748x.txt lines 575-588).
            let k = from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
            let u = from_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
            let want = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552";
            let mut kb = [0u8; 32];
            kb.copy_from_slice(&k);
            let mut ub = [0u8; 32];
            ub.copy_from_slice(&u);
            let out = x25519(&kb, &ub).expect("vector1 output is non-zero");
            assert_eq!(to_hex(&out), want);
        }

        #[test]
        fn x25519_rfc7748_5_2_vector2_non_canonical_u() {
            // RFC 7748 §5.2, second X25519 vector. Its u-coordinate's top
            // bit is set (first byte 0xe5) — this doubles as the
            // non-canonical-acceptance test (record-0003 A2-C3): the
            // mandated decode (mask bit 255, little-endian, arithmetic mod
            // 2^255-19) is applied with NO canonical-form rejection.
            // RFC §5 verbatim: "When receiving such an array,
            // implementations of X25519 (but not X448) MUST mask the most
            // significant bit in the final byte."
            let k = from_hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
            let u = from_hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
            let want = "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957";
            let mut kb = [0u8; 32];
            kb.copy_from_slice(&k);
            let mut ub = [0u8; 32];
            ub.copy_from_slice(&u);
            let out = x25519(&kb, &ub).expect("vector2 output is non-zero");
            assert_eq!(to_hex(&out), want);
        }

        #[test]
        fn x25519_rfc7748_6_1_dh() {
            // RFC 7748 §6.1 test vector (verbatim from the fetched RFC):
            // K_A = X25519(a, 9), K_B = X25519(b, 9),
            // K = X25519(a, K_B) = X25519(b, K_A).
            let a = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
            let b = from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
            let ka = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
            let kb = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
            let k = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
            let mut ab = [0u8; 32];
            ab.copy_from_slice(&a);
            let mut bb = [0u8; 32];
            bb.copy_from_slice(&b);
            let pub_a = public_from_private(&ab);
            let pub_b = public_from_private(&bb);
            assert_eq!(to_hex(&pub_a), ka);
            assert_eq!(to_hex(&pub_b), kb);
            let mut pub_bb = [0u8; 32];
            pub_bb.copy_from_slice(&from_hex(kb));
            let mut pub_ab = [0u8; 32];
            pub_ab.copy_from_slice(&from_hex(ka));
            let s1 = x25519(&ab, &pub_bb).expect("shared secret non-zero");
            let s2 = x25519(&bb, &pub_ab).expect("shared secret non-zero");
            assert_eq!(to_hex(&s1), k);
            assert_eq!(to_hex(&s2), k);
            assert_eq!(to_hex(&s1), to_hex(&s2));
        }

        #[test]
        fn x25519_rejects_all_zero_shared_secret() {
            // RFC §6.1: the function produces the all-zero value on
            // small-order inputs; the recorded policy (A2) rejects ONLY
            // that case, TLS 1.3-style, via constant-time ct_eq.
            // u = all-zero → x_1 = 0 → ladder yields 0 → None.
            let k = [1u8; 32];
            let u = [0u8; 32];
            assert!(x25519(&k, &u).is_none());
        }

        #[test]
        fn x25519_public_matches_scalar_mult() {
            // public_from_private(a) == x25519(a, basepoint 9).
            let a = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
            let mut ab = [0u8; 32];
            ab.copy_from_slice(&a);
            let via_pub = public_from_private(&ab);
            let via_x = x25519(&ab, &BASEPOINT).expect("basepoint output non-zero");
            assert_eq!(via_pub, via_x);
        }

        /// RFC 7748 §5.2 iterated test harness: k and u both start at
        /// "090000…00" (verbatim from the RFC); each iteration
        /// (k, u) := (X25519(k, u), k) — X25519 re-clamps k internally per
        /// the function definition. #[ignore]: execution-mode decision
        /// D-0032 — iterated vectors run RELEASE-MODE ONLY (never as a
        /// default debug-mode CI test; the 1M run takes minutes even
        /// optimized).
        fn iterated(iterations: u32) -> String {
            let mut k = [0u8; 32];
            let mut u = [0u8; 32];
            k[0] = 9;
            u[0] = 9;
            for _ in 0..iterations {
                let kk = k;
                let out = x25519(&kk, &u).expect("iterated chain never all-zero");
                u = k;
                k = out;
            }
            to_hex(&k)
        }

        #[test]
        #[ignore]
        fn x25519_iterated_rfc7748_1000() {
            // RFC 7748 §5.2 verbatim: "After 1,000 iterations:
            // 684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
            assert_eq!(
                iterated(1000),
                "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
            );
        }

        #[test]
        #[ignore]
        fn x25519_iterated_rfc7748_1m() {
            // RFC 7748 §5.2 verbatim: "After 1,000,000 iterations:
            // 7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424"
            assert_eq!(
                iterated(1_000_000),
                "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424"
            );
        }
    }
}
// ===========================================================================
// rsa_sign — RSA PRIVATE-KEY SIGNING (RSASP1) — RSASSA-PKCS1-v1_5 + RSASSA-PSS
// (RFC 8017 §5.2.1, §8.1.1/§8.2.1, §9.1.1, §9.2). Task 1-c, S2 wave 1.
// Needed by the S2 loopback TLS 1.3 test-server for CertificateVerify.
//
// MERGE SAFETY: this section is a PURE APPEND to lib.rs — no existing line
// was modified. It reuses ONLY public APIs: crate::bignum (os2ip / i2osp /
// cmp / bit_len / modpow), crate::sha1::digest, crate::sha256::digest.
//
// CONSTANT-TIME HONESTY (project bar A2 / D-0031): this crate's
// constant-time claims apply to PUBLIC-operand paths. Private-key
// operations (RSASP1: s = m^d mod n via bignum::modpow) are a DOCUMENTED
// ACCEPTED RISK — mont_pow branches on private-exponent bits and runs
// data-dependent Montgomery arithmetic, so RSASP1 leaks timing/caches to
// co-located observers. Shipped for the loopback test-server ONLY; not for
// production signing. Zero `unsafe` everywhere (crate-wide
// #![forbid(unsafe_code)], mechanical).
//
// SALT / ENTROPY SEAM: PSS salts are an EXPLICIT PARAMETER of
// sign_pss_sha256 / sign_pss_generic. This crate stays zero-dependency and
// non-entropy-consuming; the caller supplies OS-entropy salt (via
// holo_util::rand::os_fill).
// ===========================================================================

pub mod rsa_sign {
    use crate::bignum;
    use crate::sha256;
    use std::cmp::Ordering;

    /// EMSA-PSS trailer field octet (RFC 8017 §9.1.1 step 12: "0xbc").
    const PSS_TRAILER: u8 = 0xbc;

    /// DER encoding T of the SHA-1 DigestInfo without the hash octets —
    /// RFC 8017 §9.2 note 1, VERBATIM: "SHA-1:   (0x)30 21 30 09 06 05 2b
    /// 0e 03 02 1a 05 00 04 14 || H." Own copy (the crate::rsa prefix consts
    /// are public, but this module stays self-contained for merge-safety;
    /// equality with the hand-assembled DER is pinned by a test).
    pub const DIGEST_INFO_SHA1: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
        0x14,
    ];

    /// RFC 8017 §9.2 note 1, VERBATIM: "SHA-256: (0x)30 31 30 0d 06 09 60 86
    /// 48 01 65 03 04 02 01 05 00 04 20 || H." Byte-identical to
    /// `crate::rsa::DIGEST_INFO_SHA256` (pinned equal by
    /// rsa_sign_digestinfo_prefixes_match_crate_rsa).
    pub const DIGEST_INFO_SHA256: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x01, 0x05, 0x00, 0x04, 0x20,
    ];

    /// SHA-256 wrapped as `fn(&[u8]) -> Vec<u8>` — the concrete instance the
    /// public SHA-256 path feeds to `sign_pss_generic`. (The SHA-1 instance
    /// for the parametric path lives in rsa_sign_tests, which drives
    /// `sign_pss_generic` with the NIST CAVS SHA-1 vectors; the parametric
    /// `hash: fn(&[u8]) -> Vec<u8>` parameter IS the seam.)
    fn sha256_v(data: &[u8]) -> Vec<u8> {
        sha256::digest(data).to_vec()
    }

    /// RSASP1 (RFC 8017 §5.2.1) with the (n, d) private-key form. The task
    /// text said "§5.1.2" — that number is RSADP (decryption); the signature
    /// primitive RSASP1 lives in §5.2.1 (deviation recorded in the report).
    ///
    /// `n`/`d` are big-endian modulus / private exponent octets, `m` the
    /// message representative as big-endian octets. §5.2.1 step 1: "If the
    /// message representative m is not between 0 and n − 1, output 'message
    /// representative out of range'" (here: "rsa_sign: representative out of
    /// range" — unsigned octets make 0 ≤ m inherent). Step 2a: s = m^d mod n
    /// via bignum::modpow (Montgomery, MSB-first square-and-multiply — see
    /// the constant-time note above). Step 3 analog: I2OSP(s, k), k = octet
    /// length of n. NOT constant-time — accepted risk, see module docs.
    pub(crate) fn rsasp1(n: &[u8], d: &[u8], m: &[u8]) -> Result<Vec<u8>, String> {
        if n.is_empty() {
            return Err("rsa_sign: empty modulus".to_string());
        }
        if n[n.len() - 1] & 1 == 0 {
            return Err("rsa_sign: modulus must be odd (Montgomery requirement)".to_string());
        }
        if d.is_empty() {
            return Err("rsa_sign: empty private exponent".to_string());
        }
        let n_big = bignum::os2ip(n);
        let m_big = bignum::os2ip(m);
        // RFC 8017 §5.2.1 step 1: 0 ≤ m < n.
        if bignum::cmp(&m_big, &n_big) != Ordering::Less {
            return Err("rsa_sign: representative out of range".to_string());
        }
        // Step 2a: s = m^d mod n.
        let s = bignum::modpow(&m_big, &bignum::os2ip(d), &n_big);
        // Output: exactly k = n.len() octets, big-endian. Unreachable error
        // arm: s < n < 2^(8k) ⇒ always fits.
        bignum::i2osp(&s, n.len())
            .map_err(|_| "rsa_sign: I2OSP overflow (unreachable: s < n)".to_string())
    }

    /// EMSA-PKCS1-v1_5 encoding (RFC 8017 §9.2, steps 2–6, hash-agnostic):
    /// EM = 0x00 || 0x01 || PS(0xff × (k − tLen − 3)) || 0x00 || T, with
    /// T = digest_info_prefix || H (tLen = len(prefix) + len(H)). §9.2 step
    /// 3 note: emLen ≥ tLen + 11 ⇒ the PS/FF run is ≥ 8 octets; violation is
    /// the distinct "FF run" error. Deterministic by construction.
    fn pkcs1_v15_encode(
        k: usize,
        digest_info_prefix: &[u8],
        mhash: &[u8],
    ) -> Result<Vec<u8>, String> {
        let t_len = digest_info_prefix.len() + mhash.len();
        if k < t_len + 11 {
            return Err(
                "rsa_sign: modulus too short for PKCS#1 v1.5 encoding (FF run < 8)".to_string(),
            );
        }
        let mut em = Vec::with_capacity(k);
        em.push(0x00);
        em.push(0x01);
        em.extend(std::iter::repeat(0xff).take(k - t_len - 3));
        em.push(0x00);
        em.extend_from_slice(digest_info_prefix);
        em.extend_from_slice(mhash);
        debug_assert_eq!(em.len(), k);
        Ok(em)
    }

    /// RSASSA-PKCS1-v1_5-SIGN (RFC 8017 §8.2.1) with a parametric DigestInfo
    /// prefix — §8.2.1 steps 1–3: EM = EMSA-PKCS1-V1_5-ENCODE(H, k) then
    /// s = RSASP1(K, EM). Enables the SHA-1 NIST CAVS vectors (prefix =
    /// DIGEST_INFO_SHA1, H = SHA-1(M)) and any future prefix; the SHA-256
    /// path is the public `sign_pkcs1_v1_5_sha256`.
    pub(crate) fn sign_pkcs1_v1_5_generic(
        n: &[u8],
        d: &[u8],
        digest_info_prefix: &[u8],
        mhash: &[u8],
    ) -> Result<Vec<u8>, String> {
        if n.is_empty() {
            return Err("rsa_sign: empty modulus".to_string());
        }
        let em = pkcs1_v15_encode(n.len(), digest_info_prefix, mhash)?;
        rsasp1(n, d, &em)
    }

    /// RSASSA-PKCS1-v1_5-SIGN, SHA-256 (RFC 8017 §8.2.1 + §9.2). `n`/`d`
    /// big-endian; `message_hash` is H = Hash(M) (32 bytes — the caller
    /// hashes; §9.2 step 1). Deterministic: same key + hash ⇒ same signature.
    pub fn sign_pkcs1_v1_5_sha256(
        n: &[u8],
        d: &[u8],
        message_hash: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        sign_pkcs1_v1_5_generic(n, d, &DIGEST_INFO_SHA256, message_hash)
    }

    /// MGF1 (RFC 8017 B.2.1): Hash(seed || counter32-be), concatenated,
    /// truncated to `mask_len`. Counter overflow is impossible for the mask
    /// lengths RSA produces (< 2^32 hashes); wrapping_add keeps it honest.
    fn mgf1(hash: fn(&[u8]) -> Vec<u8>, seed: &[u8], mask_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(mask_len + 32);
        let mut counter: u32 = 0;
        while out.len() < mask_len {
            let mut input = Vec::with_capacity(seed.len() + 4);
            input.extend_from_slice(seed);
            input.extend_from_slice(&counter.to_be_bytes());
            out.extend_from_slice(&hash(&input));
            counter = counter.wrapping_add(1);
        }
        out.truncate(mask_len);
        out
    }

    /// EMSA-PSS-ENCODE (RFC 8017 §9.1.1) + RSASP1, parametric hash. Documented
    /// choice: RFC 8017 allows different hash functions for H and MGF1, but
    /// every vector this crate pins (NIST CAVS SigGenPSS_186-2 and the TLS-1.3
    /// SHA-256 path) uses the SAME hash for both — so one `hash: fn(&[u8]) ->
    /// Vec<u8>` drives both M' hashing and MGF1, and `hlen` is passed
    /// explicitly (a two-hash API is trivial to add if ever needed).
    ///
    /// `salt` is the explicit entropy seam (caller: holo_util::rand::os_fill).
    /// modBits = bit_len(n) (§9.1.1 note 1); emBits = modBits − 1;
    /// emLen = ⌈emBits/8⌉. §9.1.1 step 3 ("encoding error"): emLen ≥
    /// hLen + sLen + 2 — violation is a distinct error (sLen too large).
    pub(crate) fn sign_pss_generic(
        n: &[u8],
        d: &[u8],
        mhash: &[u8],
        hash: fn(&[u8]) -> Vec<u8>,
        hlen: usize,
        salt: &[u8],
    ) -> Result<Vec<u8>, String> {
        if n.is_empty() {
            return Err("rsa_sign: empty modulus".to_string());
        }
        let n_big = bignum::os2ip(n);
        let mod_bits = bignum::bit_len(&n_big);
        if mod_bits == 0 {
            return Err("rsa_sign: zero modulus".to_string());
        }
        let em_bits = mod_bits - 1;
        let em_len = em_bits.div_ceil(8);
        // §9.1.1 step 3: if emLen < hLen + sLen + 2, output "encoding error".
        if em_len < hlen + salt.len() + 2 {
            return Err(format!(
                "rsa_sign/pss: emLen ({}) < hLen ({}) + sLen ({}) + 2 — salt too long for this modulus",
                em_len, hlen, salt.len()
            ));
        }
        // Steps 5–6: M' = 0x00×8 || mHash || salt; H = Hash(M').
        let mut m_prime = Vec::with_capacity(8 + mhash.len() + salt.len());
        m_prime.extend_from_slice(&[0u8; 8]);
        m_prime.extend_from_slice(mhash);
        m_prime.extend_from_slice(salt);
        let h = hash(&m_prime);
        // Steps 7–8: PS (emLen − sLen − hLen − 2 zeros, may be empty) and
        // DB = PS || 0x01 || salt.
        let db_len = em_len - hlen - 1;
        let mut db = vec![0u8; db_len - salt.len() - 1];
        db.push(0x01);
        db.extend_from_slice(salt);
        debug_assert_eq!(db.len(), db_len);
        // Step 9: dbMask = MGF1(H, emLen − hLen − 1); step 10: maskedDB = DB ⊕ dbMask.
        let db_mask = mgf1(hash, &h, db_len);
        let mut masked_db: Vec<u8> = db
            .iter()
            .zip(db_mask)
            .map(|(x, y)| x ^ y)
            .collect();
        // Step 11: zero the leftmost 8·emLen − emBits bits (≤ 7) of maskedDB.
        let top_bits = 8 * em_len - em_bits;
        debug_assert!(top_bits < 8);
        if top_bits > 0 {
            masked_db[0] &= 0xff >> top_bits;
        }
        // Step 12: EM = maskedDB || H || 0xbc.
        let mut em = masked_db;
        em.extend_from_slice(&h);
        em.push(PSS_TRAILER);
        debug_assert_eq!(em.len(), em_len);
        // The signature is RSASP1(EM). EM < 2^emBits ≤ n, so the RSASP1 range
        // check cannot fire for a well-formed modulus — still checked there.
        rsasp1(n, d, &em)
    }

    /// RSASSA-PSS-SIGN (RFC 8017 §8.1.1) with EMSA-PSS-ENCODE (§9.1.1) and
    /// MGF1-SHA256, for SHA-256. `message_hash` is H = Hash(M) (32 bytes);
    /// `salt` is the explicit salt (sLen = salt.len(), typically 32) — the
    /// entropy seam: this zero-dependency crate consumes no OS entropy; the
    /// caller supplies fresh randomness per signature (holo_util::rand::os_fill).
    /// Distinct error strings per failure stage. Salted ⇒ randomized signing.
    pub fn sign_pss_sha256(
        n: &[u8],
        d: &[u8],
        message_hash: &[u8; 32],
        salt: &[u8],
    ) -> Result<Vec<u8>, String> {
        sign_pss_generic(n, d, message_hash, sha256_v, 32, salt)
    }
}

// ===========================================================================
// rsa_sign_tests — official signing vectors, roundtrips, negatives.
//
// Vector provenance (all fetched during task 1-c; full transcripts quoted in
// /home/z/my-project/scratch/rsa_sign_report.md):
//   * NIST CAVS "186-2rsatestvectors.zip" (csrc.nist.gov), files
//     SigGen15_186-2.txt (RSASSA-PKCS1-v1_5 SigGen) and SigGenPSS_186-2.txt
//     (RSASSA-PSS SigGen), 1024-bit SHA-1 sections: keys publish n, e, d;
//     PSS vectors additionally publish the exact SaltVal bytes. Both chosen
//     vectors were re-verified in pure Python (public-key decode:
//     pow(S, e, n) == EMSA-encode(H) — independent of this crate) BEFORE
//     being pinned here.
//   * Wycheproof (C2SP/wycheproof == google/wycheproof @ 65ca494727a52944c)
//     testvectors_v1/rsa_pkcs1_2048_sig_gen_test.json — the requested
//     "rsassa_pkcs1_2048_sha256_sign_test.json" does NOT exist in either
//     repo (404 on raw.githubusercontent; the dir was renamed testvectors →
//     testvectors_v1 and signing files → *_sig_gen_test.json). Group 2
//     (SHA-256), tcIds 81–88, all "valid", all verified in Python first.
//   * FROZEN_* — deterministic RSA-2048 key (run-11; run-10 recipe reused:
//     sha256-seeded candidate scan + fixed-basis Miller-Rabin, p/q confirmed
//     by `openssl prime -checks 8`, whole key by `openssl pkey -check`).
//     v1.5 signature is the OpenSSL 3.5.7 `openssl dgst -sha256 -sign`
//     output (byte-identical to Python pow(em, d, n)). PSS signature
//     (salt = 0xA5 × 32) is the Python pow() ground truth, "Verified OK"
//     under `openssl dgst -sha256 -sigopt rsa_padding_mode:pss
//     -sigopt rsa_pss_saltlen:32 -verify`.
//
// Roundtrip randomness choice: deterministic SplitMix64 PRNG seeded in-test
// (documented per the task's either/or) — self-contained, reproducible;
// production callers supply OS-entropy salts via holo_util::rand::os_fill.
// ===========================================================================

#[cfg(test)]
mod rsa_sign_tests {
    use crate::from_hex;
    use crate::rsa;
    use crate::rsa_sign;
    use crate::rsa_sign::{DIGEST_INFO_SHA1, DIGEST_INFO_SHA256};
    use crate::sha1;
    use crate::sha256;

    /// SHA-1 wrapped as `fn(&[u8]) -> Vec<u8>` — the concrete instance the
    /// NIST CAVS SHA-1 PSS vectors feed to `sign_pss_generic` (SHA-1 with
    /// MGF1-SHA1, the CAVS 186-2 configuration; the parametric
    /// `hash: fn(&[u8]) -> Vec<u8>` parameter of sign_pss_generic IS the
    /// seam, so SHA-1 needs no production-code entry point).
    fn sha1_v(data: &[u8]) -> Vec<u8> {
        sha1::digest(data).to_vec()
    }

    /// Deterministic SplitMix64 (Steele et al., widely used reference
    /// generator) — 32-byte salts / test material only; documented choice
    /// over python-generated constants (task allows either).
    struct SplitMix64 {
        state: u64,
    }
    impl SplitMix64 {
        const SEED: u64 = 0x5EED_1DE5_0000_0042;
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }
        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn fill(&mut self, buf: &mut [u8]) {
            for chunk in buf.chunks_mut(8) {
                let v = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            let mut v = vec![0u8; n];
            self.fill(&mut v);
            v
        }
    }

    /// Deterministic per-roundtrip message: SHA-256 of an 8-byte counter
    /// (the sign APIs take H directly — the message content is irrelevant).
    fn counter_hash(i: u64) -> [u8; 32] {
        sha256::digest(&i.to_be_bytes())
    }

// ---- NIST CAVS SigGen15_186-2.txt, 1024-bit section, SHA-1 (v1.5) ----
// (key publishes n, e, d; vectors publish Msg + S; k = 128)
const NIST15_N: &str = "    c8a2069182394a2ab7c3f4190c15589c56a2d4bc42dca675b34cc950e2466304\
    8441e8aa593b2bc59e198b8c257e882120c62336e5cc745012c7ffb063eebe53\
    f3c6504cba6cfe51baa3b6d1074b2f398171f4b1982f4d65caf882ea4d56f32a\
    b57d0c44e6ad4e9cf57a4339eb6962406e350c1b15397183fbf1f0353c9fc991";
const NIST15_E: &str = "010001";
const NIST15_D: &str = "    5dfcb111072d29565ba1db3ec48f57645d9d8804ed598a4d470268a89067a2c9\
    21dff24ba2e37a3ce834555000dc868ee6588b7493303528b1b3a94f0b71730c\
    f1e86fca5aeedc3afa16f65c0189d810ddcd81049ebbd0391868c50edec958b3\
    a2aaeff6a575897e2f20a3ab5455c1bfa55010ac51a7799b1ff8483644a3d425";
const NIST15_MSG0: &str = "    e8312742ae23c456ef28a23142c4490895832765dadce02afe5be5d31b0048fb\
    eee2cf218b1747ad4fd81a2e17e124e6af17c3888e6d2d40c00807f423a233ca\
    d62ce9eaefb709856c94af166dba08e7a06965d7fc0d8e5cb26559c460e47bc0\
    88589d2242c9b3e62da4896fab199e144ec136db8d84ab84bcba04ca3b90c8e5";
const NIST15_SIG0: &str = "    28928e19eb86f9c00070a59edf6bf8433a45df495cd1c73613c2129840f48c4a\
    2c24f11df79bc5c0782bcedde97dbbb2acc6e512d19f085027cd575038453d04\
    905413e947e6e1dddbeb3535cdb3d8971fe0200506941056f21243503c83eadd\
    e053ed866c0e0250beddd927a08212aa8ac0efd61631ef89d8d049efb36bb35f";
const NIST15_MSG1: &str = "    4c95073dac19d0256eaadff3505910e431dd50018136afeaf690b7d18069fcc9\
    80f6f54135c30acb769bee23a7a72f6ce6d90cbc858c86dbbd64ba48a07c6d7d\
    50c0e9746f97086ad6c68ee38a91bbeeeb2221aa2f2fb4090fd820d4c0ce5ff0\
    25ba8adf43ddef89f5f3653de15edcf3aa8038d4686960fc55b2917ec8a8f9a8";
const NIST15_SIG1: &str = "    53ab600a41c71393a271b0f32f521963087e56ebd7ad040e4ee8aa7c450ad18a\
    c3c6a05d4ae8913e763cfe9623bd9cb1eb4bed1a38200500fa7df3d95dea485f\
    032a0ab0c6589678f9e8391b5c2b1392997ac9f82f1d168878916aace9ac7455\
    808056af8155231a29f42904b7ab87a5d71ed6395ee0a9d024b0ca3d01fd7150";

// ---- NIST CAVS SigGenPSS_186-2.txt, 1024-bit section, SHA-1, salt len 20 ----
// (key publishes n, e, d; PSS vectors additionally publish SaltVal)
const NISTPSS_N: &str = "    bcb47b2e0dafcba81ff2a2b5cb115ca7e757184c9d72bcdcda707a146b3b4e29\
    989ddc660bd694865b932b71ca24a335cf4d339c719183e6222e4c9ea6875acd\
    528a49ba21863fe08147c3a47e41990b51a03f77d22137f8d74c43a5a45f4e9e\
    18a2d15db051dc89385db9cf8374b63a8cc88113710e6d8179075b7dc79ee76b";
const NISTPSS_E: &str = "010001";
const NISTPSS_D: &str = "    383a6f19e1ea27fd08c7fbc3bfa684bd6329888c0bbe4c98625e7181f411cfd0\
    853144a3039404dda41bce2e31d588ec57c0e148146f0fa65b39008ba5835f82\
    9ba35ae2f155d61b8a12581b99c927fd2f22252c5e73cba4a610db3973e019ee\
    0f95130d4319ed413432f2e5e20d5215cdd27c2164206b3f80edee51938a25c1";
const NISTPSS_MSG0: &str = "    1248f62a4389f42f7b4bb131053d6c88a994db2075b912ccbe3ea7dc611714f1\
    4e075c104858f2f6e6cfd6abdedf015a821d03608bf4eba3169a6725ec422cd9\
    069498b5515a9608ae7cc30e3d2ecfc1db6825f3e996ce9a5092926bc1cf61aa\
    42d7f240e6f7aa0edb38bf81aa929d66bb5d890018088458720d72d569247b0c";
const NISTPSS_SALT0: &str = "    6f2841166a64471d4f0b8ed0dbb7db32161da13b";
const NISTPSS_SIG0: &str = "    682cf53c1145d22a50caa9eb1a9ba70670c5915e0fdfde6457a765de2a8fe12d\
    e9794172a78d14e668d498acedad616504bb1764d094607070080592c3a69c34\
    3d982bd77865873d35e24822caf43443cc10249af6a1e26ef344f28b9ef6f14e\
    09ad839748e5148bcceb0fd2aa63709cb48975cbf9c7b49abc66a1dc6cb5b31a";
const NISTPSS_MSG1: &str = "    9968809a557bb4f892039ff2b6a0efcd06523624bc3b9ad359a7cf143c4942e8\
    74c797b9d37a563d436fe19d5db1aad738caa2617f87f50fc7fcf4361fc85212\
    e89a9465e7f4c361982f64c8c5c0aa5258b9e94f6e934e8dac2ace7cd6095c90\
    9de85fe7b973632c384d0ebb165556050d28f236aee70e16b13a432d8a94c62b";
const NISTPSS_SALT1: &str = "    6f2841166a64471d4f0b8ed0dbb7db32161da13b";
const NISTPSS_SIG1: &str = "    8f5ea7037367e0db75670504085790acd6d97d96f51e76df916a0c2e4cd66e1a\
    b51c4cd8e2c3e4ef781f638ad65dc49c8d6d7f6930f80b6ae199ea283a892492\
    5a50edab79bb3f34861ffa8b2f96fdf9f8cad3d3f8f025478c81f316da61b0d6\
    a7f71b9068efdfb33c21983a922f4669280d8e84f963ff885ef56dd3f50381db";

// ---- Wycheproof rsa_pkcs1_2048_sig_gen_test.json, group 2 (SHA-256), tcIds 81-88 ----
// (all result=valid; pinned: raw msg + its sha256 + published signature)
// NOTE: the wycheproof JSON encodes `modulus` with one leading 00 octet;
// the pinned WYCH_N strips it — RFC 8017 k is the octet length of the
// modulus VALUE (2048 bits = 256 octets), which is also the published
// signature length.
const WYCH_N: &str = "    a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224e6\
    37f9746d3f7cafd31878d80325b6ef5a1700f65903b469429e89d6eac8845097\
    b5ab393189db92512ed8a7711a1253facd20f79c15e8247f3d3e42e46e48c98e\
    254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26f490ed81299615d981\
    4c22da610428e09c7d9658594266f5c021d0fceca08d945a12be82de4d1ece6b\
    4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f1126422f590975a19\
    69816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9bc22c4e5ac0f7c1a4\
    5d12569a62807d3b9a02e5a530e773066f453d1f5b4c2e9cf7820283f742b9d5";
const WYCH_E: &str = "010001";
const WYCH_D: &str = "    7627eef3567b2a27268e52053ecd31c3a7172ccb9ddcee819b306a5b3c66b757\
    3ca4fa88efc6f3c4a00bfa0ae7139f64543a4dac3d05823f6ff477cfcec84fe2\
    ac7a68b17204b390232e110310c4e899c4e7c10967db4acde042dbbf19dbe00b\
    4b4741de1020aaaaffb5054c797c9f136f7d93ac3fc8caff6654242d7821ebee\
    517bf537f44366a0fdd45ae05b9909c2e6cc1ed9281eff4399f76c96b96233ec\
    29ae0bbf0d752b234fc197389f51050aa1acd01c074c3ac8fbdb9ea8b651a959\
    95e8db4ad5c43b6c8673e5a126e7ee94b8dff4c5afc01259bc8da76950bae6f8\
    bae715f50985b0d6f66d04c6fef3b700720eecdcdf171bb7b1ecbe7289c467c1";
const WYCH_MSG_81: &str = "";
const WYCH_MHASH_81: &str = "    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const WYCH_SIG_81: &str = "    840f5dac53106dd1f9c57219224cf51289290c42f20466875ba8e830ac5690e5\
    41536fcc8ab03b731f82bf66d83f194e7e180b3963ec7a2f3f7904a7ce49aed4\
    7da4d4b79421eaf937d301b3e696169297b797c32c076a12be4de0b58e003c51\
    23051a84a10c62f8dac2f42a8640008eb3c7cccd6760ff5b51b6897639225828\
    45f048fb8150e5a7a6ca2eccc7bdc85349ad5b26c52137a79fa3fe5c29ab5cd7\
    615013219c1941b6708e9c3c23feff5febaf0c8ebca5750b54e3e6e99a3e876b\
    396f27860b7f3ec4e9191703c6332d944f6f69751167680c79c4f6b57f1cc875\
    5d24b6ec158ccdbacdb23107a33cb6b332516c13274d1f9dccc21dced869e486";
const WYCH_MSG_82: &str = "    0000000000000000000000000000000000000000";
const WYCH_MHASH_82: &str = "    de47c9b27eb8d300dbb5f2c353e632c393262cf06340c4fa7f1b40c4cbd36f90";
const WYCH_SIG_82: &str = "    8a1b220cb2ab415dc760eb7f5bb10335a3cca269d7dbbf7d0962ba79f9cf7b43\
    a5fc09c99a1584f07403473d6c189a836897a5b6f8ea9fa22d601e6ba5f7411f\
    e27c638b81b1a22363583a80fce8c7df3e40fb51bd0e60d0a6653f79f3bcb7ec\
    3e9dc14cfb5b31ab1735bca692d50ac03f979dda92747c6430f8045efa3513ba\
    6e0ce3e9e35570e1c30c8ebe589b44192e1344ca83dfa576fc6fdc7bf1cd7cee\
    875b001c8c02ce8d602769e4bd9d241c4857182a0089a8b67644e73eef105c55\
    0efa47a40874289395ac0c4e02fd4ba98e130a4c2d1b95521c6af4a002ac3bdc\
    6e52122ae4c08cc3da1c896e059acbddec574ac0432f6103dd97273d8803c102";
const WYCH_MSG_83: &str = "    54657374";
const WYCH_MHASH_83: &str = "    532eaabd9574880dbf76b9b8cc00832c20a6ec113d682299550d7a6e0f345e25";
const WYCH_SIG_83: &str = "    264491e844c119f14e425c03282139a558dcdaeb82a4628173cd407fd319f907\
    6eaebc0dd87a1c22e4d17839096886d58a9d5b7f7aeb63efec56c45ac7bead42\
    03b6886e1faa90e028ec0ae094d46bf3f97efdd19045cfbc25a1abda2432639f\
    9876405c0d68f8edbf047c12a454f7681d5d5a2b54bd3723d193dbad4338baad\
    753264006e2d08931c4b8bb79aa1c9cad10eb6605f87c5831f6e2b08e002f9c6\
    f21141f5841d92727dd3e1d99c36bc560da3c9067df99fcaf818941f72588be3\
    3032bad22caf6704223bb114d575b6d02d9d222b580005d930e8f40cce9f672e\
    ebb634a20177d84351627964b83f2053d736a84ab1a005f63bd5ba943de6205c";
const WYCH_MSG_84: &str = "    313233343030";
const WYCH_MHASH_84: &str = "    bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023";
const WYCH_SIG_84: &str = "    1758eb94588e6fc4f50c1be1afcaa41027869f304cad513b1fb12c2f446d63cd\
    c05c4830a7e3e630da7b2da4f7867cc173bf6420f9732277282596de41ded32e\
    21d0cc31441174da8765f57419c7764ea758f55bc17646eb100c435d1ac0eed6\
    fc7ba6de5f832094ee2f479979765e05ac9976788db3c241a9e32a0da864f001\
    9a87646ba623d63f4411af5dee1be9ec488c7e3e1b231479de70b9ac5f78a17b\
    1f4120aece45f26c07e7bb345fdfeb05e14bcaacc614672a465fc523624cb19f\
    66f9c6c3f642b832ca44cb25176d679f0e05606c3fed022cac24c2bf960a406d\
    48818e3eb7ed53b0446032469047dfed95fc18088c92d91d93722c47f88163a8";
const WYCH_MSG_85: &str = "    4d657373616765";
const WYCH_MHASH_85: &str = "    2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f91";
const WYCH_SIG_85: &str = "    513a5abde16b5e0ecb8659d3ca0845800adf75cfc4437d42fa34e7aafbbe35fc\
    5984d3560cba938f9a622e932bb6162b7fbb6cd8c1cf8815f28c495995ac18cd\
    be8fabfdce29c17aa021df192ac02d080d7c5eda6bd4c99154178a9d5e1cf3ff\
    4177106315f4e6d74c991b601069acd60b55b3bb4dbf6316c35096a487d67561\
    81d3394944f1c742a2f4d608ce4f6abbfb72347ad7d342ae15dd6d1049fbd0ff\
    55f4d7c43ab805f81ff1fbe9256b5c78c2de6beb787f4b6d66d290a3d4c48573\
    68aea5f7ebaa1296020c8f9e3670441a08038bb810e853a654e44316a4e52428\
    745123ce2714020d00e55a9eb82f7fb41c73d852a82b003670246c6ca2045fc8";
const WYCH_MSG_86: &str = "    61";
const WYCH_MHASH_86: &str = "    ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";
const WYCH_SIG_86: &str = "    38c042a00d6f27742a46f1f963a7b2e04f0eac637849631a491b8e4e58fc721c\
    6ce620d5e705dc8e73409c3909c1c68b6bdb2b30f882cf2797e65030b38c4e7d\
    af6fef9d1f115c890086cf54ca3e7c2b21dcbfd1250ed1d925810970f17dbf48\
    2d1784f296adee9ace6979075c1e12f5580cfb322e8737db9d127d38e1b99ed8\
    7ec49448a18a6fee650d3c27e4a2a86a3d6e3ce4fe64120be60872fa07a3f78a\
    112715c167fb6c900698ba1afd824087a4cf733335c4a6d5120e3b29bc42f3b3\
    d5db79973e4e321e0910a288d18cdba172d060283c4f4c6656e9175a18b756b7\
    d06251e9060bbfcab04978853eec6032850a0e757bc0c61ad38aa4eb6bb6d907";
const WYCH_MSG_87: &str = "    e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
const WYCH_MHASH_87: &str = "    9432c1a7d343fcfacb164bdc44ff71c1281c004886b1c428419088d06cd3561a";
const WYCH_SIG_87: &str = "    2ae8d95b19cbd64d0e343ff413fffb85d8e6713c06ac8a1ceba7f3924fa740f8\
    d2b3e120fd71f22711e795cd6468c5e263b1a5ba6ac6b8fa9e23d2d6e7243f51\
    0592a61d134e68b8ead00612dbf38c5b7302abc3bf33f23e6d4816a6e3ddcea6\
    482566e84f57464f7d56de4cef0b2256ef21874dda4c131a47292ff8ef853f93\
    804483c8e6373d39ca3a22552e75427b812b861de6a310ff4c366f6f6604116e\
    fd9770170aa423554c4ebbd2b5c0698950e66bb5b7c5c346285d9f5c35146255\
    736b6e818e8e77983c93b21e7f60b04a7a525598e7fd8049b181000bffc7f375\
    3a504370f6bb70617ac8e914deb05a198a5758a459c9fcd2fce1aede48e8a852";
const WYCH_MSG_88: &str = "    0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\
    2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40\
    4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60\
    6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80\
    8182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0\
    a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0\
    c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0\
    e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00\
    0102030405060708090a0b0c0d0e0f1011121314151617";
const WYCH_MHASH_88: &str = "    33b394b5df02cbb7f9c9bfb373d8756db43131d077abace74b23f2aed5a31f0e";
const WYCH_SIG_88: &str = "    7aad44a36610ac147835efc623e3aeec0d5d8acbd7f469f92142592c7b843c93\
    26e2015c4bf3843678d2e183ec9ed568e5dd8d535ea77a6d7fe804222e6208d0\
    160bd6cf2744cdb56bce0ed7269cc5f2bcc25d3474c0fb5bc7d20ebf3664bad8\
    58dc6e86dabfa5f39a70e23344ab4f8d5edc6397d9d1b54fda4216e0b93d37b9\
    06384f82d36666d526939e0f917344208aadf05416c656a11a307ce210191276\
    3728cfc0bd237017d36b8566c6c366b13f142c93edde181146ec63e49a57335b\
    5d9295b85aa4c00d49cae7930653a5651c21371a4b3ec8a6e0f371d005e8b4f1\
    631f7466b767b4789e75e1d2bc63ce4c46e5e7baf0b801ef785fd07ae79bbeef";

// ---- deterministic 2048-bit key (run-11 recipe) + openssl/python cross-check ----
const FROZEN_N: &str = "    ce5cfd1b5796eee33940a876045e2a9308b8496489e26ac4e2cb91e3be0bc8da\
    2288790027d304a7082d02d068a7d96f87f4e5dc53b1c0c16aee645edc308f28\
    5072e5dbd63cd4fd3264d852d1b951ff4ae19379e0c8cf967abf793f2672e5d7\
    b949121b0dc72f6043d0737d0612195749debb3a23265045f1bb6fb4ff1eb17a\
    83e4d9d9cf84d26e38ce7384a6469e972e307c52d00679bbd87faf98df34caef\
    f15e26479c6dcf8f02a45546f3bee8726360bed8ed905de90b2cd51b4e866bff\
    a6ed75ee9e9b026d6eef2c90abc44fa8b60e720c9759c675d2d7c5db2f752255\
    ca7c93e27b0cb81419c1a7afc6370005e96c7fab8fbccf1090d8ea3e463a933d";
const FROZEN_E: &str = "010001";
const FROZEN_D: &str = "    1062e9e645ea4245e0c1f59e897240c734260e0de1b50ced5d64f4ccb4c692c8\
    5f7d9ebe186b752f1e4314ba1fd5543abafd03539f81b9e0a1f1141f4434c6e9\
    589a070e91d07ac9303b39c239cd1169c83469558037f1e3ed134f3968802f28\
    161a6b49a2aa72649e7deaedbe91a95979102aa5cf2cb7ab162ae00feb4230ad\
    7944ed9cd903df5d365c059c6f22087e142d8cdea5fd11e4b766e62e8b5c1749\
    e4dbdf152e0c3644c35a8756b600c388576c403cb46f59c82a3b5b05cf7a6e4e\
    b7f559139d8c9f9ff07b13d3ce6a132d916738ca0d3645c0228193440c39a441\
    937261ddc5b5324369584a60e936e09fde6226f11df25641376a282b0842de31";
const FROZEN_MSG: &str = "    000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
    202122232425262728292a2b2c2d2e2f";
const FROZEN_MHASH: &str = "    4dbdc2b2b62cb00749785bc84202236dbc3777d74660611b8e58812f0cfde6c3";
const FROZEN_SIG_V15: &str = "    c788536a4290c31ead1417371144fe723c6b817db375c060c0cad77b6c5467ca\
    0db7d9c89e05af37fb2f4df4707e2308fd934ee491f8889b644ba8cbf0c3055d\
    ebaf632fcd967b6cbffdda05d62d56dafcc7d2ae7f7c86bf3cbb00d1a4711205\
    53d76eadace4c0ec3ef11a57e14ca6eaa5200374da547cb900282da2c3b6431c\
    2b565d7b0acb320472a566d88de73e33ca1465142c5cbac222b37cc1985d9643\
    19bf3119d2aef318195a8efd1118bda01d9faf6344ac37ab03bbde234c5f2189\
    8c7eff1efcdb329a44bdc5445737439f2a90fdb78933bdb947ccd4790e6211dd\
    6b9dd8539daafd3879b3eb7d82743ffe79f4aac9521615b2cd31d1353af05d6e";
const FROZEN_PSS_SALT: &str = "    a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5";
const FROZEN_SIG_PSS: &str = "    ca15871f1087474b089aa0ac7f5b318b6873a315310dfa180651e5b04a72f100\
    e954eccbe7d5ca4b83a1a7bcd66628b45bdbd2ca3fd67ae3543c3491447321f1\
    f725720cb6148d4f72ff85961cf39ccf2a42fb6f093a397335926cafc5d38739\
    45e57a663c712c4e640e742f73f964c164ddc39e920d436a300e54d8912f281b\
    5e40d70d5e14a45c1a80eced1a18caee3a31e824e8843b9dfd354cc5fe853c67\
    8224e539b20dfacf93471a5a3cfdbf40b5b23bff71733039f2aae4b45c274fba\
    254eba4bc8d0288cb1b710863c061c116781d18b3fb439d94ea7c392ef44febd\
    ca4c2793867f968e1eb6891f7363cc4c36cf408c5f1b3c7f7d3b19866348b50a";

    // ------------------------------------------------------------------
    // 1. DigestInfo prefixes (RFC 8017 §9.2 note 1) — self-contained copies
    //    pinned against crate::rsa and against hand-assembled DER.
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_digestinfo_prefixes_match_crate_rsa() {
        // SHA-256 prefix must be byte-identical to the verify-side const.
        assert_eq!(&DIGEST_INFO_SHA256[..], &rsa::DIGEST_INFO_SHA256[..]);
        // SHA-1 prefix = hand-assembled DER:
        // SEQUENCE(0x30, len 0x21){ SEQUENCE(0x30, len 0x09){ OID(06 05)
        // 1.3.14.3.2.26 = 2b 0e 03 02 1a, NULL(05 00) }, OCTET STRING
        // (04 14) — i.e. "30 21 30 09 06 05 2b 0e 03 02 1a 05 00 04 14",
        // exactly the §9.2 note 1 line.
        let oid = [0x2bu8, 0x0e, 0x03, 0x02, 0x1a];
        let mut expect = vec![0x30, 0x21, 0x30, 0x09, 0x06, 0x05];
        expect.extend_from_slice(&oid);
        expect.extend_from_slice(&[0x05, 0x00, 0x04, 0x14]);
        assert_eq!(&DIGEST_INFO_SHA1[..], &expect[..]);
    }

    // ------------------------------------------------------------------
    // 2. RSASP1 (§5.2.1) input validation — distinct errors, plus the
    //    m = 0 edge (0 ≤ m is required by the spec).
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_rsasp1_range_and_input_errors() {
        let n = from_hex(NIST15_N);
        let d = from_hex(NIST15_D);
        // m = n → "message representative out of range" (§5.2.1 step 1)
        assert_eq!(
            rsa_sign::rsasp1(&n, &d, &n).unwrap_err(),
            "rsa_sign: representative out of range"
        );
        // m > n (one extra octet) → same distinct error
        let mut big = n.clone();
        big.push(0x01);
        assert_eq!(
            rsa_sign::rsasp1(&n, &d, &big).unwrap_err(),
            "rsa_sign: representative out of range"
        );
        // m = 0 is IN range (0 ≤ m): s = 0^d mod n = 0 → k zero octets.
        let zero = vec![0u8; n.len()];
        let s0 = rsa_sign::rsasp1(&n, &d, &zero).unwrap();
        assert_eq!(s0.len(), n.len());
        assert!(s0.iter().all(|&b| b == 0));
        // even modulus (n−1) → Montgomery requirement error, BEFORE range check
        let mut n_even = n.clone();
        let ni = n_even.len() - 1;
        n_even[ni] &= 0xfe;
        assert_eq!(
            rsa_sign::rsasp1(&n_even, &d, &n).unwrap_err(),
            "rsa_sign: modulus must be odd (Montgomery requirement)"
        );
        // empty modulus / empty private exponent
        assert_eq!(
            rsa_sign::rsasp1(&[], &d, &zero).unwrap_err(),
            "rsa_sign: empty modulus"
        );
        assert_eq!(
            rsa_sign::rsasp1(&n, &[], &zero).unwrap_err(),
            "rsa_sign: empty private exponent"
        );
        // §9.2 step 3: emLen ≥ tLen + 11 (FF run ≥ 8) — a 24-octet modulus
        // cannot hold the SHA-256 DigestInfo (tLen = 51) → distinct error.
        let tiny_n = vec![0x03u8; 24];
        let tiny_d = vec![0x01u8; 24];
        let h = [0u8; 32];
        assert_eq!(
            rsa_sign::sign_pkcs1_v1_5_sha256(&tiny_n, &tiny_d, &h).unwrap_err(),
            "rsa_sign: modulus too short for PKCS#1 v1.5 encoding (FF run < 8)"
        );
    }

    // ------------------------------------------------------------------
    // 3. NIST CAVS SigGen15_186-2, 1024-bit, SHA-1: byte-exact reproduction
    //    of the published S via sign_pkcs1_v1_5_generic + DIGEST_INFO_SHA1.
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_nist1024_pkcs1_v15_sha1_byte_exact() {
        let n = from_hex(NIST15_N);
        let d = from_hex(NIST15_D);
        for (i, (msg, want)) in [(NIST15_MSG0, NIST15_SIG0), (NIST15_MSG1, NIST15_SIG1)]
            .iter()
            .enumerate()
        {
            let h = sha1::digest(&from_hex(msg));
            let s = rsa_sign::sign_pkcs1_v1_5_generic(&n, &d, &DIGEST_INFO_SHA1, &h)
                .unwrap_or_else(|e| panic!("vector {i}: sign failed: {e}"));
            assert_eq!(s.len(), n.len(), "S is exactly k = 128 octets");
            assert_eq!(s, from_hex(want), "NIST SigGen15 vector[{i}] byte-exact");
        }
    }

    // ------------------------------------------------------------------
    // 4. NIST CAVS SigGenPSS_186-2, 1024-bit, SHA-1, salt len 20: byte-exact
    //    reproduction of the published S via sign_pss_generic (hash = MGF1
    //    hash = SHA-1, the CAVS 186-2 configuration).
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_nist1024_pss_sha1_salt20_byte_exact() {
        let n = from_hex(NISTPSS_N);
        let d = from_hex(NISTPSS_D);
        for (i, (msg, salt, want)) in [
            (NISTPSS_MSG0, NISTPSS_SALT0, NISTPSS_SIG0),
            (NISTPSS_MSG1, NISTPSS_SALT1, NISTPSS_SIG1),
        ]
        .iter()
        .enumerate()
        {
            let mh = sha1::digest(&from_hex(msg));
            let s = rsa_sign::sign_pss_generic(
                &n,
                &d,
                &mh,
                sha1_v,
                20,
                &from_hex(salt),
            )
            .unwrap_or_else(|e| panic!("PSS vector {i}: sign failed: {e}"));
            assert_eq!(s, from_hex(want), "NIST SigGenPSS vector[{i}] byte-exact");
        }
    }

    // ------------------------------------------------------------------
    // 5. Wycheproof RSASSA-PKCS1-v1_5 2048-bit SHA-256 SigGen, tcIds 81–88:
    //    hash the vector's message in-test (sha256), sign with the vector's
    //    n/d, assert the published signature bytes exactly.
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_wycheproof_2048_sha256_siggen_tc81_88() {
        let n = from_hex(WYCH_N);
        let d = from_hex(WYCH_D);
        for tc in [81u32, 82, 83, 84, 85, 86, 87, 88] {
            let msg = from_hex(wych_msg(tc));
            let mhash = sha256::digest(&msg);
            // cross-check the pinned hash (it was derived from the vector's
            // msg by the dev-time extraction script)
            assert_eq!(
                &mhash[..],
                &from_hex(wych_mhash(tc))[..],
                "tcId {tc}: sha256(msg) matches the published-hash pin"
            );
            let s = rsa_sign::sign_pkcs1_v1_5_sha256(&n, &d, &mhash)
                .unwrap_or_else(|e| panic!("tcId {tc}: sign failed: {e}"));
            assert_eq!(s, from_hex(wych_sig(tc)), "tcId {tc}: signature byte-exact");
        }
    }

    const fn wych_msg(tc: u32) -> &'static str {
        match tc {
            81 => WYCH_MSG_81,
            82 => WYCH_MSG_82,
            83 => WYCH_MSG_83,
            84 => WYCH_MSG_84,
            85 => WYCH_MSG_85,
            86 => WYCH_MSG_86,
            87 => WYCH_MSG_87,
            _ => WYCH_MSG_88,
        }
    }
    const fn wych_mhash(tc: u32) -> &'static str {
        match tc {
            81 => WYCH_MHASH_81,
            82 => WYCH_MHASH_82,
            83 => WYCH_MHASH_83,
            84 => WYCH_MHASH_84,
            85 => WYCH_MHASH_85,
            86 => WYCH_MHASH_86,
            87 => WYCH_MHASH_87,
            _ => WYCH_MHASH_88,
        }
    }
    const fn wych_sig(tc: u32) -> &'static str {
        match tc {
            81 => WYCH_SIG_81,
            82 => WYCH_SIG_82,
            83 => WYCH_SIG_83,
            84 => WYCH_SIG_84,
            85 => WYCH_SIG_85,
            86 => WYCH_SIG_86,
            87 => WYCH_SIG_87,
            _ => WYCH_SIG_88,
        }
    }

    // ------------------------------------------------------------------
    // 6. v1.5 sign→verify roundtrips: 32 signatures (16 on the NIST 1024-bit
    //    key, 16 on the Wycheproof 2048-bit key) verified with the existing
    //    crate::rsa::verify_pkcs1_v1_5_sha256, plus the determinism check.
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_pkcs1_v15_sha256_roundtrip_32() {
        let keys = [
            (from_hex(NIST15_N), from_hex(NIST15_E), from_hex(NIST15_D)),
            (from_hex(WYCH_N), from_hex(WYCH_E), from_hex(WYCH_D)),
        ];
        let mut count = 0u32;
        for (n, e, d) in &keys {
            for i in 0..16u64 {
                let h = counter_hash(i);
                let s = rsa_sign::sign_pkcs1_v1_5_sha256(n, d, &h)
                    .unwrap_or_else(|e| panic!("roundtrip {i}: {e}"));
                assert_eq!(s.len(), n.len());
                rsa::verify_pkcs1_v1_5_sha256(n, e, &h, &s)
                    .unwrap_or_else(|e| panic!("roundtrip {i}: verify failed: {e}"));
                // v1.5 is deterministic (§8.2.1 note): same inputs ⇒ same S
                let s2 = rsa_sign::sign_pkcs1_v1_5_sha256(n, d, &h).unwrap();
                assert_eq!(s, s2, "v1.5 must be deterministic");
                count += 1;
            }
        }
        assert_eq!(count, 32);
    }

    // ------------------------------------------------------------------
    // 7. PSS sign→verify roundtrips: 32 signatures with random 32-byte
    //    salts (SplitMix64, seed 0x5EED_1DE5_0000_0042 — documented choice)
    //    verified with crate::rsa::verify_pss_sha256; also shows two salts
    //    ⇒ two different signatures (randomized signing).
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_pss_sha256_roundtrip_32() {
        let keys = [
            (from_hex(NISTPSS_N), from_hex(NISTPSS_E), from_hex(NISTPSS_D)),
            (from_hex(WYCH_N), from_hex(WYCH_E), from_hex(WYCH_D)),
        ];
        let mut prng = SplitMix64::new(SplitMix64::SEED);
        let mut count = 0u32;
        for (n, e, d) in &keys {
            for i in 0..16u64 {
                let h = counter_hash(i);
                let salt = prng.bytes(32);
                let s = rsa_sign::sign_pss_sha256(n, d, &h, &salt)
                    .unwrap_or_else(|e| panic!("roundtrip {i}: {e}"));
                assert_eq!(s.len(), n.len());
                rsa::verify_pss_sha256(n, e, 32, &h, &s)
                    .unwrap_or_else(|e| panic!("roundtrip {i}: verify failed: {e}"));
                count += 1;
            }
        }
        assert_eq!(count, 32);
        // randomized: a fresh salt must change the signature
        let (n, _e, d) = &keys[1];
        let h = counter_hash(999);
        let s1 = rsa_sign::sign_pss_sha256(n, d, &h, &prng.bytes(32)).unwrap();
        let s2 = rsa_sign::sign_pss_sha256(n, d, &h, &prng.bytes(32)).unwrap();
        assert_ne!(s1, s2, "different salts must give different signatures");
        rsa::verify_pss_sha256(n, _e, 32, &h, &s1).unwrap();
        rsa::verify_pss_sha256(n, _e, 32, &h, &s2).unwrap();
    }

    // ------------------------------------------------------------------
    // 8. Salt-length boundary (§9.1.1 step 3): distinct "encoding error"
    //    when emLen < hLen + sLen + 2; the boundary salt (PS empty) works.
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_pss_salt_too_long_distinct_error() {
        // NISTPSS key: 1024 bits ⇒ emBits 1023, emLen 128 ⇒ max salt 94.
        let n = from_hex(NISTPSS_N);
        let d = from_hex(NISTPSS_D);
        let e = from_hex(NISTPSS_E);
        let h = [0u8; 32];
        assert_eq!(
            rsa_sign::sign_pss_sha256(&n, &d, &h, &vec![0u8; 95]).unwrap_err(),
            "rsa_sign/pss: emLen (128) < hLen (32) + sLen (95) + 2 — salt too long for this modulus"
        );
        // sLen = 94: PS is empty (emLen − sLen − hLen − 2 = 0) — legal.
        let s = rsa_sign::sign_pss_sha256(&n, &d, &h, &vec![0x11u8; 94]).unwrap();
        rsa::verify_pss_sha256(&n, &e, 94, &h, &s).unwrap();
        // Wycheproof key: 2048 bits ⇒ emLen 256 ⇒ max salt 222; 223 fails.
        let n2 = from_hex(WYCH_N);
        let d2 = from_hex(WYCH_D);
        let err = rsa_sign::sign_pss_sha256(&n2, &d2, &h, &vec![0u8; 223]).unwrap_err();
        assert!(
            err.starts_with("rsa_sign/pss: emLen (256) < hLen (32) + sLen (223) + 2"),
            "unexpected error text: {err}"
        );
        // zero-length salt is also legal (sLen = 0, §9.1.1 step 4 note)
        let s0 = rsa_sign::sign_pss_sha256(&n2, &d2, &h, &[]).unwrap();
        rsa::verify_pss_sha256(&n2, &from_hex(WYCH_E), 0, &h, &s0).unwrap();
    }

    // ------------------------------------------------------------------
    // 9. Negatives: bit-flipped signatures are rejected with the distinct
    //    verifier-stage errors of the existing crate::rsa module.
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_bitflipped_signatures_rejected() {
        let n = from_hex(WYCH_N);
        let e = from_hex(WYCH_E);
        let d = from_hex(WYCH_D);
        let h = counter_hash(4242);
        // v1.5: flip the LAST byte ⇒ recovered EM ≠ EM' ⇒ EM-compare stage
        let s = rsa_sign::sign_pkcs1_v1_5_sha256(&n, &d, &h).unwrap();
        let mut bad = s.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert_eq!(
            rsa::verify_pkcs1_v1_5_sha256(&n, &e, &h, &bad).unwrap_err(),
            "rsa: PKCS#1 v1.5 encoded message mismatch"
        );
        // PSS: flip the trailer byte ⇒ trailer stage
        let p = rsa_sign::sign_pss_sha256(&n, &d, &h, &vec![0x33u8; 32]).unwrap();
        let mut badp = p.clone();
        let bi = badp.len() - 1;
        badp[bi] ^= 0x01;
        assert_eq!(
            rsa::verify_pss_sha256(&n, &e, 32, &h, &badp).unwrap_err(),
            "rsa/pss: bad trailer byte (not 0xbc)"
        );
        // PSS: flip a maskedDB byte ⇒ some downstream stage rejects (any)
        let mut badm = p.clone();
        badm[10] ^= 0x80;
        assert!(rsa::verify_pss_sha256(&n, &e, 32, &h, &badm).is_err());
        // v1.5: signature for a DIFFERENT hash must not verify for this hash
        let h2 = counter_hash(4243);
        assert!(rsa::verify_pkcs1_v1_5_sha256(&n, &e, &h2, &s).is_err());
    }

    // ------------------------------------------------------------------
    // 10. OpenSSL cross-check, frozen: the deterministic RSA-2048 key
    //     (run-11 recipe) whose v1.5 signature is the OpenSSL 3.5.7 CLI
    //     output byte-for-byte, and whose PSS (salt 0xA5×32) signature was
    //     "Verified OK" under the openssl PSS verify with saltlen 32.
    // ------------------------------------------------------------------
    #[test]
    fn rsa_sign_openssl_crosscheck_frozen_2048() {
        let n = from_hex(FROZEN_N);
        let d = from_hex(FROZEN_D);
        let e = from_hex(FROZEN_E);
        let msg = from_hex(FROZEN_MSG);
        let mhash = sha256::digest(&msg);
        assert_eq!(&mhash[..], &from_hex(FROZEN_MHASH)[..]);
        // v1.5: byte-exact vs `openssl dgst -sha256 -sign frozen_key.pem`
        let s = rsa_sign::sign_pkcs1_v1_5_sha256(&n, &d, &mhash).unwrap();
        assert_eq!(s, from_hex(FROZEN_SIG_V15), "v1.5 == OpenSSL 3.5.7 output");
        rsa::verify_pkcs1_v1_5_sha256(&n, &e, &mhash, &s).unwrap();
        // PSS salt 0xA5×32: byte-exact vs the Python pow() ground truth; the
        // openssl CLI verified this exact signature ("Verified OK", saltlen 32)
        let p = rsa_sign::sign_pss_sha256(&n, &d, &mhash, &from_hex(FROZEN_PSS_SALT)).unwrap();
        assert_eq!(p, from_hex(FROZEN_SIG_PSS), "PSS == Python ground truth");
        rsa::verify_pss_sha256(&n, &e, 32, &mhash, &p).unwrap();
    }
}

// ---------------------------------------------------------------------------
// QUIC packet-protection primitives (RFC 9001 §5.4, RFC 9000 §17.1/A.2/A.3)
// ---------------------------------------------------------------------------

/// QUIC packet-protection building blocks (S3 layer 2). These helpers are
/// shared with holo-quic: header-protection mask derivation for the AES-based
/// and ChaCha20-based schemes, the 16-byte ciphertext sample rule, header
/// masking/unmasking, and the packet-number encode/decode window.
pub mod quic {
    /// Largest valid QUIC packet number (RFC 9000 §12.3: 2^62 - 1).
    pub const MAX_PACKET_NUMBER: u64 = (1 << 62) - 1;

    /// The 16-byte header-protection sample: the ciphertext bytes starting
    /// 4 bytes past the start of the Packet Number field (RFC 9001 §5.4.2 —
    /// when sampling, the Packet Number field is assumed to be 4 bytes long,
    /// its maximum possible encoded length). Returns None when the packet is
    /// truncated.
    pub fn sample(packet: &[u8], pn_offset: usize) -> Option<[u8; 16]> {
        let start = pn_offset.checked_add(4)?;
        let end = start.checked_add(16)?;
        if packet.len() < end {
            return None;
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&packet[start..end]);
        Some(out)
    }

    /// AES-based header protection mask (RFC 9001 §5.4.3): the first 5 bytes
    /// of AES-ECB(hp_key, sample). Accepts 16-, 24-, or 32-byte keys
    /// (AES-128/192/256, as negotiated by the AEAD).
    pub fn hp_mask_aes(hp_key: &[u8], sample: &[u8; 16]) -> [u8; 5] {
        let mut block = *sample;
        crate::aes::Aes::new(hp_key).encrypt_block(&mut block);
        [block[0], block[1], block[2], block[3], block[4]]
    }

    /// ChaCha20-based header protection mask (RFC 9001 §5.4.4): the first 4
    /// sample bytes are the block counter (interpreted little-endian), the
    /// remaining 12 bytes are the nonce, and the mask is the first 5 keystream
    /// bytes over five zero plaintext bytes.
    pub fn hp_mask_chacha20(hp_key: &[u8; 32], sample: &[u8; 16]) -> [u8; 5] {
        let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&sample[4..16]);
        let ks = crate::chacha20::block(hp_key, counter, &nonce);
        [ks[0], ks[1], ks[2], ks[3], ks[4]]
    }

    /// Packet Number field length encoded in an unprotected first byte:
    /// the two least significant bits plus one (RFC 9000 §17.1).
    pub fn pn_len(first_byte: u8) -> usize {
        ((first_byte & 0x03) as usize) + 1
    }

    /// Remove header protection in place (RFC 9001 §5.5): unmask the first
    /// byte (4 bits for a long header, 5 bits for a short header), read the
    /// Packet Number length, unmask the Packet Number field, and return that
    /// length. Returns None when the packet or the Packet Number field is
    /// truncated. `mask` is the 5-byte value produced by one of the
    /// hp_mask_* functions for the packet's sample.
    pub fn remove_header_protection(
        packet: &mut [u8],
        pn_offset: usize,
        mask: &[u8; 5],
    ) -> Option<usize> {
        let first = *packet.first()?;
        let long = first & 0x80 == 0x80;
        packet[0] ^= mask[0] & if long { 0x0f } else { 0x1f };
        let n = pn_len(packet[0]);
        let end = pn_offset.checked_add(n)?;
        if packet.len() < end {
            return None;
        }
        for i in 0..n {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        Some(n)
    }

    /// Apply header protection in place (RFC 9001 §5.4.1) — the exact inverse
    /// of remove_header_protection. The first byte's header-form bit (0x80) is
    /// never masked, so the long/short decision can be made before or after.
    /// Returns None when the packet or the Packet Number field is truncated.
    pub fn apply_header_protection(
        packet: &mut [u8],
        pn_offset: usize,
        pn_len: usize,
        mask: &[u8; 5],
    ) -> Option<()> {
        if !(1..=4).contains(&pn_len) {
            return None;
        }
        let first = *packet.first()?;
        let long = first & 0x80 == 0x80;
        packet[0] ^= mask[0] & if long { 0x0f } else { 0x1f };
        let end = pn_offset.checked_add(pn_len)?;
        if packet.len() < end {
            return None;
        }
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        Some(())
    }

    /// Smallest packet number encoding length (1–4 bytes) for sending `pn`
    /// (RFC 9000 §17.1 + A.2 sample algorithm): the encoding must represent
    /// more than twice the range between `largest_acked` and `pn`, i.e. twice
    /// the number of contiguous unacknowledged packet numbers must fit in the
    /// field. `None` means nothing in this number space has been acknowledged
    /// yet (A.2: the range is then `pn + 1`). A retransmission at or below
    /// `largest_acked` is outside A.2's scope; it uses the smallest length the
    /// A.3 decode window can still reconstruct. Returns 4 when even the
    /// 4-byte encoding cannot satisfy the rule.
    pub fn packet_number_len(pn: u64, largest_acked: Option<u64>) -> usize {
        for len in [1usize, 2, 3, 4] {
            let hwin = 1u64 << (8 * len - 1);
            let fits = match largest_acked {
                None => pn + 1 < hwin,
                Some(la) if pn > la => pn - la < hwin,
                Some(la) => la - pn < hwin - 1,
            };
            if fits {
                return len;
            }
        }
        4
    }

    /// Encode a packet number for the wire (RFC 9000 §17.1/A.2): the smallest
    /// valid length per packet_number_len, written big-endian into `out`.
    /// Returns the number of bytes written (1–4).
    pub fn encode_packet_number(
        pn: u64,
        largest_acked: Option<u64>,
        out: &mut [u8; 4],
    ) -> usize {
        let n = packet_number_len(pn, largest_acked);
        out[..n].copy_from_slice(&pn.to_be_bytes()[8 - n..]);
        n
    }

    /// Reconstruct a full packet number from its truncated wire encoding
    /// (RFC 9000 A.3, transcribed verbatim; i128 stands in for the
    /// pseudocode's unbounded integers, with the same overflow/underflow
    /// guards). `largest_pn` is the largest packet number successfully
    /// processed in this number space (seeded from the first packet),
    /// `truncated_pn` is the wire value, and `pn_nbits` is the field length in
    /// bits (8/16/24/32).
    pub fn decode_packet_number(largest_pn: u64, truncated_pn: u64, pn_nbits: u32) -> u64 {
        let expected_pn = largest_pn as i128 + 1;
        let pn_win = 1i128 << pn_nbits;
        let pn_hwin = pn_win / 2;
        let pn_mask = pn_win - 1;
        let candidate_pn = (expected_pn & !pn_mask) | truncated_pn as i128;
        if candidate_pn <= expected_pn - pn_hwin && candidate_pn < (1i128 << 62) - pn_win {
            return (candidate_pn + pn_win) as u64;
        }
        if candidate_pn > expected_pn + pn_hwin && candidate_pn >= pn_win {
            return (candidate_pn - pn_win) as u64;
        }
        candidate_pn as u64
    }

    /// Initial secrets (RFC 9001 §5.2, pseudocode verbatim):
    ///
    /// ```text
    ///    initial_salt = 0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a
    ///    initial_secret = HKDF-Extract(initial_salt,
    ///                                  client_dst_connection_id)
    ///
    ///    client_initial_secret = HKDF-Expand-Label(initial_secret,
    ///                                              "client in", "",
    ///                                              Hash.length)
    ///    server_initial_secret = HKDF-Expand-Label(initial_secret,
    ///                                              "server in", "",
    ///                                              Hash.length)
    /// ```
    ///
    /// HKDF is SHA-256 for the whole Initial (§5.2), so HKDF-Extract is
    /// HMAC-SHA-256(salt, IKM) and Hash.length = 32. The HKDF-Expand-Label
    /// function is the TLS 1.3 one (RFC 8446 §7.1 via §5.2) — its label
    /// field is `"tls13 " + Label`, i.e. the QUIC labels "quic key"/
    /// "quic iv"/"quic hp"/"client in"/"server in" keep the tls13 prefix
    /// and ADD the "quic " prefix as part of the label argument (RFC 9001
    /// A.1 publishes the encodings, e.g. "quic key" →
    /// `00100e746c7331332071756963206b657900`). [`tls13::hkdf_expand_label`]
    /// already implements exactly that, so the derivation reuses it and
    /// carries no second HkdfLabel encoder.
    pub const INITIAL_SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];

    /// HKDF-Extract(initial_salt, client_dst_connection_id) — the common
    /// Initial PRK (RFC 9001 §5.2). The DCID is the Destination Connection
    /// ID field of the client's first Initial packet (after a Retry, the
    /// value from the Retry packet).
    pub fn initial_secret(dcid: &[u8]) -> [u8; 32] {
        super::hmac_sha256(&INITIAL_SALT, dcid)
    }

    /// The client's Initial packet secret — HKDF-Expand-Label(initial_secret,
    /// "client in", "", 32) (RFC 9001 §5.2).
    pub fn client_initial_secret(initial_secret: &[u8; 32]) -> Vec<u8> {
        super::tls13::hkdf_expand_label(initial_secret, b"client in", b"", 32)
    }

    /// The server's Initial packet secret — HKDF-Expand-Label(initial_secret,
    /// "server in", "", 32) (RFC 9001 §5.2).
    pub fn server_initial_secret(initial_secret: &[u8; 32]) -> Vec<u8> {
        super::tls13::hkdf_expand_label(initial_secret, b"server in", b"", 32)
    }

    /// Packet-protection keys from a packet-protection secret (RFC 9001
    /// §5.1): `key = HKDF-Expand-Label(secret, "quic key", "", key_length)`,
    /// `iv = HKDF-Expand-Label(secret, "quic iv", "", 12)`,
    /// `hp = HKDF-Expand-Label(secret, "quic hp", "", key_length)`. For the
    /// Initial AEAD (AES-128-GCM, §A.1) `key_length` is 16. Returns
    /// `(key, iv, hp)`.
    pub fn protection_keys(secret: &[u8], key_length: usize) -> (Vec<u8>, [u8; 12], Vec<u8>) {
        let key = super::tls13::hkdf_expand_label(secret, b"quic key", b"", key_length);
        let iv = super::tls13::hkdf_expand_label(secret, b"quic iv", b"", 12);
        let hp = super::tls13::hkdf_expand_label(secret, b"quic hp", b"", key_length);
        let iv: [u8; 12] = iv.try_into().expect("quic iv is 12 bytes");
        (key, iv, hp)
    }
}

#[cfg(test)]
mod quic_tests {
    use crate::from_hex;
    use crate::quic;
    use crate::to_hex;

    const CLIENT_HP: &str = "9f50449e04a0e810283a1e9933adedd2";
    const SERVER_HP: &str = "c206b8d9b9f0f37644430b490eeaa314";
    const CHACHA_HP: &str = "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4";

    #[test]
    fn hp_aes128_mask_rfc9001_vectors() {
        // RFC 9001 A.2 (client Initial, 4-byte pn): stated sample and mask.
        let mask = quic::hp_mask_aes(&from_hex(CLIENT_HP), &from_hex("d1b1c98dd7689fb8ec11d242b123dc9b").try_into().unwrap());
        assert_eq!(mask, [0x43, 0x7b, 0x9a, 0xec, 0x36]);

        // RFC 9001 A.3 (server Initial, 2-byte pn): sample taken 4 bytes past
        // pn_offset of the protected packet; the mask unmasks the packet back
        // to its unprotected header c1...0001 (pn = 1).
        let pkt = from_hex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a\
             5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3\
             dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84\
             022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4\
             2158407dd074ee",
        );
        let sample = quic::sample(&pkt, 18).unwrap();
        let want: [u8; 16] = from_hex("2cd0991cd25b0aac406a5816b6394100").try_into().unwrap();
        assert_eq!(sample, want);
        let mask = quic::hp_mask_aes(&from_hex(SERVER_HP), &sample);
        assert_eq!(mask, [0x2e, 0xc0, 0xd8, 0x35, 0x6a]);

        // AES-256 hp key path: no Appendix A vector exists, so this expected
        // value is computation-verified (Python cryptography AES-ECB), same
        // policy as the varint vectors.
        let mask = quic::hp_mask_aes(&from_hex(CHACHA_HP), &from_hex("5e5cd55c41f69080575d7999c25a5bfb").try_into().unwrap());
        assert_eq!(mask, [0xe5, 0x8c, 0xee, 0xaf, 0x9d]);
    }

    #[test]
    fn hp_chacha20_mask_rfc9001_vectors() {
        // RFC 9001 A.5 (ChaCha20-Poly1305 short header, 3-byte pn). Counter =
        // first 4 sample bytes little-endian; nonce = remaining 12 bytes.
        let pkt = from_hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
        let sample = quic::sample(&pkt, 1).unwrap();
        let want: [u8; 16] = from_hex("5e5cd55c41f69080575d7999c25a5bfb").try_into().unwrap();
        assert_eq!(sample, want);
        let mask = quic::hp_mask_chacha20(&from_hex(CHACHA_HP).try_into().unwrap(), &sample);
        assert_eq!(mask, [0xae, 0xfe, 0xfe, 0x7d, 0x03]);

        // The mask unmasks the protected header to the unprotected one:
        // 4c -> 42 (short header, 5 bits), pn fe4189 -> 00bff4.
        let mut pkt = from_hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
        let n = quic::remove_header_protection(&mut pkt, 1, &mask).unwrap();
        assert_eq!(n, 3);
        assert_eq!(pkt[0], 0x42);
        assert_eq!(&pkt[1..4], &from_hex("00bff4")[..]);
    }

    #[test]
    fn sample_is_taken_after_pn_field() {
        // RFC 9001 A.2: 4-byte pn; the sample is the ciphertext starting at
        // pn_offset + 4 = 22, i.e. the RFC's stated sample bytes.
        let mut pkt = from_hex("c000000001088394c8f03e5157080000449e7b9aec34");
        pkt.extend_from_slice(&from_hex(
            "d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5",
        ));
        let sample = quic::sample(&pkt, 18).unwrap();
        let want: [u8; 16] = from_hex("d1b1c98dd7689fb8ec11d242b123dc9b").try_into().unwrap();
        assert_eq!(sample, want);

        // RFC 9001 A.3: 2-byte pn. The sample still starts at pn_offset + 4,
        // NOT at the start of the ciphertext (c0d95a48...), pinning the
        // "packet number field assumed 4 bytes long" sampling rule.
        let pkt = from_hex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a\
             5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3\
             dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84\
             022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4\
             2158407dd074ee",
        );
        let want: [u8; 16] = from_hex("2cd0991cd25b0aac406a5816b6394100").try_into().unwrap();
        assert_eq!(quic::sample(&pkt, 18).unwrap(), want);
        assert_ne!(pkt[20..36], quic::sample(&pkt, 18).unwrap());

        // Truncated packets: fewer than 16 bytes at pn_offset + 4.
        assert!(quic::sample(&pkt[..19], 18).is_none());
        assert!(quic::sample(&pkt[..37], 18).is_none());
        assert!(quic::sample(&pkt, usize::MAX - 8).is_none());
    }

    #[test]
    fn pn_cipher_roundtrip_and_window_seed_first_packet() {
        // RFC 9001 A.2: protect the client Initial header and restore it.
        let unprotected = from_hex("c300000001088394c8f03e5157080000449e00000002");
        let protected = from_hex("c000000001088394c8f03e5157080000449e7b9aec34");
        let mut pkt = protected.clone();
        pkt.extend_from_slice(&from_hex(
            "d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5",
        ));
        let mask = quic::hp_mask_aes(
            &from_hex(CLIENT_HP),
            &quic::sample(&pkt, 18).unwrap(),
        );

        let n = quic::remove_header_protection(&mut pkt, 18, &mask).unwrap();
        assert_eq!(n, 4);
        assert_eq!(&pkt[..22], &unprotected[..]);

        quic::apply_header_protection(&mut pkt, 18, n, &mask).unwrap();
        assert_eq!(&pkt[..22], &protected[..]);

        // The pn cipher is self-inverse only with the same mask: applying the
        // wrong mask must not restore the unprotected header.
        let mut pkt2 = protected.clone();
        pkt2.extend_from_slice(&from_hex("d1b1c98dd7689fb8ec11d242b123dc9bd8bab936"));
        let wrong = quic::hp_mask_aes(&from_hex(SERVER_HP), &quic::sample(&pkt2, 18).unwrap());
        quic::remove_header_protection(&mut pkt2, 18, &wrong).unwrap();
        assert_ne!(&pkt2[..22], &unprotected[..]);

        // RFC 9000 §17.1: the decode window is seeded from the first packet
        // successfully processed in the number space. The first packet here is
        // the A.2 Initial (pn = 2, full 4-byte encoding decodes regardless of
        // seed); it seeds largest_pn = 2, against which the next packet
        // decodes.
        assert_eq!(quic::decode_packet_number(0, 2, 32), 2);
        let mut wire = [0u8; 4];
        let n = quic::encode_packet_number(3, Some(2), &mut wire);
        assert_eq!(n, 1);
        assert_eq!(quic::decode_packet_number(2, wire[0] as u64, 8), 3);
    }

    #[test]
    fn packet_number_len_minimal_and_window_edges() {
        // Sender minimality (RFC 9000 §17.1): 1 byte only while the packet
        // number is within 127 of the largest acknowledged; 128 away needs
        // 2 bytes; the 2-/3-/4-byte boundaries likewise.
        let cases: [(u64, u64, usize); 9] = [
            (0xdeadbeef + 127, 0xdeadbeef, 1),
            (0xdeadbeef + 128, 0xdeadbeef, 2),
            (0xdeadbeef + 32767, 0xdeadbeef, 2),
            (0xdeadbeef + 32768, 0xdeadbeef, 3),
            (0xdeadbeef + 8388607, 0xdeadbeef, 3),
            (0xdeadbeef + 8388608, 0xdeadbeef, 4),
            (0xdeadbeef - 126, 0xdeadbeef, 1),
            (0xdeadbeef - 127, 0xdeadbeef, 2),
            (0xdeadbeef - 128, 0xdeadbeef, 2),
        ];
        for (pn, largest, want) in cases {
            assert_eq!(quic::packet_number_len(pn, Some(largest)), want, "pn={pn} largest={largest}");
        }

        // Every encoding roundtrips through the A.3 decoder, including the
        // window edges, and the encoder stays minimal at the boundaries.
        for len in [1usize, 2, 3, 4] {
            let hwin = 1u64 << (8 * len - 1);
            for largest in [0u64, 1, 0x7f, 0x80, 0x3ff, 0xdeadbeef, 1 << 32, quic::MAX_PACKET_NUMBER - 3] {
                for off in [0i64, 1, -1, hwin as i64 - 2, hwin as i64, hwin as i64 + 2] {
                    let pn = (largest as i64 + off) as u64;
                    if pn > quic::MAX_PACKET_NUMBER {
                        continue;
                    }
                    let mut wire = [0u8; 4];
                    let n = quic::encode_packet_number(pn, Some(largest), &mut wire);
                    if off >= 1 << 31 {
                        // Beyond the 4-byte window: not decodable by the peer;
                        // the encoder must still emit the largest encoding.
                        assert_eq!(n, 4, "len={len} largest={largest} off={off}");
                        continue;
                    }
                    let mut trunc = 0u64;
                    for b in &wire[..n] {
                        trunc = (trunc << 8) | *b as u64;
                    }
                    assert_eq!(quic::decode_packet_number(largest, trunc, 8 * n as u32), pn,
                        "len={len} largest={largest} off={off}");
                }
            }
        }
        // Full first window sweep for 1-byte encodings.
        for pn in 0..=0x1ffu64 {
            let mut wire = [0u8; 4];
            let n = quic::encode_packet_number(pn, Some(0x100), &mut wire);
            let trunc = wire[..n].iter().fold(0u64, |a, b| (a << 8) | *b as u64);
            assert_eq!(quic::decode_packet_number(0x100, trunc, 8 * n as u32), pn);
        }

        // Wrap at the packet number limit: the last valid pn decodes from a
        // 1-byte truncation against the second-to-last as largest.
        let mut wire = [0u8; 4];
        let n = quic::encode_packet_number(
            quic::MAX_PACKET_NUMBER,
            Some(quic::MAX_PACKET_NUMBER - 1),
            &mut wire,
        );
        assert_eq!(n, 1);
        assert_eq!(
            quic::decode_packet_number(quic::MAX_PACKET_NUMBER - 1, wire[0] as u64, 8),
            quic::MAX_PACKET_NUMBER
        );
        // A retransmitted early pn decodes across the window's lower edge.
        assert_eq!(quic::decode_packet_number(0x0100, 0xf0, 8), 0x00f0);
    }

    #[test]
    fn initial_secrets_rfc9001_section52_vectors() {
        // RFC 9001 A.1 sample: DCID = 8394c8f03e515708, every value below
        // byte-exact from the RFC (re-pinned against the rfc9001.md source
        // at quicwg/base-drafts and independently recomputed at write
        // time).
        let dcid = from_hex("8394c8f03e515708");
        let initial = quic::initial_secret(&dcid);
        assert_eq!(
            to_hex(&initial),
            "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
        );

        let client = quic::client_initial_secret(&initial);
        assert_eq!(
            to_hex(&client),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
        let server = quic::server_initial_secret(&initial);
        assert_eq!(
            to_hex(&server),
            "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
        );

        // §5.1 key derivation for the Initial AEAD (AES-128-GCM → 16-byte
        // key): key/iv/hp per side, byte-exact against A.1.
        let (ck, civ, chp) = quic::protection_keys(&client, 16);
        assert_eq!(to_hex(&ck), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(to_hex(&civ), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(to_hex(&chp), "9f50449e04a0e810283a1e9933adedd2");
        let (sk, siv, shp) = quic::protection_keys(&server, 16);
        assert_eq!(to_hex(&sk), "cf3a5331653c364c88f0f379b6067e37");
        assert_eq!(to_hex(&siv), "0ac1493ca1905853b0bba03e");
        assert_eq!(to_hex(&shp), "c206b8d9b9f0f37644430b490eeaa314");

        // The A.2/A.3/A.5 header-protection fixtures cross-tie: the keys
        // derived here ARE the hp keys the layer-2 masks were computed
        // with, closing the §5.1→§5.4 chain end-to-end.
        let mask = quic::hp_mask_aes(&chp, &from_hex("d1b1c98dd7689fb8ec11d242b123dc9b").try_into().unwrap());
        assert_eq!(to_hex(&mask[..5]), "437b9aec36");
        let mask = quic::hp_mask_chacha20(
            &from_hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4").try_into().unwrap(),
            &from_hex("5e5cd55c41f69080575d7999c25a5bfb").try_into().unwrap(),
        );
        assert_eq!(to_hex(&mask[..5]), "aefefe7d03");
    }
}
