// Package crypto implements the cryptographic primitives HoloNet needs,
// from scratch, following public specifications and validated against
// official test vectors (RFC 8439, RFC 7693, RFC 5869). stdlib provides
// AES-GCM, SHA-2, HMAC and X25519 (crypto/ecdh); this package adds
// ChaCha20, Poly1305, ChaCha20-Poly1305 AEAD, BLAKE2s/BLAKE2b and HKDF
// (including the TLS 1.3 HKDF-Expand-Label used by the QUIC engine).
package crypto

import "encoding/binary"

// chachaBlock computes one ChaCha20 block (IETF construction, RFC 8439
// §2.3: 32-byte key, 32-bit counter, 96-bit nonce) into dst.
func chachaBlock(dst *[64]byte, key []byte, counter uint32, nonce []byte) {
	var s [16]uint32
	s[0] = 0x61707865
	s[1] = 0x3320646e
	s[2] = 0x79622d32
	s[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		s[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	s[12] = counter
	s[13] = binary.LittleEndian.Uint32(nonce[0:])
	s[14] = binary.LittleEndian.Uint32(nonce[4:])
	s[15] = binary.LittleEndian.Uint32(nonce[8:])
	var w [16]uint32
	copy(w[:], s[:])
	qr := func(a, b, c, d int) {
		w[a] += w[b]
		w[d] ^= w[a]
		w[d] = w[d]<<16 | w[d]>>16
		w[c] += w[d]
		w[b] ^= w[c]
		w[b] = w[b]<<12 | w[b]>>20
		w[a] += w[b]
		w[d] ^= w[a]
		w[d] = w[d]<<8 | w[d]>>24
		w[c] += w[d]
		w[b] ^= w[c]
		w[b] = w[b]<<7 | w[b]>>25
	}
	for i := 0; i < 10; i++ {
		qr(0, 4, 8, 12)
		qr(1, 5, 9, 13)
		qr(2, 6, 10, 14)
		qr(3, 7, 11, 15)
		qr(0, 5, 10, 15)
		qr(1, 6, 11, 12)
		qr(2, 7, 8, 13)
		qr(3, 4, 9, 14)
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(dst[4*i:], w[i]+s[i])
	}
}

// ChaCha20XOR XORs src with the ChaCha20 keystream (RFC 8439 §2.4).
func ChaCha20XOR(key []byte, counter uint32, nonce, src []byte) []byte {
	out := make([]byte, len(src))
	var block [64]byte
	for off := 0; off < len(src); off += 64 {
		chachaBlock(&block, key, counter, nonce)
		n := 64
		if len(src)-off < n {
			n = len(src) - off
		}
		for i := 0; i < n; i++ {
			out[off+i] = src[off+i] ^ block[i]
		}
		counter++
	}
	return out
}
