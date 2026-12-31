package crypto

import (
	"encoding/binary"
	"hash"
	"math/bits"
)

// BLAKE2b per RFC 7693: 128-byte blocks, 64-bit words, 12 rounds.

var iv64 = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
	0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f,
	0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var sigma64 = [12][16]byte{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
}

type blake2b struct {
	h      [8]uint64
	t      uint64
	buf    [128]byte
	n      int
	size   int
	key    [64]byte
	keyLen int
}

// NewBlake2b returns a BLAKE2b hash.Hash with the requested digest size
// (1..64 bytes; 32 = BLAKE2b-256, used by the Hysteria2 salamander
// obfuscation). A non-nil key of 1..64 bytes enables keyed hashing.
func NewBlake2b(size int, key []byte) hash.Hash {
	if size < 1 || size > 64 {
		panic("crypto: blake2b size out of range")
	}
	if len(key) > 64 {
		panic("crypto: blake2b key too long")
	}
	b := &blake2b{size: size, keyLen: len(key)}
	copy(b.key[:], key)
	b.reset()
	return b
}

// NewBlake2b256 returns an unkeyed BLAKE2b-256.
func NewBlake2b256() hash.Hash { return NewBlake2b(32, nil) }

func (b *blake2b) reset() {
	copy(b.h[:], iv64[:])
	b.h[0] ^= 0x01010000 ^ uint64(b.keyLen)<<8 ^ uint64(b.size)
	b.t = 0
	b.n = 0
	if b.keyLen > 0 {
		var block [128]byte
		copy(block[:], b.key[:b.keyLen])
		b.t = 128
		b.compress(&block, false)
	}
}

func (b *blake2b) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if b.n == 128 {
			b.t += 128
			b.compress(&b.buf, false)
			b.n = 0
		}
		c := copy(b.buf[b.n:], p)
		b.n += c
		p = p[c:]
	}
	return n, nil
}

func (b *blake2b) Sum(in []byte) []byte {
	clone := *b
	if clone.n == 128 {
		clone.t += 128
		clone.compress(&clone.buf, false)
		clone.n = 0
	}
	var last [128]byte
	copy(last[:], clone.buf[:clone.n])
	clone.t += uint64(clone.n)
	clone.compress(&last, true)
	out := make([]byte, clone.size)
	for i := 0; i < clone.size; i++ {
		out[i] = byte(clone.h[i/8] >> (8 * uint(i%8)))
	}
	return append(in, out[:]...)
}

func (b *blake2b) Reset()         { b.reset() }
func (b *blake2b) Size() int      { return b.size }
func (b *blake2b) BlockSize() int { return 128 }

func (b *blake2b) compress(block *[128]byte, last bool) {
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[8*i:])
	}
	var v [16]uint64
	copy(v[0:8], b.h[:])
	copy(v[8:16], iv64[:])
	v[12] ^= b.t
	if last {
		v[14] = ^v[14]
	}
	g := func(a, bb, c, d int, x, y uint64) {
		v[a] += v[bb] + x
		v[d] = bits.RotateLeft64(v[d]^v[a], -32)
		v[c] += v[d]
		v[bb] = bits.RotateLeft64(v[bb]^v[c], -24)
		v[a] += v[bb] + y
		v[d] = bits.RotateLeft64(v[d]^v[a], -16)
		v[c] += v[d]
		v[bb] = bits.RotateLeft64(v[bb]^v[c], -63)
	}
	for r := 0; r < 12; r++ {
		s := &sigma64[r]
		g(0, 4, 8, 12, m[s[0]], m[s[1]])
		g(1, 5, 9, 13, m[s[2]], m[s[3]])
		g(2, 6, 10, 14, m[s[4]], m[s[5]])
		g(3, 7, 11, 15, m[s[6]], m[s[7]])
		g(0, 5, 10, 15, m[s[8]], m[s[9]])
		g(1, 6, 11, 12, m[s[10]], m[s[11]])
		g(2, 7, 8, 13, m[s[12]], m[s[13]])
		g(3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := 0; i < 8; i++ {
		b.h[i] ^= v[i] ^ v[i+8]
	}
}
