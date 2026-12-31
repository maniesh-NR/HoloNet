package crypto

import "encoding/binary"

// poly1305 implements the RFC 8439 §2.5 one-time authenticator using the
// 26-bit limb representation specified there.
type poly1305 struct {
	r   [5]uint32
	h   [5]uint32
	pad [4]uint32
	buf [16]byte
	n   int
}

const pMask = uint32(0x3ffffff)

func newPoly1305(key *[32]byte) *poly1305 {
	p := new(poly1305)
	// Clamp r (RFC 8439 §2.5: encoding/decoding + bit masks).
	p.r[0] = binary.LittleEndian.Uint32(key[0:4]) & 0x3ffffff
	p.r[1] = (binary.LittleEndian.Uint32(key[3:7]) >> 2) & 0x3ffff03
	p.r[2] = (binary.LittleEndian.Uint32(key[6:10]) >> 4) & 0x3ffc0ff
	p.r[3] = (binary.LittleEndian.Uint32(key[9:13]) >> 6) & 0x3f03fff
	p.r[4] = (binary.LittleEndian.Uint32(key[12:16]) >> 8) & 0x00fffff
	for i := 0; i < 4; i++ {
		p.pad[i] = binary.LittleEndian.Uint32(key[16+4*i : 20+4*i])
	}
	return p
}

const hibitFull = uint32(1 << 24)

func (p *poly1305) update(m []byte) {
	if p.n > 0 {
		n := copy(p.buf[p.n:], m)
		p.n += n
		m = m[n:]
		if p.n < 16 {
			return
		}
		p.blocks(p.buf[:], hibitFull)
		p.n = 0
	}
	if n := len(m) / 16 * 16; n > 0 {
		p.blocks(m[:n], hibitFull)
		m = m[n:]
	}
	if len(m) > 0 {
		p.n = copy(p.buf[:], m)
	}
}

func (p *poly1305) blocks(m []byte, hibit uint32) {
	for len(m) >= 16 {
		h0, h1, h2, h3, h4 := p.h[0], p.h[1], p.h[2], p.h[3], p.h[4]
		r0, r1, r2, r3, r4 := p.r[0], p.r[1], p.r[2], p.r[3], p.r[4]
		s1, s2, s3, s4 := r1*5, r2*5, r3*5, r4*5

		h0 += binary.LittleEndian.Uint32(m[0:4]) & 0x3ffffff
		h1 += (binary.LittleEndian.Uint32(m[3:7]) >> 2) & 0x3ffffff
		h2 += (binary.LittleEndian.Uint32(m[6:10]) >> 4) & 0x3ffffff
		h3 += (binary.LittleEndian.Uint32(m[9:13]) >> 6) & 0x3ffffff
		h4 += (binary.LittleEndian.Uint32(m[12:16]) >> 8) | hibit

		d0 := uint64(h0)*uint64(r0) + uint64(h1)*uint64(s4) +
			uint64(h2)*uint64(s3) + uint64(h3)*uint64(s2) + uint64(h4)*uint64(s1)
		d1 := uint64(h0)*uint64(r1) + uint64(h1)*uint64(r0) +
			uint64(h2)*uint64(s4) + uint64(h3)*uint64(s3) + uint64(h4)*uint64(s2)
		d2 := uint64(h0)*uint64(r2) + uint64(h1)*uint64(r1) +
			uint64(h2)*uint64(r0) + uint64(h3)*uint64(s4) + uint64(h4)*uint64(s3)
		d3 := uint64(h0)*uint64(r3) + uint64(h1)*uint64(r2) +
			uint64(h2)*uint64(r1) + uint64(h3)*uint64(r0) + uint64(h4)*uint64(s4)
		d4 := uint64(h0)*uint64(r4) + uint64(h1)*uint64(r3) +
			uint64(h2)*uint64(r2) + uint64(h3)*uint64(r1) + uint64(h4)*uint64(r0)

		var c uint32
		c = uint32(d0 >> 26)
		h0 = uint32(d0) & pMask
		d1 += uint64(c)
		c = uint32(d1 >> 26)
		h1 = uint32(d1) & pMask
		d2 += uint64(c)
		c = uint32(d2 >> 26)
		h2 = uint32(d2) & pMask
		d3 += uint64(c)
		c = uint32(d3 >> 26)
		h3 = uint32(d3) & pMask
		d4 += uint64(c)
		c = uint32(d4 >> 26)
		h4 = uint32(d4) & pMask
		h0 += c * 5
		c = h0 >> 26
		h0 &= pMask
		h1 += c

		p.h[0], p.h[1], p.h[2], p.h[3], p.h[4] = h0, h1, h2, h3, h4
		m = m[16:]
	}
}

func (p *poly1305) finish(out *[16]byte) {
	if p.n > 0 {
		var tmp [16]byte
		copy(tmp[:], p.buf[:p.n])
		tmp[p.n] = 1 // 2^8 bit appended for partial blocks
		p.blocks(tmp[:], 0)
	}

	// Fully carry h.
	c := p.h[1] >> 26
	p.h[1] &= pMask
	p.h[2] += c
	c = p.h[2] >> 26
	p.h[2] &= pMask
	p.h[3] += c
	c = p.h[3] >> 26
	p.h[3] &= pMask
	p.h[4] += c
	c = p.h[4] >> 26
	p.h[4] &= pMask
	p.h[0] += c * 5
	c = p.h[0] >> 26
	p.h[0] &= pMask
	p.h[1] += c

	// Compute h + -p.
	g0 := p.h[0] + 5
	c = g0 >> 26
	g0 &= pMask
	g1 := p.h[1] + c
	c = g1 >> 26
	g1 &= pMask
	g2 := p.h[2] + c
	c = g2 >> 26
	g2 &= pMask
	g3 := p.h[3] + c
	c = g3 >> 26
	g3 &= pMask
	g4 := p.h[4] + c - (1 << 26)

	// Select h if h < p, else h + -p.
	msk := uint32(int32(g4) >> 31) // all ones if h < p
	h0 := (p.h[0] & msk) | (g0 &^ msk)
	h1 := (p.h[1] & msk) | (g1 &^ msk)
	h2 := (p.h[2] & msk) | (g2 &^ msk)
	h3 := (p.h[3] & msk) | (g3 &^ msk)
	h4 := (p.h[4] & msk) | (g4 &^ msk)

	// Normalize low limbs (h1 may have grown past 2^26 in the carry step
	// above); value-preserving, keeps the pack below collision-free.
	c = h1 >> 26
	h1 &= pMask
	h2 += c
	c = h2 >> 26
	h2 &= pMask
	h3 += c
	c = h3 >> 26
	h3 &= pMask
	h4 += c // value bits ≥ 2^130 are dropped by the mod-2^128 pack

	// tag = (h + pad) mod 2^128, packed from 26-bit limbs.
	w0 := uint64(h0) | uint64(h1)<<26 | uint64(h2&0xFFF)<<52
	w1 := uint64(h2>>12) | uint64(h3)<<14 | uint64(h4&0xFFFFFF)<<40
	padLo := uint64(p.pad[0]) | uint64(p.pad[1])<<32
	padHi := uint64(p.pad[2]) | uint64(p.pad[3])<<32
	sumLo := w0 + padLo
	sumHi := w1 + padHi
	if sumLo < w0 {
		sumHi++
	}
	binary.LittleEndian.PutUint64(out[0:8], sumLo)
	binary.LittleEndian.PutUint64(out[8:16], sumHi)
}
