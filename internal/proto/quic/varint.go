// Package quic implements the QUIC v1 client subset HoloNet needs for its
// QUIC-based drivers (Hysteria2, TUIC, MASQUE): RFC 9000 framing, RFC 9001
// packet protection (driven by stdlib crypto/tls QUICConn for the TLS
// handshake) and RFC 9221 datagrams. It is written from scratch against the
// public specifications; see docs/ARCHITECTURE.md §"QUIC".
package quic

import "errors"

// RFC 9000 §16 variable-length integers ("varints").

const (
	// MaxVarint1..8 are the maximum values encodable in 1..8 byte varints.
	MaxVarint1 = 0x3f
	MaxVarint2 = 0x3fff
	MaxVarint4 = 0x3fffffff
	MaxVarint8 = 0x3fffffffffffffff
)

// ErrVarintOverflow is returned when a varint exceeds the 62-bit range or a
// truncated buffer is decoded.
var ErrVarintOverflow = errors.New("quic: varint overflow")

// VarintLen returns the number of bytes needed to encode v as a QUIC varint.
// It returns 0 for values outside the 62-bit range.
func VarintLen(v uint64) int {
	switch {
	case v <= MaxVarint1:
		return 1
	case v <= MaxVarint2:
		return 2
	case v <= MaxVarint4:
		return 4
	case v <= MaxVarint8:
		return 8
	}
	return 0
}

// AppendVarint appends the RFC 9000 §16 encoding of v to b.
func AppendVarint(b []byte, v uint64) []byte {
	switch {
	case v <= MaxVarint1:
		return append(b, byte(v))
	case v <= MaxVarint2:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v <= MaxVarint4:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	case v <= MaxVarint8:
		return append(b, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
	panic("quic: varint value exceeds 62 bits")
}

// ReadVarint decodes one varint from the head of b. It returns the value and
// the number of bytes consumed, or an error.
func ReadVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, ErrVarintOverflow
	}
	t := b[0] >> 6
	n := 1 << t
	if len(b) < n {
		return 0, 0, ErrVarintOverflow
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, nil
}

// AppendU8, AppendU16 and AppendU32 append fixed big-endian integers (all
// multibyte QUIC protocol fields are big endian per RFC 9000).
func AppendU8(b []byte, v uint8) []byte { return append(b, v) }

func AppendU16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func AppendU32(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
