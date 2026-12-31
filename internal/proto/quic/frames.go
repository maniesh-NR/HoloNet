package quic

import (
	"errors"
	"fmt"
)

// Frame types (RFC 9000 §19, datagrams RFC 9221 §4).
const (
	framePadding        = 0x00
	framePing           = 0x01
	frameAck            = 0x02 // 0x03 adds ECN counts (unmanaged here)
	frameCrypto         = 0x06
	frameNewToken       = 0x07
	frameStreamBase     = 0x08 // 0x08..0x0f
	frameMaxData        = 0x10
	frameMaxStreamData  = 0x11
	frameMaxStreamsBidi = 0x12
	frameMaxStreamsUni  = 0x13
	frameDataBlocked    = 0x14
	frameStreamDataBlo  = 0x15
	frameStreamsBlocked = 0x16 // 0x17 uni
	frameNewConnectionI = 0x18
	frameRetireConnID   = 0x19
	framePathChallenge  = 0x1a
	framePathResponse   = 0x1b
	frameCloseConn      = 0x1c
	frameCloseApp       = 0x1d
	frameHandshakeDone  = 0x1e
	frameDatagram       = 0x30 // 0x31 with length
)

// Frame is the decoded union of one QUIC frame.
type Frame struct {
	Type byte

	// STREAM / CRYPTO
	StreamID uint64
	Offset   uint64
	Data     []byte
	Fin      bool

	// ACK
	LargestAck uint64
	AckDelay   uint64 // microseconds
	AckRanges  [][2]uint64
	ECNCounts  bool

	// CONNECTION_CLOSE
	ErrCode   uint64
	FrameType uint64
	Reason    []byte
	AppError  bool

	// NEW_CONNECTION_ID
	Seq            uint64
	RetirePriorTo  uint64
	CID            []byte
	ResetToken     [16]byte
	MaxStreamsUni  bool // for MAX_STREAMS
	MaxStreamsVal  uint64

	// DATAGRAM
	Datagram []byte

	// PATH_CHALLENGE / PATH_RESPONSE
	Challenge [8]byte
}

// Frame encoders. They append to b and return the extended slice.

func AppendPadding(b []byte, n int) []byte {
	for i := 0; i < n; i++ {
		b = append(b, framePadding)
	}
	return b
}

func AppendPing(b []byte) []byte { return append(b, framePing) }

// AppendAck appends an ACK (non-ECN) frame for a descending list of inclusive
// [low, high] ranges, largest first.
func AppendAck(b []byte, ranges [][2]uint64, delayMicros uint64) []byte {
	if len(ranges) == 0 {
		return b
	}
	b = append(b, frameAck)
	b = AppendVarint(b, ranges[0][1])          // largest acknowledged
	b = AppendVarint(b, delayMicros)           // ack delay (µs)
	b = AppendVarint(b, uint64(len(ranges)-1)) // range count
	b = AppendVarint(b, ranges[0][1]-ranges[0][0])
	prev := ranges[0][0]
	for _, r := range ranges[1:] {
		b = AppendVarint(b, prev-r[1]-1) // gap
		b = AppendVarint(b, r[1]-r[0])   // range length
		prev = r[0]
	}
	return b
}

func AppendCrypto(b []byte, off uint64, data []byte) []byte {
	b = append(b, frameCrypto)
	b = AppendVarint(b, off)
	b = AppendVarint(b, uint64(len(data)))
	return append(b, data...)
}

func AppendStream(b []byte, id, off uint64, data []byte, fin bool) []byte {
	t := frameStreamBase
	if fin {
		t |= 0x01
	}
	if off != 0 {
		t |= 0x02
	}
	if len(data) > 0 || fin {
		t |= 0x04 // LEN present (required unless FIN-only empty end)
	}
	b = append(b, t)
	b = AppendVarint(b, id)
	if off != 0 {
		b = AppendVarint(b, off)
	}
	if t&0x04 != 0 {
		b = AppendVarint(b, uint64(len(data)))
	}
	return append(b, data...)
}

func AppendMaxData(b []byte, v uint64) []byte {
	b = append(b, frameMaxData)
	return AppendVarint(b, v)
}

func AppendMaxStreamData(b []byte, id, v uint64) []byte {
	b = append(b, frameMaxStreamData)
	b = AppendVarint(b, id)
	return AppendVarint(b, v)
}

func AppendMaxStreams(b []byte, uni bool, v uint64) []byte {
	if uni {
		b = append(b, frameMaxStreamsUni)
	} else {
		b = append(b, frameMaxStreamsBidi)
	}
	return AppendVarint(b, v)
}

// AppendConnectionClose emits an application-close (0x1d) when reason belongs
// to the application space; a transport close otherwise.
func AppendConnectionClose(b []byte, code, frameType uint64, reason string, appSpace bool) []byte {
	if appSpace {
		b = append(b, frameCloseApp)
		b = AppendVarint(b, code)
		b = AppendVarint(b, uint64(len(reason)))
		return append(b, reason...)
	}
	b = append(b, frameCloseConn)
	b = AppendVarint(b, code)
	b = AppendVarint(b, frameType)
	b = AppendVarint(b, uint64(len(reason)))
	return append(b, reason...)
}

// AppendNewConnectionID emits a minimal NEW_CONNECTION_ID frame.
func AppendNewConnectionID(b []byte, seq, retirePriorTo uint64, cid []byte, resetToken [16]byte) []byte {
	if len(cid) == 0 || len(cid) > 20 {
		panic("quic: connection ID length out of range")
	}
	b = append(b, frameNewConnectionI)
	b = AppendVarint(b, seq)
	b = AppendVarint(b, retirePriorTo)
	b = append(b, byte(len(cid)))
	b = append(b, cid...)
	return append(b, resetToken[:]...)
}

// AppendDatagramFrame emits an RFC 9221 DATAGRAM frame (with length field).
func AppendDatagramFrame(b []byte, data []byte) []byte {
	b = append(b, frameDatagram|0x01)
	b = AppendVarint(b, uint64(len(data)))
	return append(b, data...)
}

func AppendPathResponse(b []byte, challenge [8]byte) []byte {
	b = append(b, framePathResponse)
	return append(b, challenge[:]...)
}

// ParseFrames walks the frames in a QUIC packet payload, invoking fn for each.
// PADDING and PING frames are reported as well so callers can count them.
func ParseFrames(payload []byte, fn func(Frame)) error {
	for len(payload) > 0 {
		var f Frame
		t := payload[0]
		f.Type = t
		var n int
		var err error
		switch {
		case t == framePadding:
			// Coalesced padding: consume the whole run at once.
			for len(payload) > 0 && payload[0] == framePadding {
				payload = payload[1:]
			}
			continue
		case t == framePing:
			payload = payload[1:]
		case t == frameAck || t == frameAck|0x01:
			f.ECNCounts = t == frameAck|0x01
			if f.LargestAck, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if f.AckDelay, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			var count uint64
			if count, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			var first uint64
			if first, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			f.AckRanges = [][2]uint64{{f.LargestAck - first, f.LargestAck}}
			prev := f.LargestAck - first
			for i := uint64(0); i < count; i++ {
				var gap, rng uint64
				if gap, n, err = readVarintShift(&payload); err != nil {
					return err
				}
				if rng, n, err = readVarintShift(&payload); err != nil {
					return err
				}
				hi := prev - gap - 1
				lo := hi - rng
				if rng > hi { // underflow guard
					return errors.New("quic: malformed ACK range")
				}
				f.AckRanges = append(f.AckRanges, [2]uint64{lo, hi})
				prev = lo
			}
			if f.ECNCounts {
				for i := 0; i < 3; i++ {
					if _, n, err = readVarintShift(&payload); err != nil {
						return err
					}
				}
			}
		case t == frameCrypto:
			if f.Offset, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			var l uint64
			if l, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if uint64(len(payload)) < l {
				return errors.New("quic: truncated CRYPTO frame")
			}
			f.Data = payload[:l]
			payload = payload[l:]
		case t&0xf8 == frameStreamBase:
			if t&0x04 == 0 && t&0x01 == 0 {
				return errors.New("quic: STREAM frame without length or FIN")
			}
			f.StreamID, n, err = readVarintShift(&payload)
			if err != nil {
				return err
			}
			if t&0x02 != 0 {
				if f.Offset, n, err = readVarintShift(&payload); err != nil {
					return err
				}
			}
			var l uint64
			if t&0x04 != 0 {
				if l, n, err = readVarintShift(&payload); err != nil {
					return err
				}
				if uint64(len(payload)) < l {
					return errors.New("quic: truncated STREAM frame")
				}
			} else {
				l = uint64(len(payload))
			}
			f.Data = payload[:l]
			payload = payload[l:]
			f.Fin = t&0x01 != 0
		case t == frameMaxData:
			if f.MaxStreamsVal, n, err = readVarintShift(&payload); err != nil {
				return err
			}
		case t == frameMaxStreamData:
			if f.StreamID, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if f.MaxStreamsVal, n, err = readVarintShift(&payload); err != nil {
				return err
			}
		case t == frameMaxStreamsBidi || t == frameMaxStreamsUni:
			f.MaxStreamsUni = t == frameMaxStreamsUni
			if f.MaxStreamsVal, n, err = readVarintShift(&payload); err != nil {
				return err
			}
		case t == frameDataBlocked:
			if _, n, err = readVarintShift(&payload); err != nil { // ignored
				return err
			}
		case t == frameStreamDataBlo:
			if _, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if _, n, err = readVarintShift(&payload); err != nil {
				return err
			}
		case t == frameStreamsBlocked || t == frameStreamsBlocked|0x01:
			if _, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if _, n, err = readVarintShift(&payload); err != nil {
				return err
			}
		case t == frameNewConnectionI:
			if f.Seq, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if f.RetirePriorTo, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if len(payload) < 1 {
				return errors.New("quic: truncated NEW_CONNECTION_ID")
			}
			l := int(payload[0])
			payload = payload[1:]
			if l < 1 || l > 20 || len(payload) < l+16 {
				return errors.New("quic: malformed NEW_CONNECTION_ID")
			}
			f.CID = payload[:l]
			copy(f.ResetToken[:], payload[l:l+16])
			payload = payload[l+16:]
		case t == frameRetireConnID:
			if _, n, err = readVarintShift(&payload); err != nil {
				return err
			}
		case t == framePathChallenge:
			if len(payload) < 9 {
				return errors.New("quic: truncated PATH_CHALLENGE")
			}
			copy(f.Challenge[:], payload[1:9])
			payload = payload[9:]
		case t == framePathResponse:
			if len(payload) < 9 {
				return errors.New("quic: truncated PATH_RESPONSE")
			}
			copy(f.Challenge[:], payload[1:9])
			payload = payload[9:]
		case t == frameCloseConn || t == frameCloseApp:
			f.AppError = t == frameCloseApp
			if f.ErrCode, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if !f.AppError {
				if f.FrameType, n, err = readVarintShift(&payload); err != nil {
					return err
				}
			}
			var l uint64
			if l, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if uint64(len(payload)) < l {
				return errors.New("quic: truncated CONNECTION_CLOSE")
			}
			f.Reason = payload[:l]
			payload = payload[l:]
		case t == frameHandshakeDone:
			payload = payload[1:]
		case t == frameNewToken:
			var l uint64
			if l, n, err = readVarintShift(&payload); err != nil {
				return err
			}
			if uint64(len(payload)) < l {
				return errors.New("quic: truncated NEW_TOKEN")
			}
			payload = payload[l:]
		case t == frameDatagram || t == frameDatagram|0x01:
			var l uint64
			if t == frameDatagram|0x01 {
				if l, n, err = readVarintShift(&payload); err != nil {
					return err
				}
				if uint64(len(payload)) < l {
					return errors.New("quic: truncated DATAGRAM")
				}
			} else {
				l = uint64(len(payload))
			}
			f.Datagram = payload[:l]
			payload = payload[l:]
		default:
			return fmt.Errorf("quic: unknown frame type 0x%02x", t)
		}
		fn(f)
	}
	return nil
}

// readVarintShift decodes a varint from *b and advances it.
func readVarintShift(b *[]byte) (uint64, int, error) {
	v, n, err := ReadVarint(*b)
	if err != nil {
		return 0, 0, err
	}
	*b = (*b)[n:]
	return v, n, nil
}
