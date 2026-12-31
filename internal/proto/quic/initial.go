package quic

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/holonet/holonet/internal/proto/crypto"
)

// Initial packet protection (RFC 9001 §5.2) and QUIC transport parameters
// (RFC 9000 §18).

// quicInitialSalt is the static salt from RFC 9001 §5.2.
var quicInitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6,
	0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// initialSecrets derives the client and server initial secrets from the
// original destination connection ID.
func initialSecrets(dcid []byte) (clientSecret, serverSecret []byte) {
	ikm := append([]byte(nil), dcid...)
	initialSecret := crypto.HKDFSHA256(ikm, quicInitialSalt, nil, 32)
	clientSecret = crypto.TLS13ExpandLabel(sha256.New, initialSecret, "client in", nil, 32)
	serverSecret = crypto.TLS13ExpandLabel(sha256.New, initialSecret, "server in", nil, 32)
	return clientSecret, serverSecret
}

// initialKeys builds the Initial packet protection keys for one direction.
func initialKeys(secret []byte) (*protectionKeys, error) {
	return newProtectionKeys(secret, SuiteInitial)
}

// Transport parameter IDs (RFC 9000 §18.2, RFC 9221 §6).
const (
	tpOriginalDestinationConnectionID = 0x00
	tpMaxIdleTimeout                  = 0x01
	tpStatelessResetToken             = 0x02
	tpMaxUDPPayloadSize               = 0x03
	tpInitialMaxData                  = 0x04
	tpInitialMaxStreamDataBidiLocal   = 0x05
	tpInitialMaxStreamDataBidiRemote  = 0x06
	tpInitialMaxStreamDataUni         = 0x07
	tpInitialMaxStreamsBidi           = 0x08
	tpInitialMaxStreamsUni            = 0x09
	tpAckDelayExponent                = 0x0a
	tpMaxAckDelay                     = 0x0b
	tpActiveConnectionIDLimit         = 0x0e
	tpInitialSourceConnectionID       = 0x0f
	tpMaxDatagramFrameSize            = 0x11 // RFC 9221
)

// TransportParams mirrors the parameters HoloNet uses.
type TransportParams struct {
	MaxIdleTimeoutMillis        uint64
	InitialMaxData              uint64
	InitialMaxStreamDataBidiLoc uint64
	InitialMaxStreamDataBidiRem uint64
	InitialMaxStreamDataUni     uint64
	InitialMaxStreamsBidi       uint64
	InitialMaxStreamsUni        uint64
	MaxDatagramFrameSize        uint64 // 0 = peer did not advertise datagram support
	InitialSourceConnectionID   []byte
	StatelessResetToken         [16]byte
	HasStatelessResetToken      bool
}

// EncodeClientTransportParams produces the client's transport parameter
// block: generous fixed flow-control windows, 30s idle timeout, and QUIC
// datagram support (RFC 9221).
func EncodeClientTransportParams() []byte {
	var b []byte
	put := func(id uint64, v uint64) {
		b = AppendVarint(b, id)
		b = AppendVarint(b, uint64(VarintLen(v)))
		b = AppendVarint(b, v)
	}
	put(tpMaxIdleTimeout, 30000)
	put(tpMaxUDPPayloadSize, 65527)
	put(tpInitialMaxData, 16<<20)
	put(tpInitialMaxStreamDataBidiLocal, 8<<20)
	put(tpInitialMaxStreamDataBidiRemote, 8<<20)
	put(tpInitialMaxStreamDataUni, 8<<20)
	put(tpInitialMaxStreamsBidi, 100)
	put(tpInitialMaxStreamsUni, 100)
	put(tpAckDelayExponent, 3)
	put(tpActiveConnectionIDLimit, 8)
	put(tpMaxDatagramFrameSize, 65535)
	return b
}

// ParseTransportParams decodes a varint TLV parameter block.
func ParseTransportParams(b []byte) (*TransportParams, error) {
	tp := &TransportParams{}
	for len(b) > 0 {
		id, n, err := ReadVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		l, n, err := ReadVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		if uint64(len(b)) < l {
			return nil, errors.New("quic: truncated transport parameters")
		}
		v, _, err := ReadVarint(b[:l])
		if err != nil {
			return nil, err
		}
		val := b[:l]
		b = b[l:]
		switch id {
		case tpMaxIdleTimeout:
			tp.MaxIdleTimeoutMillis = v
		case tpInitialMaxData:
			tp.InitialMaxData = v
		case tpInitialMaxStreamDataBidiLocal:
			tp.InitialMaxStreamDataBidiLoc = v
		case tpInitialMaxStreamDataBidiRemote:
			tp.InitialMaxStreamDataBidiRem = v
		case tpInitialMaxStreamDataUni:
			tp.InitialMaxStreamDataUni = v
		case tpInitialMaxStreamsBidi:
			tp.InitialMaxStreamsBidi = v
		case tpInitialMaxStreamsUni:
			tp.InitialMaxStreamsUni = v
		case tpMaxDatagramFrameSize:
			tp.MaxDatagramFrameSize = v
		case tpInitialSourceConnectionID:
			tp.InitialSourceConnectionID = append([]byte(nil), val...)
		case tpStatelessResetToken:
			if len(val) != 16 {
				return nil, errors.New("quic: bad stateless reset token length")
			}
			copy(tp.StatelessResetToken[:], val)
			tp.HasStatelessResetToken = true
		}
	}
	return tp, nil
}

func (tp *TransportParams) String() string {
	return fmt.Sprintf("maxData=%d streams=%d/%d datagram=%d",
		tp.InitialMaxData, tp.InitialMaxStreamsBidi, tp.InitialMaxStreamsUni,
		tp.MaxDatagramFrameSize)
}
