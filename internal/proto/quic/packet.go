package quic

import (
        "crypto/aes"
        "crypto/cipher"
        "crypto/sha256"
        "crypto/sha512"
        "encoding/binary"
        "errors"
        "fmt"
        "hash"

        "github.com/holonet/holonet/internal/proto/crypto"
)

// QUIC packet headers, packet-number coding (RFC 9000 §17, App. A) and
// packet protection (RFC 9001 §5).
//
// Long header:  byte0 | version(4) | dcidLen | dcid | scidLen | scid
//               [token varint + token] (Initial) | length varint | pn | payload
// Short header: byte0 | dcid | pn | payload

const (
        VersionQuic1 = 0x00000001

        pktTypeInitial   = 0x00
        pktType0RTT      = 0x01
        pktTypeHandshake = 0x02
        pktTypeRetry     = 0x03
)

// Cipher suites (IANA / RFC 8446 Appendix B.4).
const (
        SuiteAES128GCM  uint16 = 0x1301
        SuiteAES256GCM  uint16 = 0x1302
        SuiteChaCha20   uint16 = 0x1303
        SuiteInitial    uint16 = 0 // Initial packets always use AES-128-GCM/SHA-256
)

// protectionKeys holds the RFC 9001 §5.1 packet protection material for one
// encryption level and direction.
type protectionKeys struct {
        aead     cipher.AEAD
        iv       []byte // 12 bytes
        hp       []byte // header protection key
        hpAES    cipher.Block
        isChaCha bool
        suite    uint16
}

var errPacketTooShort = errors.New("quic: packet too short")
var errBadHeader = errors.New("quic: malformed packet header")

func suiteHash(suite uint16) func() hash.Hash {
        if suite == SuiteAES256GCM {
                return sha512.New384
        }
        return sha256.New
}

func suiteKeyLen(suite uint16) int {
        if suite == SuiteAES128GCM || suite == SuiteInitial {
                return 16
        }
        return 32
}

// newProtectionKeys derives key/iv/hp per RFC 9001 §5.1 and builds the AEAD.
func newProtectionKeys(secret []byte, suite uint16) (*protectionKeys, error) {
        h := suiteHash(suite)
        klen := suiteKeyLen(suite)
        key := crypto.TLS13ExpandLabel(h, secret, "quic key", nil, klen)
        iv := crypto.TLS13ExpandLabel(h, secret, "quic iv", nil, 12)
        hp := crypto.TLS13ExpandLabel(h, secret, "quic hp", nil, klen)
        pk := &protectionKeys{iv: iv, hp: hp, suite: suite}
        switch suite {
        case SuiteChaCha20:
                aead, err := crypto.NewChaCha20Poly1305(key)
                if err != nil {
                        return nil, err
                }
                pk.aead, pk.isChaCha = aead, true
        default: // AES-GCM
                blk, err := aes.NewCipher(key)
                if err != nil {
                        return nil, err
                }
                gcm, err := cipher.NewGCM(blk)
                if err != nil {
                        return nil, err
                }
                pk.aead, pk.hpAES = gcm, blk
        }
        return pk, nil
}

// nonce forms the 96-bit AEAD nonce: static IV XOR the packet number encoded
// as a 32-bit big-endian integer in the low four bytes (RFC 9001 §5.3).
func (pk *protectionKeys) nonce(pn uint64) []byte {
        n := make([]byte, 12)
        copy(n, pk.iv)
        n[8] ^= byte(pn >> 24)
        n[9] ^= byte(pn >> 16)
        n[10] ^= byte(pn >> 8)
        n[11] ^= byte(pn)
        return n
}

// hpMask computes the 5-byte header protection mask from a 16-byte sample
// (RFC 9001 §5.4).
func (pk *protectionKeys) hpMask(sample []byte) [5]byte {
        if len(sample) != 16 {
                panic("quic: header protection sample must be 16 bytes")
        }
        var m [5]byte
        if pk.isChaCha {
                // ChaCha20 block with counter 0 and nonce = sample[4:16]; the mask is
                // the first 5 keystream bytes. crypto.ChaCha20XOR(key, 0, nonce, nil)
                // yields no bytes, so XOR an empty source through a manual block: we
                // obtain the block by XORing a zero-filled 5-byte region.
                ks := crypto.ChaCha20XOR(pk.hp, 0, sample[4:16], make([]byte, 5))
                copy(m[:], ks)
                return m
        }
        blk := make([]byte, 16)
        pk.hpAES.Encrypt(blk, sample)
        copy(m[:], blk)
        return m
}

// sealPacket appends hdr (which must already contain the raw pn bytes at
// pnOff), then the AEAD-protected payload, then header protection. The
// payload is padded with PADDING bytes when too short to supply a sample.
func (pk *protectionKeys) sealPacket(dst, hdr []byte, pnOff int, pn uint64, payload []byte) []byte {
        if len(payload) < 17 { // guarantee a 16-byte sample after the pn
                pad := 17 - len(payload)
                payload = append(append(make([]byte, 0, len(payload)+pad), payload...), make([]byte, pad)...)
        }
        out := pk.aead.Seal(dst, pk.nonce(pn), payload, hdr)
        sample := out[pnOff : pnOff+16]
        mask := pk.hpMask(sample)
        var m0 byte = 0x1f // short header
        if hdr[0]&0x80 != 0 {
                m0 = 0x0f // long header
        }
        pnLen := pnLenOf(out[0]) // read before masking (mask covers bits 0-1)
        out[0] ^= mask[0] & m0
        for i := 0; i < pnLen; i++ {
                out[pnOff+i] ^= mask[i+1]
        }
        return out
}

func pnLenOf(byte0 byte) int { return int(byte0&0x03) + 1 }

// openPacket unprotects the header, recovers the packet number and decrypts
// the payload in place. It returns the packet number and the plaintext
// frames. buf is modified (header unmasking) but the result does not alias
// beyond the caller's buffer.
func (pk *protectionKeys) openPacket(buf []byte, pnOff int, largestPn uint64) (uint64, []byte, error) {
        if len(buf) < pnOff+17 {
                return 0, nil, errPacketTooShort
        }
        sample := buf[pnOff : pnOff+16]
        mask := pk.hpMask(sample)
        var m0 byte = 0x1f
        if buf[0]&0x80 != 0 {
                m0 = 0x0f
        }
        buf[0] ^= mask[0] & m0
        pnLen := pnLenOf(buf[0])
        if len(buf) < pnOff+pnLen+16 {
                return 0, nil, errPacketTooShort
        }
        var truncated uint64
        for i := 0; i < pnLen; i++ {
                buf[pnOff+i] ^= mask[i+1]
                truncated = truncated<<8 | uint64(buf[pnOff+i])
        }
        pn := DecodePacketNumber(largestPn, truncated, pnLen*8)
        payload, err := pk.aead.Open(buf[:0], pk.nonce(pn), buf[pnOff+pnLen:], buf[:pnOff+pnLen])
        if err != nil {
                return 0, nil, fmt.Errorf("quic: payload decryption failed: %w", err)
        }
        return pn, payload, nil
}

// DecodePacketNumber recovers a full packet number from its truncated form,
// per RFC 9000 Appendix A.
func DecodePacketNumber(largest, truncated uint64, nbits int) uint64 {
        expected := largest + 1
        win := uint64(1) << uint(nbits)
        hwin := win / 2
        mask := win - 1
        pn := (expected &^ mask) | truncated
        if pn+hwin <= expected {
                return pn + win
        }
        if pn > expected+hwin && pn >= win {
                return pn - win
        }
        return pn
}

// PacketNumberLength selects the encoded pn size (RFC 9000 §A.2).
func PacketNumberLength(pn, largestAcked uint64) int {
        var d uint64 = 1
        if pn > largestAcked {
                d = pn - largestAcked
        }
        switch {
        case d <= 0x7f:
                return 1
        case d <= 0x7fff:
                return 2
        case d <= 0x7fffffff:
                return 4
        default:
                return 8
        }
}

// packetHeader is the plaintext part of a parsed packet.
type packetHeader struct {
        Long       bool
        Type       byte
        Version    uint32
        DCID       []byte
        SCID       []byte
        Token      []byte
        PNOff      int
        PayloadLen int // long headers only (pn + payload)
}

// parsePacketHeader parses the plaintext header. For short headers the length
// of the destination connection ID must be supplied (it is the local CID).
func parsePacketHeader(data []byte, shortDCIDLen int) (packetHeader, error) {
        if len(data) < 1 {
                return packetHeader{}, errPacketTooShort
        }
        b0 := data[0]
        if b0&0x80 == 0 { // short header
                off := 1 + shortDCIDLen
                if len(data) < off {
                        return packetHeader{}, errPacketTooShort
                }
                return packetHeader{Long: false, DCID: data[1:off], PNOff: off}, nil
        }
        if len(data) < 6 {
                return packetHeader{}, errPacketTooShort
        }
        version := binary.BigEndian.Uint32(data[1:5])
        if version == 0 {
                return packetHeader{}, errors.New("quic: version negotiation packet")
        }
        p := packetHeader{Long: true, Version: version}
        off := 5
        dl := int(data[off])
        off++
        if len(data) < off+dl+1 {
                return packetHeader{}, errPacketTooShort
        }
        p.DCID = data[off : off+dl]
        off += dl
        sl := int(data[off])
        off++
        if len(data) < off+sl {
                return packetHeader{}, errPacketTooShort
        }
        p.SCID = data[off : off+sl]
        off += sl
        if (b0>>4)&0x03 == pktTypeInitial {
                tl, n, err := ReadVarint(data[off:])
                if err != nil {
                        return packetHeader{}, err
                }
                off += n
                if len(data) < off+int(tl) {
                        return packetHeader{}, errPacketTooShort
                }
                p.Token = data[off : off+int(tl)]
                off += int(tl)
        }
        l, n, err := ReadVarint(data[off:])
        if err != nil {
                return packetHeader{}, err
        }
        off += n
        p.PayloadLen = int(l)
        p.PNOff = off
        p.Type = (b0 >> 4) & 0x03
        if len(data) < off+p.PayloadLen {
                return packetHeader{}, errPacketTooShort
        }
        return p, nil
}

// buildLongHeader assembles the plaintext header for a long header packet.
// Initial packets always use a two-byte Length field (RFC 9000 §17.2.2).
func buildLongHeader(typ byte, dcid, scid, token []byte, payloadLen, pnLen int) (hdr []byte, pnOff int) {
        b0 := byte(0xc0 | typ<<4 | (pnLen-1)&0x03)
        hdr = append(hdr, b0)
        hdr = binary.BigEndian.AppendUint32(hdr, VersionQuic1)
        hdr = append(hdr, byte(len(dcid)))
        hdr = append(hdr, dcid...)
        hdr = append(hdr, byte(len(scid)))
        hdr = append(hdr, scid...)
        if typ == pktTypeInitial {
                hdr = AppendVarint(hdr, uint64(len(token)))
                hdr = append(hdr, token...)
        }
        if typ == pktTypeInitial {
                // Two-byte length encoding.
                v := uint64(payloadLen + pnLen)
                if v > MaxVarint2 {
                        panic("quic: initial payload too large")
                }
                hdr = append(hdr, byte(v>>8)|0x40, byte(v))
        } else {
                hdr = AppendVarint(hdr, uint64(payloadLen+pnLen))
        }
        return hdr, len(hdr)
}

// buildShortHeader assembles the plaintext header for a 1-RTT packet.
func buildShortHeader(dcid []byte, pnLen int) (hdr []byte, pnOff int) {
        hdr = append(hdr, 0x40|byte(pnLen-1))
        hdr = append(hdr, dcid...)
        return hdr, len(hdr)
}

// appendPN appends the low n bits of pn, big endian.
func appendPN(b []byte, pn uint64, n int) []byte {
        for i := n - 1; i >= 0; i-- {
                b = append(b, byte(pn>>(8*uint(i))))
        }
        return b
}
