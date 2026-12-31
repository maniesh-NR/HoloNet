package shadowsocks

import (
	"bufio"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// encodeTarget converts "host:port" into the Shadowsocks/SOCKS wire address:
// ATYP (1: IPv4, 3: domain, 4: IPv6) + address + 2-byte BE port.
func encodeTarget(addr string) ([]byte, error) {
	host, portS, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("bad target %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portS)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("bad target port %q", portS)
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out := make([]byte, 0, 1+4+2)
			out = append(out, 0x01)
			out = append(out, v4...)
			return appendPort(out, port), nil
		}
		out := make([]byte, 0, 1+16+2)
		out = append(out, 0x04)
		out = append(out, ip.To16()...)
		return appendPort(out, port), nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("bad target host %q", host)
	}
	out := make([]byte, 0, 2+len(host)+2)
	out = append(out, 0x03, byte(len(host)))
	out = append(out, host...)
	return appendPort(out, port), nil
}

func appendPort(b []byte, port int) []byte {
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

// decodeTarget parses a wire address, returning "host:port" and the number of
// bytes consumed.
func decodeTarget(b []byte) (string, int, error) {
	if len(b) < 1 {
		return "", 0, errors.New("truncated target")
	}
	var host string
	var n int
	switch b[0] {
	case 0x01:
		if len(b) < 1+4+2 {
			return "", 0, errors.New("truncated IPv4 target")
		}
		host = net.IP(b[1:5]).String()
		n = 1 + 4 + 2
	case 0x04:
		if len(b) < 1+16+2 {
			return "", 0, errors.New("truncated IPv6 target")
		}
		host = net.IP(b[1:17]).String()
		n = 1 + 16 + 2
	case 0x03:
		l := int(b[1])
		if len(b) < 2+l+2 {
			return "", 0, errors.New("truncated domain target")
		}
		host = string(b[2 : 2+l])
		n = 2 + l + 2
	default:
		return "", 0, fmt.Errorf("unknown ATYP 0x%02x", b[0])
	}
	port := int(binary.BigEndian.Uint16(b[n-2 : n]))
	return net.JoinHostPort(host, strconv.Itoa(port)), n, nil
}

// ssConn is a net.Conn that AEAD-frames traffic per the Shadowsocks stream
// protocol. The first written chunk carries the target address; the receive
// side derives its own subkey from the server's salt.
type ssConn struct {
	raw net.Conn

	master  []byte
	keyLen  int
	newAEAD func(key []byte) (cipher.AEAD, error)

	wmu    sync.Mutex
	waead  cipher.AEAD
	wnonce []byte
	header []byte

	rmu    sync.Mutex
	rbuf   []byte
	rerr   error
	raead  cipher.AEAD
	rnonce []byte
	rdr    *bufio.Reader
}

var _ net.Conn = (*ssConn)(nil)

// initReceiveLocked reads the server salt and derives the receive subkey.
// Callers must hold c.rmu.
func (c *ssConn) initReceiveLocked() error {
	c.rdr = bufio.NewReader(c.raw)
	salt := make([]byte, c.keyLen)
	if _, err := io.ReadFull(c.rdr, salt); err != nil {
		return fmt.Errorf("read server salt: %w", err)
	}
	sub := hkdfSHA1(c.master, salt, []byte(subkeyInfo), c.keyLen)
	aead, err := c.newAEAD(sub)
	if err != nil {
		return err
	}
	c.raead = aead
	c.rnonce = make([]byte, 12)
	return nil
}

func (c *ssConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.raead == nil {
		if err := c.initReceiveLocked(); err != nil {
			c.rerr = err
			return 0, err
		}
	}
	for len(c.rbuf) == 0 {
		if c.rerr != nil {
			return 0, c.rerr
		}
		if err := c.readChunkLocked(); err != nil {
			c.rerr = err
			return 0, err
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *ssConn) readChunkLocked() error {
	var sealedLen [2 + 16]byte
	if _, err := io.ReadFull(c.rdr, sealedLen[:]); err != nil {
		return err
	}
	lenPt, err := c.raead.Open(nil, c.rnonce, sealedLen[:], nil)
	if err != nil {
		return fmt.Errorf("open chunk length: %w", err)
	}
	incrementNonce(c.rnonce)
	size := int(binary.BigEndian.Uint16(lenPt))
	if size == 0 {
		return io.EOF
	}
	if size > maxChunkPayload {
		return fmt.Errorf("chunk too large: %d", size)
	}
	sealed := make([]byte, size+16)
	if _, err := io.ReadFull(c.rdr, sealed); err != nil {
		return err
	}
	payload, err := c.raead.Open(nil, c.rnonce, sealed, nil)
	if err != nil {
		return fmt.Errorf("open chunk payload: %w", err)
	}
	incrementNonce(c.rnonce)
	c.rbuf = payload
	return nil
}

func (c *ssConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	firstRoom := maxChunkPayload - len(c.header)
	if firstRoom <= 0 {
		return 0, errors.New("target address too long")
	}
	written := 0
	for written < len(p) {
		part := p[written:]
		room := maxChunkPayload
		if written == 0 {
			room = firstRoom
		}
		if len(part) > room {
			part = part[:room]
		}
		added := len(part)
		if written == 0 {
			chunk := make([]byte, 0, len(c.header)+len(part))
			chunk = append(chunk, c.header...)
			chunk = append(chunk, part...)
			part = chunk
			added -= len(c.header)
		}
		if err := c.writeChunkLocked(part); err != nil {
			return written, err
		}
		written += added
	}
	return written, nil
}

func (c *ssConn) writeChunkLocked(payload []byte) error {
	if len(payload) > maxChunkPayload {
		return errors.New("chunk payload too large")
	}
	sealedLen := make([]byte, 0, 2+16)
	sealedLen = c.waead.Seal(sealedLen, c.wnonce, encodeChunkLen(len(payload)), nil)
	if _, err := c.raw.Write(sealedLen); err != nil {
		return err
	}
	incrementNonce(c.wnonce)
	sealed := make([]byte, 0, len(payload)+16)
	sealed = c.waead.Seal(sealed, c.wnonce, payload, nil)
	if _, err := c.raw.Write(sealed); err != nil {
		return err
	}
	incrementNonce(c.wnonce)
	return nil
}

func encodeChunkLen(n int) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], uint16(n))
	return b[:]
}

func (c *ssConn) Close() error         { return c.raw.Close() }
func (c *ssConn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *ssConn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }
func (c *ssConn) SetDeadline(t time.Time) error {
	return c.raw.SetDeadline(t)
}
func (c *ssConn) SetReadDeadline(t time.Time) error {
	return c.raw.SetReadDeadline(t)
}
func (c *ssConn) SetWriteDeadline(t time.Time) error {
	return c.raw.SetWriteDeadline(t)
}

// incrementNonce advances a little-endian counter in place.
func incrementNonce(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
}

// newAEADForKey builds the AEAD for a subkey, matching the master method.
func newAEADForKey(key []byte) (cipher.AEAD, error) {
	switch len(key) {
	case 16:
		return newAESGCM(key)
	case 32:
		return newChaCha(key)
	}
	return nil, errors.New("bad subkey length")
}
