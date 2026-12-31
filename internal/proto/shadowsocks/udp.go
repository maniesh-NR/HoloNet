package shadowsocks

import (
        "crypto/cipher"
        "crypto/rand"
        "errors"
        "fmt"
        "net"
        "time"
)

// udpConn implements net.PacketConn with SIP004 semantics: every datagram is
// independently salted, [salt || AEAD(ATYP+addr+port || payload)], with the
// AEAD keyed by the per-packet salt-derived subkey and a zero-starting
// little-endian counter nonce. Inbound datagrams are parsed the same way and
// ReadFrom reports the inner target address as the source.
type udpConn struct {
        pc       net.PacketConn
        server   *net.UDPAddr
        master   []byte
        keyLen   int
        saltLen  int
        newAEAD  func(key []byte) (cipher.AEAD, error)
        defaultA string
}

var _ net.PacketConn = (*udpConn)(nil)

// sealPacket builds one SIP004 datagram for target addr.
func (c *udpConn) sealPacket(target, payload []byte) ([]byte, error) {
        salt := make([]byte, c.saltLen)
        if _, err := rand.Read(salt); err != nil {
                return nil, err
        }
        sub := hkdfSHA1(c.master, salt, []byte(subkeyInfo), c.keyLen)
        aead, err := c.newAEAD(sub)
        if err != nil {
                return nil, err
        }
        chunk := make([]byte, 0, len(target)+len(payload))
        chunk = append(chunk, target...)
        chunk = append(chunk, payload...)
        nonce := make([]byte, 12) // zero-starting LE counter
        return aead.Seal(salt, nonce, chunk, nil), nil
}

// openPacket decrypts an inbound SIP004 datagram into target+payload.
func (c *udpConn) openPacket(datagram []byte) (target, payload []byte, err error) {
        if len(datagram) < c.saltLen+1+16 {
                return nil, nil, errors.New("datagram too short")
        }
        salt := datagram[:c.saltLen]
        ct := datagram[c.saltLen:]
        sub := hkdfSHA1(c.master, salt, []byte(subkeyInfo), c.keyLen)
        aead, err := c.newAEAD(sub)
        if err != nil {
                return nil, nil, err
        }
        nonce := make([]byte, 12)
        chunk, err := aead.Open(nil, nonce, ct, nil)
        if err != nil {
                return nil, nil, fmt.Errorf("open datagram: %w", err)
        }
        n, err := targetLen(chunk)
        if err != nil {
                return nil, nil, err
        }
        return chunk[:n], chunk[n:], nil
}

// targetLen validates the leading wire address and returns its length.
func targetLen(b []byte) (int, error) {
        _, n, err := decodeTarget(b)
        return n, err
}

func (c *udpConn) ReadFrom(p []byte) (int, net.Addr, error) {
        buf := make([]byte, 65535)
        for {
                n, _, err := c.pc.ReadFrom(buf)
                if err != nil {
                        return 0, nil, err
                }
                target, payload, err := c.openPacket(buf[:n])
                if err != nil {
                        continue // not for us; drop silently like the spec recommends
                }
                hostPort, _, err := decodeTarget(target)
                if err != nil {
                        continue
                }
                src, err := net.ResolveUDPAddr("udp", hostPort)
                if err != nil {
                        continue
                }
                m := copy(p, payload)
                return m, src, nil
        }
}

func (c *udpConn) WriteTo(p []byte, addr net.Addr) (int, error) {
        var target []byte
        if addr != nil && addr.String() != "" {
                ta, err := encodeTarget(addr.String())
                if err != nil {
                        return 0, err
                }
                target = ta
        } else {
                ta, err := encodeTarget(c.defaultA)
                if err != nil {
                        return 0, err
                }
                target = ta
        }
        dg, err := c.sealPacket(target, p)
        if err != nil {
                return 0, err
        }
        return c.pc.WriteTo(dg, c.server)
}

func (c *udpConn) Close() error                       { return c.pc.Close() }
func (c *udpConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *udpConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *udpConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *udpConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }
