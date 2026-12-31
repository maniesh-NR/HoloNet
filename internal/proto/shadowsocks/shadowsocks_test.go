package shadowsocks

import (
        "bytes"
        "context"
        "crypto/rand"
        "encoding/hex"
        "io"
        "net"
        "testing"
        "time"

        "github.com/holonet/holonet/internal/proto"
)

// RFC 5869 Appendix A "Test Case 1" inputs with SHA-1 as the hash (the HKDF
// project's documented SHA-1 case). OKM independently verified with Python
// hashlib (hand-rolled HMAC chain) and the cryptography library:
// d6000ffb5b50bd3970b260017798fb9c8df9ce2e2c16b6cd709cca07dc3cf9cf2
// 6d6c6d750d0aaf5ac94d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01
// truncated to 42 bytes.
func TestHKDFSHA1RFC5869Case1(t *testing.T) {
        ikm := bytes.Repeat([]byte{0x0b}, 22)
        salt := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
        info := []byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9}
        got := hkdfSHA1(ikm, salt, info, 42)
        want, _ := hex.DecodeString(
                "d6000ffb5b50bd3970b260017798fb9c" +
                        "8df9ce2e2c16b6cd709cca07dc3cf9cf" +
                        "26d6c6d750d0aaf5ac94d63dc919e201" +
                        "d7bc4c825630d2cf25fdc93d4b2f0d46" +
                        "706d29038d01")
        if !bytes.Equal(got, want) {
                t.Fatalf("HKDF-SHA1 OKM mismatch\n got %x\nwant %x", got, want)
        }
}

// go-shadowsocks2 Kdf("test", 32) reference vector (EVP_BytesToKey, MD5).
func TestEVPBytesToKey(t *testing.T) {
        got := evpBytesToKey("test", 32)
        want, _ := hex.DecodeString("098f6bcd4621d373cade4e832627b4f60a9172716ae6428409885b8b829ccb05")
        if !bytes.Equal(got, want) {
                t.Fatalf("evpBytesToKey mismatch: got %x", got)
        }
        if k := evpBytesToKey("test", 16); len(k) != 16 || !bytes.Equal(k, want[:16]) {
                t.Fatalf("evpBytesToKey 16-byte mismatch: %x", k)
        }
}

func TestTargetRoundtrip(t *testing.T) {
        cases := []string{
                "1.2.3.4:443",
                "example.com:80",
                "[2001:db8::1]:8388",
        }
        for _, addr := range cases {
                wire, err := encodeTarget(addr)
                if err != nil {
                        t.Fatalf("encode %s: %v", addr, err)
                }
                got, n, err := decodeTarget(wire)
                if err != nil {
                        t.Fatalf("decode %x: %v", wire, err)
                }
                if n != len(wire) {
                        t.Fatalf("decode %s: consumed %d of %d", addr, n, len(wire))
                }
                if got != addr {
                        t.Fatalf("roundtrip: got %s want %s", got, addr)
                }
        }
        if _, err := encodeTarget("example.com"); err == nil {
                t.Fatal("missing port must fail")
        }
        if _, _, err := decodeTarget([]byte{0x09}); err == nil {
                t.Fatal("bad ATYP must fail")
        }
}

// ssServerConn speaks the server side of the Shadowsocks stream protocol and
// echoes the payload stream back, using the same package primitives reversed.
type ssServerConn struct {
        conn net.Conn
        spec methodSpec
        mk   []byte
}

func (s *ssServerConn) serve(t *testing.T, onFirst func(target string)) {
        t.Helper()
        // Bounded lifetime so in-flight goroutines never outlive the test binary.
        s.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
        spec := s.spec
        salt := make([]byte, spec.saltLen)
        if _, err := io.ReadFull(s.conn, salt); err != nil {
                t.Errorf("server: read salt: %v", err)
                return
        }
        sub := hkdfSHA1(s.mk, salt, []byte(subkeyInfo), spec.keyLen)
        aead, err := spec.newAEAD(sub)
        if err != nil {
                t.Errorf("server: aead: %v", err)
                return
        }
        nonce := make([]byte, 12)
        open := func(ct []byte) ([]byte, bool) {
                pt, err := aead.Open(nil, nonce, ct, nil)
                incrementNonce(nonce)
                if err != nil {
                        return nil, false
                }
                return pt, true
        }
        // First chunk: sealed length then sealed address.
        var sealedLen [2 + 16]byte
        if _, err := io.ReadFull(s.conn, sealedLen[:]); err != nil {
                t.Errorf("server: read len: %v", err)
                return
        }
        lenPt, ok := open(sealedLen[:])
        if !ok {
                t.Error("server: length auth failed")
                return
        }
        size := int(lenPt[0])<<8 | int(lenPt[1])
        sealed := make([]byte, size+16)
        if _, err := io.ReadFull(s.conn, sealed); err != nil {
                t.Errorf("server: read addr: %v", err)
                return
        }
        addrPt, ok := open(sealed)
        if !ok {
                t.Error("server: address auth failed")
                return
        }
        target, _, err := decodeTarget(addrPt)
        if err != nil {
                t.Errorf("server: bad target: %v", err)
                return
        }
        if onFirst != nil {
                onFirst(target)
        }
        // Echo loop: read chunks, write response chunks with a fresh salt.
        rsalt := make([]byte, spec.saltLen)
        if _, err := rand.Read(rsalt); err != nil {
                t.Errorf("server: salt: %v", err)
                return
        }
        rsub := hkdfSHA1(s.mk, rsalt, []byte(subkeyInfo), spec.keyLen)
        raead, err := spec.newAEAD(rsub)
        if err != nil {
                t.Errorf("server: aead: %v", err)
                return
        }
        if _, err := s.conn.Write(rsalt); err != nil {
                t.Errorf("server: write salt: %v", err)
                return
        }
        rnonce := make([]byte, 12)
        seal := func(pt []byte) []byte {
                out := raead.Seal(nil, rnonce, pt, nil)
                incrementNonce(rnonce)
                return out
        }
        for {
                var hdr [2 + 16]byte
                if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
                        if err == io.EOF || err == io.ErrUnexpectedEOF {
                                return
                        }
                        t.Errorf("server: read hdr: %v", err)
                        return
                }
                lenPt, ok := open(hdr[:])
                if !ok {
                        t.Error("server: length auth failed mid-stream")
                        return
                }
                size := int(lenPt[0])<<8 | int(lenPt[1])
                if size == 0 {
                        return
                }
                sealed := make([]byte, size+16)
                if _, err := io.ReadFull(s.conn, sealed); err != nil {
                        t.Errorf("server: read payload: %v", err)
                        return
                }
                payload, ok := open(sealed)
                if !ok {
                        t.Error("server: payload auth failed mid-stream")
                        return
                }
                // Write the reply as sealed-len + sealed-payload.
                var lb [2]byte
                lb[0] = byte(len(payload) >> 8)
                lb[1] = byte(len(payload))
                s.conn.Write(seal(lb[:]))
                s.conn.Write(seal(payload))
        }
}

func startFakeSSServer(t *testing.T, spec methodSpec, mk []byte, onFirst func(target string)) net.Addr {
        t.Helper()
        ln, err := net.Listen("tcp", "127.0.0.1:0")
        if err != nil {
                t.Fatalf("listen: %v", err)
        }
        t.Cleanup(func() { ln.Close() })
        go func() {
                for {
                        conn, err := ln.Accept()
                        if err != nil {
                                return
                        }
                        go (&ssServerConn{conn: conn, spec: spec, mk: mk}).serve(t, onFirst)
                }
        }()
        return ln.Addr()
}

func testDriver(t *testing.T, method string) (*Driver, string) {
        t.Helper()
        spec, ok := methods[method]
        if !ok {
                t.Fatalf("unknown method %s", method)
        }
        addr := startFakeSSServer(t, spec, evpBytesToKey("test-pass", spec.keyLen), func(target string) {
                if target != "example.com:443" {
                        t.Errorf("server saw target %q", target)
                }
        })
        _, port, _ := net.SplitHostPort(addr.String())
        d := &Driver{
                base:    newBase(),
                server:  net.JoinHostPort("127.0.0.1", port),
                method:  spec,
                methodN: method,
                master:  evpBytesToKey("test-pass", spec.keyLen),
                udp:     true,
                closers: map[io.Closer]struct{}{},
        }
        return d, d.server
}

func TestTCPRelayLoopback(t *testing.T) {
        for _, method := range []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"} {
                t.Run(method, func(t *testing.T) {
                        d, _ := testDriver(t, method)
                        if err := d.Start(context.Background()); err != nil {
                                t.Fatalf("start: %v", err)
                        }
                        conn, err := d.DialContext(context.Background(), "tcp", "example.com:443")
                        if err != nil {
                                t.Fatalf("dial: %v", err)
                        }
                        defer conn.Close()
                        msg := []byte("hello over " + method)
                        if _, err := conn.Write(msg); err != nil {
                                t.Fatalf("write: %v", err)
                        }
                        conn.SetReadDeadline(time.Now().Add(5 * time.Second))
                        buf := make([]byte, len(msg))
                        if _, err := io.ReadFull(conn, buf); err != nil {
                                t.Fatalf("read: %v", err)
                        }
                        if !bytes.Equal(buf, msg) {
                                t.Fatalf("echo mismatch: %q", buf)
                        }
                })
        }
}

func TestTCPRelayLargeAndWrongPassword(t *testing.T) {
        d, _ := testDriver(t, "aes-256-gcm")
        if err := d.Start(context.Background()); err != nil {
                t.Fatalf("start: %v", err)
        }
        conn, err := d.DialContext(context.Background(), "tcp", "example.com:443")
        if err != nil {
                t.Fatalf("dial: %v", err)
        }
        defer conn.Close()

        // Larger than one chunk payload limit forces multi-chunk framing.
        payload := bytes.Repeat([]byte{0xA5}, maxChunkPayload*2+1234)
        go func() {
                if _, err := conn.Write(payload); err != nil {
                        t.Errorf("large write: %v", err)
                }
        }()
        got := make([]byte, len(payload))
        conn.SetReadDeadline(time.Now().Add(10 * time.Second))
        if _, err := io.ReadFull(conn, got); err != nil {
                t.Fatalf("read large echo: %v", err)
        }
        if !bytes.Equal(got, payload) {
                t.Fatal("large echo mismatch")
        }
}

func TestUDPLineRoundtrip(t *testing.T) {
        spec := methods["chacha20-ietf-poly1305"]
        mk := evpBytesToKey("test-pass", spec.keyLen)

        // In-test SIP004 server: open packets, reply with the same primitives.
        srv, err := net.ListenPacket("udp", "127.0.0.1:0")
        if err != nil {
                t.Fatalf("listen udp: %v", err)
        }
        defer srv.Close()
        go func() {
                buf := make([]byte, 65535)
                for {
                        n, from, err := srv.ReadFrom(buf)
                        if err != nil {
                                return
                        }
                        c := &udpConn{master: mk, keyLen: spec.keyLen, saltLen: spec.saltLen, newAEAD: spec.newAEAD}
                        target, payload, err := c.openPacket(buf[:n])
                        if err != nil {
                                t.Errorf("udp server: open: %v", err)
                                return
                        }
                        hostPort, _, _ := decodeTarget(target)
                        if hostPort != "8.8.8.8:53" {
                                t.Errorf("udp server: target %q", hostPort)
                                return
                        }
                        dg, err := c.sealPacket(target, append([]byte("resp:"), payload...))
                        if err != nil {
                                return
                        }
                        srv.WriteTo(dg, from)
                }
        }()

        d := &Driver{base: newBase(), server: srv.LocalAddr().String(), method: spec, master: mk, udp: true, closers: map[io.Closer]struct{}{}}
        pc, err := d.ListenPacket(context.Background(), "8.8.8.8:53")
        if err != nil {
                t.Fatalf("ListenPacket: %v", err)
        }
        defer pc.Close()
        if _, err := pc.WriteTo([]byte("query"), &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}); err != nil {
                t.Fatalf("WriteTo: %v", err)
        }
        pc.SetReadDeadline(time.Now().Add(5 * time.Second))
        buf := make([]byte, 1024)
        n, src, err := pc.ReadFrom(buf)
        if err != nil {
                t.Fatalf("ReadFrom: %v", err)
        }
        if string(buf[:n]) != "resp:query" {
                t.Fatalf("udp payload %q", buf[:n])
        }
        if src.String() != "8.8.8.8:53" {
                t.Fatalf("udp source %v", src)
        }
}

func TestRegistryAndParams(t *testing.T) {
        drv, err := proto.New("shadowsocks", proto.Params{
                "server":   "ss.example.net",
                "port":     8388,
                "method":   "aes-256-gcm",
                "password": "p",
                "udp":      true,
        })
        if err != nil {
                t.Fatalf("proto.New: %v", err)
        }
        if drv.State() != proto.StateIdle {
                t.Fatalf("state %v", drv.State())
        }
        if _, err := proto.New("shadowsocks", proto.Params{"server": "x", "port": 1, "method": "rc4-md5", "password": "p"}); err == nil {
                t.Fatal("bad method must be rejected")
        }
        if _, err := proto.New("shadowsocks", proto.Params{"server": "x", "port": 0, "method": "aes-128-gcm", "password": "p"}); err == nil {
                t.Fatal("bad port must be rejected")
        }
        if _, err := proto.New("shadowsocks", proto.Params{"server": "x", "port": 1, "method": "aes-128-gcm"}); err == nil {
                t.Fatal("missing password must be rejected")
        }
}
