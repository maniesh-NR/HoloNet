// Package shadowsocks implements a from-scratch Shadowsocks client driver
// (SIP002 endpoints) with AEAD stream ciphers per the shadowsocks AEAD spec:
//
//	TCP (SIP003):   [salt][encrypted target][chunked relay]
//	UDP  (SIP004):  [salt][encrypted ATYP+addr+port+payload] per datagram
//
// Chunk framing: [2-byte BE length, AEAD-sealed][payload, AEAD-sealed], with a
// 12-byte little-endian incrementing nonce starting at zero; the nonce
// advances once per AEAD operation (length and payload each count).
// Subkeys are derived with HKDF-SHA1(masterKey, salt, "ss-subkey").
package shadowsocks

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/holonet/holonet/internal/proto"
	"github.com/holonet/holonet/internal/proto/crypto"
)

const (
	maxChunkPayload = 0x3FFF // maximum plaintext payload per TCP chunk
	subkeyInfo      = "ss-subkey"
)

// methodSpec describes one supported AEAD method.
type methodSpec struct {
	keyLen  int
	saltLen int
	newAEAD func(key []byte) (cipher.AEAD, error)
}

var methods = map[string]methodSpec{
	"aes-128-gcm":            {keyLen: 16, saltLen: 16, newAEAD: newAESGCM},
	"aes-256-gcm":            {keyLen: 32, saltLen: 32, newAEAD: newAESGCM},
	"chacha20-ietf-poly1305": {keyLen: 32, saltLen: 32, newAEAD: newChaCha},
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func newChaCha(key []byte) (cipher.AEAD, error) {
	return crypto.NewChaCha20Poly1305(key)
}

// Driver is a configured Shadowsocks client.
type Driver struct {
	base

	server   string
	method   methodSpec
	methodN  string
	master   []byte
	udp      bool
	plugin   string
	pluginOp string

	mu      sync.Mutex
	closers map[io.Closer]struct{}
	stopped bool
}

// base provides state/events plumbing shared by this package's driver.
type base struct {
	mu     sync.Mutex
	state  proto.State
	events chan proto.Event
}

func newBase() base {
	return base{state: proto.StateIdle, events: make(chan proto.Event, 32)}
}

func (b *base) State() proto.State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

func (b *base) Events() <-chan proto.Event { return b.events }

func (b *base) setState(s proto.State) {
	b.mu.Lock()
	b.state = s
	b.mu.Unlock()
	b.emit(proto.Event{Type: proto.EventState, Msg: s.String(), At: time.Now()})
}

func (b *base) emit(ev proto.Event) {
	select {
	case b.events <- ev:
	default:
	}
}

// New builds a Shadowsocks driver from profile params.
//
// Params: server, port, method, password, plugin, plugin_opts, udp(bool).
func New(p proto.Params) (proto.Driver, error) {
	server := strings.TrimSpace(p.String("server", ""))
	if server == "" {
		return nil, errors.New("holonet/shadowsocks: server is required")
	}
	port := p.Int("port", 0)
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("holonet/shadowsocks: invalid port %d", port)
	}
	methodN := strings.TrimSpace(strings.ToLower(p.String("method", "")))
	spec, ok := methods[methodN]
	if !ok || spec.keyLen == 0 {
		return nil, fmt.Errorf("holonet/shadowsocks: unsupported method %q (want aes-128-gcm, aes-256-gcm or chacha20-ietf-poly1305)", methodN)
	}
	password := p.String("password", "")
	if password == "" {
		return nil, errors.New("holonet/shadowsocks: password is required")
	}
	d := &Driver{
		base:     newBase(),
		server:   net.JoinHostPort(server, strconv.Itoa(port)),
		method:   spec,
		methodN:  methodN,
		master:   evpBytesToKey(password, spec.keyLen),
		udp:      p.Bool("udp", false),
		plugin:   strings.TrimSpace(p.String("plugin", "")),
		pluginOp: p.String("plugin_opts", ""),
		closers:  map[io.Closer]struct{}{},
	}
	return d, nil
}

func init() { proto.Register("shadowsocks", New) }

// Start validates the configuration; transports are dialed lazily per
// connection. SIP003 plugin launching is not implemented.
func (d *Driver) Start(ctx context.Context) error {
	if d.plugin != "" && !strings.EqualFold(d.plugin, "none") {
		return fmt.Errorf("holonet/shadowsocks: SIP003 plugin %q requires subprocess transport support (milestone)", d.plugin)
	}
	d.setState(proto.StateConnecting)
	if _, err := net.ResolveTCPAddr("tcp", d.server); err != nil {
		d.setState(proto.StateError)
		return fmt.Errorf("holonet/shadowsocks: bad server %q: %w", d.server, err)
	}
	d.setState(proto.StateConnected)
	return nil
}

// Stop closes transports created by this driver.
func (d *Driver) Stop() error {
	d.mu.Lock()
	d.stopped = true
	closers := make([]io.Closer, 0, len(d.closers))
	for c := range d.closers {
		closers = append(closers, c)
	}
	d.closers = map[io.Closer]struct{}{}
	d.mu.Unlock()
	var first error
	for _, c := range closers {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	d.setState(proto.StateClosed)
	return first
}

// Dialer returns the TCP dialer exiting at the server.
func (d *Driver) Dialer() proto.Dialer { return d }

// DialContext establishes one AEAD-encrypted stream to target.
func (d *Driver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("holonet/shadowsocks: unsupported network %q", network)
	}
	d.mu.Lock()
	stopped := d.stopped
	d.mu.Unlock()
	if stopped {
		return nil, errors.New("holonet/shadowsocks: driver stopped")
	}
	target, err := encodeTarget(addr)
	if err != nil {
		return nil, fmt.Errorf("holonet/shadowsocks: %w", err)
	}
	var nd net.Dialer
	raw, err := nd.DialContext(ctx, "tcp", d.server)
	if err != nil {
		return nil, fmt.Errorf("holonet/shadowsocks: dial %s: %w", d.server, err)
	}
	salt := make([]byte, d.method.saltLen)
	if _, err := rand.Read(salt); err != nil {
		raw.Close()
		return nil, err
	}
	if _, err := raw.Write(salt); err != nil {
		raw.Close()
		return nil, fmt.Errorf("holonet/shadowsocks: write salt: %w", err)
	}
	sub := hkdfSHA1(d.master, salt, []byte(subkeyInfo), d.method.keyLen)
	waead, err := d.method.newAEAD(sub)
	if err != nil {
		raw.Close()
		return nil, err
	}
	c := &ssConn{
		raw:     raw,
		master:  d.master,
		keyLen:  d.method.keyLen,
		newAEAD: d.method.newAEAD,
		waead:   waead,
		wnonce:  make([]byte, 12),
		header:  target,
	}
	c.track(d)
	d.setState(proto.StateConnected)
	return c, nil
}

// ListenPacket implements proto.UDPDialer (SIP004 UDP relay).
func (d *Driver) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	d.mu.Lock()
	stopped := d.stopped
	d.mu.Unlock()
	if stopped {
		return nil, errors.New("holonet/shadowsocks: driver stopped")
	}
	if !d.udp {
		return nil, errors.New("holonet/shadowsocks: udp is not enabled for this profile")
	}
	if _, err := encodeTarget(addr); err != nil {
		return nil, fmt.Errorf("holonet/shadowsocks: %w", err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("holonet/shadowsocks: listen local udp: %w", err)
	}
	srv, err := net.ResolveUDPAddr("udp", d.server)
	if err != nil {
		pc.Close()
		return nil, fmt.Errorf("holonet/shadowsocks: resolve %s: %w", d.server, err)
	}
	c := &udpConn{
		pc:       pc,
		server:   srv,
		master:   d.master,
		keyLen:   d.method.keyLen,
		saltLen:  d.method.saltLen,
		newAEAD:  d.method.newAEAD,
		defaultA: addr,
	}
	c.track(d)
	return c, nil
}

func (c *ssConn) track(d *Driver) {
	d.mu.Lock()
	d.closers[c] = struct{}{}
	d.mu.Unlock()
}

func (c *udpConn) track(d *Driver) {
	d.mu.Lock()
	d.closers[c] = struct{}{}
	d.mu.Unlock()
}
