// Package proto defines HoloNet's protocol driver contract. Every tunneling
// protocol (WireGuard, AmneziaWG, Shadowsocks, Trojan, VLESS, VMess,
// Hysteria2, TUIC, MASQUE, ...) is implemented as a Driver that, once
// started, exposes a Dialer with SOCKS-like semantics:
//
//	DialContext(ctx, network, "host:port") -> net.Conn exiting at the remote
//	endpoint.
//
// The engine never talks to a protocol directly; it looks drivers up in the
// registry (proto.New) using the Driver tag stored on a config.Profile. All
// protocol implementations are written from scratch against their public
// specifications — see docs/ARCHITECTURE.md for provenance and milestones.
package proto

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tag identifies a protocol driver (e.g. "wireguard", "hysteria2").
type Tag string

// State describes the driver lifecycle.
type State int32

const (
	StateIdle State = iota
	StateConnecting
	StateConnected
	StateClosed
	StateError
)

func (s State) String() string {
	switch s {
	case StateIdle:
		return "idle"
	case StateConnecting:
		return "connecting"
	case StateConnected:
		return "connected"
	case StateClosed:
		return "closed"
	case StateError:
		return "error"
	}
	return "unknown"
}

// EventType classifies driver events.
type EventType int32

const (
	EventLog EventType = iota
	EventState
	EventWarning
)

// Event is an asynchronous driver notification.
type Event struct {
	Type EventType `json:"type"`
	Msg  string    `json:"msg"`
	At   time.Time `json:"at"`
}

// Dialer produces connections whose traffic exits at the tunnel endpoint.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// UDPDialer is optionally implemented by drivers with UDP relay support.
type UDPDialer interface {
	// ListenPacket returns a PacketConn whose writes are relayed to addr
	// through the tunnel (full-cone behavior where the protocol allows it).
	ListenPacket(ctx context.Context, addr string) (net.PacketConn, error)
}

// Driver is a configured, running protocol instance.
type Driver interface {
	// Start establishes the underlying transport(s). It must return once
	// Dialer() is usable, or with an error. Drivers must honor ctx
	// cancellation and must be safe for concurrent use after Start returns.
	Start(ctx context.Context) error
	Stop() error
	Dialer() Dialer
	State() State
	Events() <-chan Event
}

// Params carries protocol-specific settings decoded from a config.Profile.
// Values typically originate from JSON, so numeric fields arrive as float64.
type Params map[string]any

// String returns the string value for key, or def.
func (p Params) String(key, def string) string {
	if v, ok := p[key].(string); ok && v != "" {
		return v
	}
	return def
}

// Int returns the integer value for key, or def.
func (p Params) Int(key string, def int) int {
	switch v := p[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

// Bool returns the boolean value for key, or def.
func (p Params) Bool(key string, def bool) bool {
	switch v := p[key].(type) {
	case bool:
		return v
	case string:
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return b
		}
	}
	return def
}

// Strings returns a string list for key. A single comma-separated string is
// accepted as a convenience.
func (p Params) Strings(key string) []string {
	switch v := p[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		if v == "" {
			return nil
		}
		parts := strings.Split(v, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts
	}
	return nil
}

// Sub returns a nested object as Params, or nil.
func (p Params) Sub(key string) Params {
	if v, ok := p[key].(map[string]any); ok {
		return Params(v)
	}
	return nil
}

// Subs returns a nested array of objects as []Params, or nil.
func (p Params) Subs(key string) []Params {
	switch v := p[key].(type) {
	case []any:
		out := make([]Params, 0, len(v))
		for _, e := range v {
			if m, ok := e.(map[string]any); ok {
				out = append(out, Params(m))
			}
		}
		return out
	case []map[string]any:
		out := make([]Params, 0, len(v))
		for _, m := range v {
			out = append(out, Params(m))
		}
		return out
	}
	return nil
}

// Factory builds a Driver from profile params.
type Factory func(p Params) (Driver, error)

var (
	regMu sync.Mutex
	reg   = map[Tag]Factory{}
)

// Register installs a driver factory under tag t. Call from package init().
func Register(t Tag, f Factory) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := reg[t]; dup {
		panic("proto: duplicate registration for " + t)
	}
	reg[t] = f
}

// ErrUnknownProtocol is returned by New for unregistered tags.
var ErrUnknownProtocol = errors.New("proto: unknown protocol")

// New builds a driver for tag t from params p.
func New(t Tag, p Params) (Driver, error) {
	regMu.Lock()
	f, ok := reg[t]
	regMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProtocol, t)
	}
	return f(p)
}

// Tags lists registered protocol tags, sorted.
func Tags() []Tag {
	regMu.Lock()
	defer regMu.Unlock()
	out := make([]Tag, 0, len(reg))
	for t := range reg {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
