// Package platform classifies network interfaces (Wi-Fi, cellular,
// ethernet, VPN, loopback) and provides interface-bound dialing for the
// multipath bonding engine (docs/BONDING.md).
//
// Linux is fully implemented. Windows (IP_UNICAST_IF) and macOS
// (IP_BOUND_IF) bindings are refinements owned by the platform milestone;
// the generic fallback still enumerates interfaces everywhere.
package platform

import (
	"errors"
	"net"
)

// Kind classifies an interface.
type Kind string

const (
	KindWiFi     Kind = "wifi"
	KindCellular Kind = "cellular"
	KindEthernet Kind = "ethernet"
	KindVPN      Kind = "vpn"
	KindLoopback Kind = "loopback"
	KindOther    Kind = "other"
)

// Iface is a network interface as seen by HoloNet.
type Iface struct {
	Name    string   `json:"name"`
	Index   int      `json:"index"`
	Kind    Kind     `json:"kind"`
	Up      bool     `json:"up"`
	Addrs   []string `json:"addrs,omitempty"`
	Gateway string   `json:"gateway,omitempty"`
}

// ErrBindUnsupported is returned when socket-level interface binding is not
// implemented for the running OS.
var ErrBindUnsupported = errors.New("platform: interface binding not supported on this OS")

// Interfaces lists interfaces classified by kind.
func Interfaces() ([]Iface, error) { return interfaces() }

// NewBoundDialer returns a dialer whose sockets are bound to iface so that
// traffic uses that specific physical path.
func NewBoundDialer(iface string) (*net.Dialer, error) { return newBoundDialer(iface) }
