//go:build !linux

package platform

import (
	"net"
	"strings"
	"time"
)

// classifyKind infers the interface kind from its name (generic heuristics).
func classifyKind(name string) Kind {
	l := strings.ToLower(name)
	switch {
	case l == "lo", strings.HasPrefix(l, "loopback"):
		return KindLoopback
	case strings.HasPrefix(l, "tun"), strings.HasPrefix(l, "tap"),
		strings.HasPrefix(l, "utun"), strings.HasPrefix(l, "wg"):
		return KindVPN
	case strings.HasPrefix(l, "wlan"), strings.HasPrefix(l, "wl"):
		return KindWiFi
	case strings.HasPrefix(l, "pdp_ip"), strings.HasPrefix(l, "rmnet"), strings.HasPrefix(l, "ccmni"):
		return KindCellular
	case strings.HasPrefix(l, "eth"), strings.HasPrefix(l, "en"):
		return KindEthernet
	}
	return KindOther
}

// interfaces uses the portable net.Interfaces API everywhere; richer
// per-OS classification (Windows IP Helper, macOS route sockets) is a
// platform milestone.
func interfaces() ([]Iface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Iface, 0, len(ifaces))
	for _, ifc := range ifaces {
		it := Iface{
			Name:  ifc.Name,
			Index: ifc.Index,
			Kind:  classifyKind(ifc.Name),
			Up:    ifc.Flags&net.FlagUp != 0,
		}
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				it.Addrs = append(it.Addrs, a.String())
			}
		}
		out = append(out, it)
	}
	return out, nil
}

// newBoundDialer returns ErrBindUnsupported until the per-OS milestone
// (Windows IP_UNICAST_IF, macOS IP_BOUND_IF) lands.
func newBoundDialer(iface string) (*net.Dialer, error) {
	if iface == "" {
		return &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}, nil
	}
	return nil, ErrBindUnsupported
}
