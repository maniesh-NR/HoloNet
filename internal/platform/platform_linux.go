//go:build linux

package platform

import (
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// classifyKind infers the interface kind from its name (predictable names
// and classic names both covered). wwan*/usb* map to cellular.
func classifyKind(name string) Kind {
	l := strings.ToLower(name)
	switch {
	case l == "lo":
		return KindLoopback
	case strings.HasPrefix(l, "tun"), strings.HasPrefix(l, "tap"),
		strings.HasPrefix(l, "wg"), strings.HasPrefix(l, "zt"),
		strings.HasPrefix(l, "tailscale"), strings.HasPrefix(l, "pppd"):
		return KindVPN
	case strings.HasPrefix(l, "wl"), strings.HasPrefix(l, "wlan"):
		return KindWiFi
	case strings.HasPrefix(l, "ww"), strings.HasPrefix(l, "usb"), strings.HasPrefix(l, "ppp"):
		return KindCellular
	case strings.HasPrefix(l, "en"), strings.HasPrefix(l, "eth"), strings.HasPrefix(l, "eno"):
		return KindEthernet
	}
	return KindOther
}

func interfaces() ([]Iface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	gw := defaultGateways()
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
		it.Gateway = gw[it.Name]
		out = append(out, it)
	}
	return out, nil
}

// defaultGateways parses /proc/net/route default routes keyed by interface.
func defaultGateways() map[string]string {
	res := map[string]string{}
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return res
	}
	for i, line := range strings.Split(string(b), "\n") {
		if i == 0 || line == "" {
			continue
		}
		f := strings.Fields(line)
		// Iface Destination Gateway Flags RefCnt Use Metric Mask MTU ...
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		res[f[0]] = hexLEIP(f[2])
	}
	return res
}

// hexLEIP converts the little-endian hex IP found in /proc/net/route.
func hexLEIP(s string) string {
	if len(s) != 8 {
		return ""
	}
	var b [4]byte
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			return ""
		}
		b[i] = byte(v)
	}
	return net.IPv4(b[3], b[2], b[1], b[0]).String()
}

// newBoundDialer binds every outgoing socket to the interface using
// SO_BINDTODEVICE. Requires CAP_NET_RAW or root for interfaces not owned by
// the process; the bonding engine degrades gracefully when binding fails.
func newBoundDialer(iface string) (*net.Dialer, error) {
	if iface == "" {
		return &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}, nil
	}
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	d.Control = func(network, address string, c syscall.RawConn) error {
		var ctlErr error
		err := c.Control(func(fd uintptr) {
			ctlErr = syscall.BindToDevice(int(fd), iface)
		})
		if err != nil {
			return err
		}
		return ctlErr
	}
	return d, nil
}
