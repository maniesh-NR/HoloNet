package config

import (
	"strings"
	"testing"
)

const wgINIPlain = `
# wg-quick style config
[Interface]
PrivateKey = +M2asSy5bNz9IdTEdODQeXKasdasdQKJsdGfSfxp2Gk=
Address = 10.2.0.2/32, fd42::2/128
DNS = 1.1.1.1, 8.8.8.8
MTU = 1420

[Peer]
PublicKey = qRmo6r9dOMGLuUImY7Xg9ptWQ0BfeEvsDc1jJfGLD0E=
PresharedKey = 9N1vG0FvCvS8nmggKrB4AwwhByqQIWZLCBiHDRZphEw=
Endpoint = 203.0.113.50:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`

const wgINIamnezia = `
[Interface]
PrivateKey = +M2asSy5bNz9IdTEdODQeXKasdasdQKJsdGfSfxp2Gk=
Address = 10.2.0.2/32
Jc = 4
Jmin = 40
Jmax = 70
S1 = 86
S2 = 24
H1 = 1234567
H2 = 2345678
H3 = 3456789
H4 = 4567890

[Peer]
PublicKey = qRmo6r9dOMGLuUImY7Xg9ptWQ0BfeEvsDc1jJfGLD0E=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
Reserved = 3, 14, 15
`

func TestImportWireGuardINIPlain(t *testing.T) {
	ps, err := ImportWireGuardINI(wgINIPlain)
	if err != nil {
		t.Fatalf("ImportWireGuardINI: %v", err)
	}
	p := ps[0]
	if p.Driver != "wireguard" || p.Source != "import:wireguard" {
		t.Fatalf("profile = %#v", p)
	}
	if p.Name != "WireGuard 203.0.113.50:51820" {
		t.Fatalf("name = %q", p.Name)
	}
	par := paramsOf(t, p)
	if par["private_key"] != "+M2asSy5bNz9IdTEdODQeXKasdasdQKJsdGfSfxp2Gk=" {
		t.Fatalf("private_key = %#v", par["private_key"])
	}
	if a, ok := par["addresses"].([]string); !ok || len(a) != 2 || a[1] != "fd42::2/128" {
		t.Fatalf("addresses = %#v", par["addresses"])
	}
	if d, ok := par["dns"].([]string); !ok || len(d) != 2 || d[0] != "1.1.1.1" {
		t.Fatalf("dns = %#v", par["dns"])
	}
	if par["mtu"] != 1420 {
		t.Fatalf("mtu = %#v", par["mtu"])
	}
	peer := par["peers"].([]any)[0].(map[string]any)
	if peer["endpoint"] != "203.0.113.50:51820" || peer["keepalive_s"] != 25 {
		t.Fatalf("peer = %#v", peer)
	}
	if aips, ok := peer["allowed_ips"].([]string); !ok || len(aips) != 2 {
		t.Fatalf("allowed_ips = %#v", peer["allowed_ips"])
	}
}

func TestImportWireGuardINIAmnezia(t *testing.T) {
	ps, err := ImportWireGuardINI(wgINIamnezia)
	if err != nil {
		t.Fatalf("ImportWireGuardINI amnezia: %v", err)
	}
	p := ps[0]
	if p.Driver != "amneziawg" {
		t.Fatalf("driver = %s, want amneziawg", p.Driver)
	}
	if !strings.Contains(p.Name, "AmneziaWG") {
		t.Fatalf("name = %q", p.Name)
	}
	par := paramsOf(t, p)
	for k, want := range map[string]int{
		"jc": 4, "jmin": 40, "jmax": 70, "s1": 86, "s2": 24,
		"h1": 1234567, "h4": 4567890,
	} {
		if par[k] != want {
			t.Fatalf("amnezia %s = %#v, want %d", k, par[k], want)
		}
	}
	peer := par["peers"].([]any)[0].(map[string]any)
	if r, ok := peer["reserved"].([]int); !ok || len(r) != 3 || r[1] != 14 {
		t.Fatalf("reserved = %#v", peer["reserved"])
	}
	if _, has := par["i1"]; has {
		t.Fatal("i1 must be absent when not configured")
	}
}

func TestImportWireGuardINIErrors(t *testing.T) {
	if _, err := ImportWireGuardINI("[Interface]\nAddress = 10.0.0.1/32\n"); err == nil {
		t.Fatal("want error for missing PrivateKey")
	}
	if _, err := ImportWireGuardINI("[Interface]\nPrivateKey = aaa\n"); err == nil {
		t.Fatal("want error for missing [Peer]")
	}
}
