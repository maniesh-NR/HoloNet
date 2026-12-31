// Package config — wireguard_ini.go parses wg-quick/amneziawg-style
// WireGuard configuration files (INI: [Interface] / [Peer] sections) into
// wireguard/amneziawg §6 profiles.
package config

import (
	"fmt"
	"strings"
)

// ImportWireGuardINI imports a WireGuard configuration file (the format
// accepted by wg-quick). AmneziaWG obfuscation parameters (Jc, Jmin, Jmax,
// S1-S4, H1-H4, I1-I5) produce an amneziawg-tagged profile.
func ImportWireGuardINI(data string) ([]Profile, error) {
	iface := map[string]string{}
	var peers []map[string]string
	cur := iface

	lines := strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			end := strings.Index(line, "]")
			if end < 0 {
				return nil, imErrf("wg-ini: bad section header %q", line)
			}
			switch strings.ToUpper(strings.TrimSpace(line[1:end])) {
			case "INTERFACE":
				cur = iface
			case "PEER":
				cur = map[string]string{}
				peers = append(peers, cur)
			default:
				return nil, imErrf("wg-ini: unknown section [%s]", line[1:end])
			}
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			return nil, imErrf("wg-ini: expected Key = Value, got %q", line)
		}
		key := strings.ToUpper(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		// wg-quick itself does not support inline comments, but strip a
		// trailing " # ..." defensively (base64 keys never contain " #").
		if i := strings.Index(val, " #"); i >= 0 {
			val = strings.TrimSpace(val[:i])
		}
		cur[key] = val
	}

	priv := iface["PRIVATEKEY"]
	if priv == "" {
		return nil, imErrf("wg-ini: [Interface] PrivateKey is required")
	}

	params := map[string]any{
		"private_key": priv,
	}
	if a := csvList(iface["ADDRESS"]); a != nil {
		params["addresses"] = a
	}
	if d := csvList(iface["DNS"]); d != nil {
		params["dns"] = d
	}
	if n := iniInt(iface["MTU"]); n > 0 {
		params["mtu"] = n
	}
	if n := iniInt(iface["LISTENPORT"]); n > 0 {
		params["listen_port"] = n
	}

	wgPeers := []any{}
	for _, pm := range peers {
		peer := map[string]any{
			"public_key": pm["PUBLICKEY"],
			"endpoint":   pm["ENDPOINT"],
		}
		if psk := pm["PRESHAREDKEY"]; psk != "" {
			peer["preshared_key"] = psk
		}
		if aips := csvList(pm["ALLOWEDIPS"]); aips != nil {
			peer["allowed_ips"] = aips
		}
		if ka := iniInt(pm["PERSISTENTKEEPALIVE"]); ka > 0 {
			peer["keepalive_s"] = ka
		}
		if r := iniReserved(pm["RESERVED"]); r != nil {
			peer["reserved"] = r
		}
		wgPeers = append(wgPeers, peer)
	}
	if len(wgPeers) == 0 {
		return nil, imErrf("wg-ini: no [Peer] sections")
	}
	params["peers"] = wgPeers

	// AmneziaWG obfuscation parameters (appear under [Interface]).
	driver := "wireguard"
	amneziaKeys := []struct{ ini, key string }{
		{"JC", "jc"}, {"JMIN", "jmin"}, {"JMAX", "jmax"},
		{"S1", "s1"}, {"S2", "s2"}, {"S3", "s3"}, {"S4", "s4"},
		{"H1", "h1"}, {"H2", "h2"}, {"H3", "h3"}, {"H4", "h4"},
		{"I1", "i1"}, {"I2", "i2"}, {"I3", "i3"}, {"I4", "i4"}, {"I5", "i5"},
	}
	for _, k := range amneziaKeys {
		if v := iniInt(iface[k.ini]); v != 0 {
			params[k.key] = v
			driver = "amneziawg"
		}
	}

	name := "WireGuard"
	if ep := firstPeerEndpoint(wgPeers); ep != "" {
		name = "WireGuard " + ep
	} else if a := csvList(iface["ADDRESS"]); len(a) > 0 {
		name = "WireGuard " + a[0]
	}
	if driver == "amneziawg" {
		name = "AmneziaWG " + strings.TrimPrefix(name, "WireGuard ")
	}
	p := Profile{
		ID:     NewID(),
		Name:   name,
		Source: "import:wireguard",
		Driver: driver,
		Params: params,
		Meta:   map[string]string{"kind": "wireguard-ini"},
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("config: wg-ini: %v", err)
	}
	return []Profile{p}, nil
}

func firstPeerEndpoint(peers []any) string {
	for _, raw := range peers {
		if pm, ok := raw.(map[string]any); ok {
			if ep, _ := pm["endpoint"].(string); ep != "" {
				return ep
			}
		}
	}
	return ""
}

// csvList splits a comma/space separated INI value (Address, DNS,
// AllowedIPs).
func csvList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func iniInt(s string) int {
	s = strings.TrimSpace(s)
	neg := false
	if strings.HasPrefix(s, "-") {
		neg, s = true, s[1:]
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
		if n > 1<<31 {
			return 0
		}
	}
	if neg {
		return -n
	}
	return n
}

// iniReserved parses a Reserved = n,n,n value (Amnezia/WARP style).
func iniReserved(s string) []int {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, iniInt(p))
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
