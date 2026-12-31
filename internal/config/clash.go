// Package config — clash.go imports Clash/mihomo YAML proxy lists
// (documented at wiki.metacubex.one) into §6-registry profiles. Supported
// proxy types: ss, trojan, vmess, vless, hysteria2, tuic, wireguard —
// including reality-opts, ws-opts (path + headers.Host), grpc-opts and
// smux (ignored). clash://install-config?url=... links are fetched with
// the provided HTTP client and parsed as Clash YAML.
package config

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ImportClash imports Clash/mihomo YAML or a clash://install-config URL.
func ImportClash(data string, httpc *http.Client) ([]Profile, error) {
	return importClash(data, httpc, 0)
}

func importClash(data string, httpc *http.Client, depth int) ([]Profile, error) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return nil, imErrf("config: empty clash payload")
	}
	if depth > 1 {
		return nil, imErrf("config: clash:// redirect chain too deep")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "clash://") {
		remote, err := clashRemoteURL(trimmed)
		if err != nil {
			return nil, err
		}
		body, err := fetchRemote(remote, httpc)
		if err != nil {
			return nil, imErrf("config: clash-url fetch: %v", err)
		}
		ps, err := importClash(body, httpc, depth+1)
		for i := range ps {
			if ps[i].Meta == nil {
				ps[i].Meta = map[string]string{}
			}
			ps[i].Meta["remoteURL"] = remote
			ps[i].Meta["kind"] = "clash-url"
		}
		return ps, err
	}
	tree, err := ParseYAML([]byte(trimmed))
	if err != nil {
		return nil, imErrf("config: clash yaml: %v", err)
	}
	root := imMap(tree)
	if root == nil {
		return nil, imErrf("config: clash yaml: top level must be a mapping")
	}
	proxies, _ := root["proxies"].([]any)
	if len(proxies) == 0 {
		return nil, imErrf("config: clash yaml: no proxies: entries")
	}
	var out []Profile
	for i, raw := range proxies {
		m := imMap(raw)
		if m == nil {
			continue
		}
		p, err := clashProxyToProfile(m)
		if err != nil {
			return nil, imErrf("config: clash proxies[%d]: %v", i, err)
		}
		out = append(out, *p)
	}
	return out, nil
}

// clashRemoteURL extracts the http(s) url parameter of a
// clash://install-config?url=... link.
func clashRemoteURL(link string) (string, error) {
	u, err := url.Parse(link)
	if err != nil {
		return "", imErrf("clash: %v", err)
	}
	remote := u.Query().Get("url")
	if remote == "" {
		return "", imErrf("clash: %s has no url parameter", u.Host)
	}
	if !strings.HasPrefix(remote, "http://") && !strings.HasPrefix(remote, "https://") {
		return "", imErrf("clash: url parameter must be http(s), got %q", remote)
	}
	return remote, nil
}

func fetchRemote(remote string, httpc *http.Client) (string, error) {
	if httpc == nil {
		httpc = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequest(http.MethodGet, remote, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "clash.meta/v1.18")
	resp, err := httpc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s returned %s", remote, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// clashProxyToProfile maps one Clash proxy object to a §6 profile.
func clashProxyToProfile(m map[string]any) (*Profile, error) {
	name := imStr(m["name"])
	typ := strings.ToLower(imStr(m["type"]))
	server := imStr(m["server"])
	if server == "" {
		return nil, imErrf("proxy %q has no server", name)
	}
	port := imInt(m["port"])
	if port == 0 {
		return nil, imErrf("proxy %q has no port", name)
	}

	var params map[string]any
	switch typ {
	case "ss":
		params = map[string]any{
			"server":   server,
			"port":     port,
			"method":   imStr(m["cipher"]),
			"password": imStr(m["password"]),
			"udp":      imBool(defAny(m["udp"], true)),
		}
		if pl := imStr(m["plugin"]); pl != "" {
			params["plugin"] = pl
			if opts := imMap(m["plugin-opts"]); opts != nil {
				params["plugin_opts"] = opts
			}
		}
	case "vmess":
		params = map[string]any{
			"server":   server,
			"port":     port,
			"uuid":     imStr(m["uuid"]),
			"aid":      imInt(defAny(m["alterId"], 0)),
			"scy":      defStr(imStr(m["cipher"]), "auto"),
			"network":  defStr(imStr(m["network"]), "tcp"),
			"udp":      imBool(defAny(m["udp"], true)),
			"insecure": imBool(m["skip-cert-verify"]),
		}
		applyClashTransport(params, m)
		if imBool(m["tls"]) {
			params["tls"] = true
		}
		if s := imStr(m["servername"]); s != "" {
			params["sni"] = s
		}
		if a := imStrs(m["alpn"]); a != nil {
			params["alpn"] = a
		}
		if f := imStr(m["client-fingerprint"]); f != "" {
			params["fp"] = f
		}
	case "vless":
		security := "none"
		if imBool(m["tls"]) {
			security = "tls"
		}
		params = map[string]any{
			"server":   server,
			"port":     port,
			"uuid":     imStr(m["uuid"]),
			"network":  defStr(imStr(m["network"]), "tcp"),
			"security": security,
			"insecure": imBool(m["skip-cert-verify"]),
		}
		if f := imStr(m["flow"]); f != "" {
			params["flow"] = f
		}
		if ro := imMap(m["reality-opts"]); ro != nil {
			params["security"] = "reality"
			params["tls"] = true
			if pk := imStr(ro["public-key"]); pk != "" {
				params["pbk"] = pk
			}
			if sid := imStr(ro["short-id"]); sid != "" {
				params["sid"] = sid
			}
		}
		applyClashTransport(params, m)
		if s := imStr(m["servername"]); s != "" {
			params["sni"] = s
		}
		if a := imStrs(m["alpn"]); a != nil {
			params["alpn"] = a
		}
		if f := imStr(m["client-fingerprint"]); f != "" {
			params["fp"] = f
		}
	case "trojan":
		params = map[string]any{
			"server":   server,
			"port":     port,
			"password": imStr(m["password"]),
			"network":  defStr(imStr(m["network"]), "tcp"),
			"sni":      imStr(m["sni"]),
			"insecure": imBool(m["skip-cert-verify"]),
		}
		applyClashTransport(params, m)
		if a := imStrs(m["alpn"]); a != nil {
			params["alpn"] = a
		}
		if f := imStr(m["client-fingerprint"]); f != "" {
			params["fp"] = f
		}
	case "hysteria2":
		params = map[string]any{
			"server":    server,
			"port":      port,
			"auth":      defStr(imStr(m["password"]), imStr(m["auth"])),
			"obfs":      defStr(imStr(m["obfs"]), "none"),
			"sni":       imStr(m["sni"]),
			"insecure":  imBool(m["skip-cert-verify"]),
			"up_mbps":   imInt(m["up"]),
			"down_mbps": imInt(m["down"]),
		}
		if pw := imStr(m["obfs-password"]); pw != "" {
			params["obfs_password"] = pw
		}
		if ports := imStr(m["ports"]); ports != "" {
			params["ports"] = ports
		}
		if a := imStrs(m["alpn"]); a != nil {
			params["alpn"] = a
		}
		if pin := imStr(m["fingerprint"]); pin != "" { // certificate pin
			params["pin_sha256"] = pin
		}
	case "tuic":
		params = map[string]any{
			"server":             server,
			"port":               port,
			"uuid":               imStr(m["uuid"]),
			"password":           imStr(m["password"]),
			"congestion_control": defStr(imStr(m["congestion-controller"]), "bbr"),
			"udp_relay_mode":     defStr(imStr(m["udp-relay-mode"]), "native"),
			"sni":                imStr(m["sni"]),
			"insecure":           imBool(m["skip-cert-verify"]),
		}
		if a := imStrs(m["alpn"]); a != nil {
			params["alpn"] = a
		}
	case "wireguard":
		wg, err := clashWireGuard(name, m)
		if err != nil {
			return nil, err
		}
		params = wg
	default:
		return nil, imErrf("unsupported clash proxy type %q", typ)
	}

	driver := clashDriverTag(typ)
	p := &Profile{
		ID:     NewID(),
		Name:   defStr(name, driver+" "+server),
		Source: "import:clash",
		Driver: driver,
		Params: params,
		Meta:   map[string]string{"kind": "clash"},
	}
	return p, nil
}

func clashDriverTag(typ string) string {
	if typ == "ss" {
		return "shadowsocks"
	}
	return typ
}

// applyClashTransport maps ws-opts / grpc-opts onto registry keys.
func applyClashTransport(params, m map[string]any) {
	network := imStr(params["network"])
	switch network {
	case "ws":
		if wo := imMap(m["ws-opts"]); wo != nil {
			if p := imStr(wo["path"]); p != "" {
				params["path"] = p
			}
			host := imStr(wo["Host"])
			if hh := imMap(wo["headers"]); hh != nil {
				host = defStr(imStr(hh["Host"]), host)
			}
			if host != "" {
				params["host"] = host
			}
		}
	case "grpc":
		if gopts := imMap(m["grpc-opts"]); gopts != nil {
			if sn := imStr(gopts["grpc-service-name"]); sn != "" {
				params["serviceName"] = sn
			}
		}
	}
	// smux multiplexing is intentionally ignored (engine-level concern).
}

// clashWireGuard maps a mihomo wireguard proxy (single peer or peers[]).
func clashWireGuard(name string, m map[string]any) (map[string]any, error) {
	priv := imStr(m["private-key"])
	if priv == "" {
		return nil, imErrf("wireguard proxy %q has no private-key", name)
	}
	addresses := []string{}
	for _, k := range []string{"ip", "ipv6"} {
		if v := imStr(m[k]); v != "" {
			addresses = append(addresses, v)
		}
	}
	params := map[string]any{
		"private_key": priv,
		"addresses":   addresses,
	}
	if mtu := imInt(m["mtu"]); mtu > 0 {
		params["mtu"] = mtu
	}
	if dns := imStrs(m["dns"]); dns != nil {
		params["dns"] = dns
	}
	peers := []any{}
	if pl, ok := m["peers"].([]any); ok {
		for _, raw := range pl {
			pm := imMap(raw)
			if pm == nil {
				continue
			}
			peer := map[string]any{
				"public_key": imStr(pm["public-key"]),
				"endpoint": fmt.Sprintf("%s:%d",
					defStr(imStr(pm["server"]), imStr(m["server"])),
					defInt(imInt(pm["port"]), imInt(m["port"]))),
			}
			fillWGPeer(peer, pm)
			peers = append(peers, peer)
		}
	}
	if len(peers) == 0 {
		peer := map[string]any{
			"public_key": imStr(m["public-key"]),
			"endpoint":   fmt.Sprintf("%s:%d", imStr(m["server"]), imInt(m["port"])),
		}
		fillWGPeer(peer, m)
		peers = append(peers, peer)
	}
	params["peers"] = peers
	return params, nil
}

func fillWGPeer(peer, m map[string]any) {
	if psk := imStr(m["pre-shared-key"]); psk != "" {
		peer["preshared_key"] = psk
	}
	if aips := imStrs(m["allowed-ips"]); aips != nil {
		peer["allowed_ips"] = aips
	} else if aips := imStrs(m["allowed_ips"]); aips != nil {
		peer["allowed_ips"] = aips
	}
	if r := imInts(m["reserved"]); r != nil {
		peer["reserved"] = r
	}
	if ka := imInt(m["persistent-keepalive"]); ka > 0 {
		peer["keepalive_s"] = ka
	}
}

// imInts coerces a number list (YAML ints / JSON float64) to []int.
func imInts(v any) []int {
	switch t := v.(type) {
	case []any:
		out := make([]int, 0, len(t))
		for _, e := range t {
			out = append(out, imInt(e))
		}
		if len(out) > 0 {
			return out
		}
	case []float64:
		out := make([]int, 0, len(t))
		for _, e := range t {
			out = append(out, int(e))
		}
		if len(out) > 0 {
			return out
		}
	case string:
		parts := strings.Split(t, ",")
		out := make([]int, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, imInt(s))
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func defAny(v, def any) any {
	if v == nil {
		return def
	}
	return v
}

func defInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}
