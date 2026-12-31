// Package config — links.go parses proxy share-link URIs into Profiles
// whose Params use the §6 driver parameter registry:
//
//	ss://        SIP002 (websafe-base64 userinfo or legacy whole-payload
//	             base64) plus SIP003 plugin query parameter
//	vmess://     base64-JSON {v,ps,add,port,id,aid,scy,net,type,host,path,
//	             tls,sni,alpn,fp} or the newer URI form
//	vless://     uuid@host:port?encryption=none&security=reality|tls&pbk&
//	             sid&spx&fp&flow&type=tcp|ws|grpc&path&host&serviceName&
//	             sni&alpn#name
//	trojan://    password@host:port?sni&type&path&host&alpn&allowInsecure#name
//	hysteria2:// / hy2://  auth@host:port?obfs=salamander&obfs-password&sni&
//	             insecure&pinSHA256&mport#name
//	tuic://      uuid:password@host:port?congestion_control&udp_relay_mode&
//	             alpn&sni&allow_insecure#name
//	wireguard:// best-effort (private key in userinfo or query)
//	warp://      Cloudflare WARP stub (register via the warp provider)
package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// shareLinkSchemes are the URI schemes recognized by ParseShareLinks.
var shareLinkSchemes = []string{
	"ss://", "vmess://", "vless://", "trojan://",
	"hysteria2://", "hy2://", "tuic://",
	"wireguard://", "warp://",
}

// ParseShareLinks parses a text containing one share-link URI per line
// (blank lines and #-comments are skipped). Unparseable lines are skipped
// and reported only when nothing at all could be parsed.
func ParseShareLinks(text string) ([]Profile, error) {
	var (
		out  []Profile
		errs []string
	)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		lower := strings.ToLower(line)
		recognized := false
		for _, sc := range shareLinkSchemes {
			if strings.HasPrefix(lower, sc) {
				recognized = true
				break
			}
		}
		if !recognized {
			continue
		}
		p, err := parseShareLink(line)
		if err != nil {
			head := line
			if len(head) > 24 {
				head = head[:24]
			}
			errs = append(errs, fmt.Sprintf("%s: %v", head, err))
			continue
		}
		out = append(out, *p)
	}
	if len(out) == 0 && len(errs) > 0 {
		return nil, imErrf("config: no share links parsed: %s", strings.Join(errs, "; "))
	}
	return out, nil
}

// parseShareLink dispatches on the URI scheme.
func parseShareLink(raw string) (*Profile, error) {
	i := strings.Index(raw, "://")
	if i < 0 {
		return nil, imErrf("not a URI")
	}
	scheme := strings.ToLower(raw[:i])
	switch scheme {
	case "ss":
		return parseSSLink(raw)
	case "vmess":
		return parseVmessLink(raw)
	case "vless":
		return parseVlessLink(raw)
	case "trojan":
		return parseTrojanLink(raw)
	case "hysteria2", "hy2":
		return parseHy2Link(raw)
	case "tuic":
		return parseTUICLink(raw)
	case "wireguard":
		return parseWireGuardLink(raw)
	case "warp":
		return parseWarpLink(raw)
	}
	return nil, imErrf("unsupported scheme %q", scheme)
}

// b64Flexible decodes std or websafe base64 with optional missing padding.
func b64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.NewReplacer("\n", "", "\r", "", " ", "").Replace(s)
	if s == "" {
		return nil, imErrf("empty base64 payload")
	}
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		var b []byte
		b, err = enc.DecodeString(s)
		if err == nil {
			return b, nil
		}
	}
	return nil, imErrf("bad base64: %v", err)
}

// linkFragment extracts and percent-decodes the #name part of a raw URI.
func linkFragment(raw string) string {
	i := strings.LastIndex(raw, "#")
	if i < 0 {
		return ""
	}
	frag := raw[i+1:]
	if j := strings.Index(frag, "?"); j >= 0 { // some clients append junk
		frag = frag[:j]
	}
	if f, err := url.PathUnescape(frag); err == nil {
		return f
	}
	return frag
}

// baseProfile initializes a share-link profile.
func baseProfile(name, driver string, params map[string]any) *Profile {
	if name == "" {
		name = driver + " " + imStr(params["server"])
	}
	return &Profile{
		ID:     NewID(),
		Name:   name,
		Source: "import:uri",
		Driver: driver,
		Params: params,
		Meta:   map[string]string{"kind": "share-link"},
	}
}

// ---------- ss:// ----------

func parseSSLink(raw string) (*Profile, error) {
	rest := strings.TrimPrefix(strings.TrimPrefix(raw, "ss://"), "SS://")
	if i := strings.LastIndex(rest, "#"); i >= 0 { // strip #name
		rest = rest[:i]
	}
	query := ""
	if i := strings.Index(rest, "?"); i >= 0 {
		query = rest[i+1:]
		rest = rest[:i]
	}
	var method, password, hostPort string
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		// SIP002: [base64(method:password)|method:password]@host:port
		userinfo, hostpart := rest[:at], rest[at+1:]
		mp := userinfo
		if !strings.Contains(userinfo, ":") {
			if dec, err := b64Flexible(userinfo); err == nil && strings.Contains(string(dec), ":") {
				mp = string(dec)
			}
		} else if dec, err := b64Flexible(userinfo); err == nil && strings.Contains(string(dec), ":") {
			// Some generators websafe-base64 the whole userinfo including ':'.
			mp = string(dec)
		}
		if u, err := url.PathUnescape(mp); err == nil {
			mp = u
		}
		parts := strings.SplitN(mp, ":", 2)
		if len(parts) != 2 {
			return nil, imErrf("ss: userinfo must be method:password")
		}
		method, password = parts[0], parts[1]
		hostPort = hostpart
	} else {
		// Legacy: ss://base64(method:password@host:port)
		dec, err := b64Flexible(rest)
		if err != nil {
			return nil, imErrf("ss: %v", err)
		}
		payload := string(dec)
		at := strings.LastIndex(payload, "@")
		if at < 0 {
			return nil, imErrf("ss: legacy payload lacks @host")
		}
		parts := strings.SplitN(payload[:at], ":", 2)
		if len(parts) != 2 {
			return nil, imErrf("ss: legacy payload must be method:password@host:port")
		}
		method, password, hostPort = parts[0], parts[1], payload[at+1:]
	}
	host, portStr, err := net.SplitHostPort(strings.SplitN(hostPort, "/", 2)[0])
	if err != nil {
		return nil, imErrf("ss: bad host:port %q", hostPort)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, imErrf("ss: bad port %q", portStr)
	}
	params := map[string]any{
		"server":   host,
		"port":     port,
		"method":   method,
		"password": password,
		"udp":      true,
	}
	if query != "" {
		q, err := url.ParseQuery(query)
		if err != nil {
			return nil, imErrf("ss: bad query: %v", err)
		}
		if pl := q.Get("plugin"); pl != "" {
			// SIP003: "name;k=v;k=v"
			toks := strings.Split(pl, ";")
			params["plugin"] = toks[0]
			if len(toks) > 1 {
				params["plugin_opts"] = strings.Join(toks[1:], ";")
			}
		}
	}
	return baseProfile(linkFragment(raw), "shadowsocks", params), nil
}

// ---------- vmess:// ----------

func parseVmessLink(raw string) (*Profile, error) {
	payload := strings.TrimPrefix(raw, "vmess://")
	if i := strings.LastIndex(payload, "#"); i >= 0 { // strip #name
		payload = payload[:i]
	}
	if dec, err := b64Flexible(payload); err == nil {
		var m map[string]any
		if json.Unmarshal(dec, &m) == nil && imStr(m["add"]) != "" {
			return vmessFromJSON(m), nil
		}
	}
	// URI form: vmess://uuid@host:port?...
	u, err := url.Parse(raw)
	if err != nil {
		return nil, imErrf("vmess: %v", err)
	}
	if u.User == nil || u.Hostname() == "" {
		return nil, imErrf("vmess: neither base64 JSON nor UUID URI form")
	}
	q := u.Query()
	params := map[string]any{
		"server":  u.Hostname(),
		"port":    portOr(u.Port(), 443),
		"uuid":    u.User.Username(),
		"aid":     0,
		"scy":     defStr(q.Get("encryption"), "auto"),
		"network": netType(q.Get("type")),
	}
	applyCommonQuery(params, q)
	applyTLSFromQuery(params, q)
	return baseProfile(linkFragment(raw), "vmess", params), nil
}

func vmessFromJSON(m map[string]any) *Profile {
	params := map[string]any{
		"server":  imStr(m["add"]),
		"port":    imInt(m["port"]),
		"uuid":    imStr(m["id"]),
		"aid":     imInt(m["aid"]),
		"scy":     defStr(imStr(m["scy"]), "auto"),
		"network": netType(imStr(m["net"])),
	}
	if h := imStr(m["host"]); h != "" {
		params["host"] = h
	}
	if p := imStr(m["path"]); p != "" {
		params["path"] = p
	}
	if imStr(m["tls"]) == "tls" {
		params["tls"] = true
	}
	if s := imStr(m["sni"]); s != "" {
		params["sni"] = s
	}
	if a := imStrs(m["alpn"]); a != nil {
		params["alpn"] = a
	}
	if f := imStr(m["fp"]); f != "" {
		params["fp"] = f
	}
	return baseProfile(imStr(m["ps"]), "vmess", params)
}

// ---------- vless:// ----------

func parseVlessLink(raw string) (*Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, imErrf("vless: %v", err)
	}
	if u.User == nil || u.Hostname() == "" {
		return nil, imErrf("vless: expected uuid@host:port")
	}
	q := u.Query()
	security := strings.ToLower(q.Get("security"))
	switch security {
	case "tls", "reality":
	case "none", "":
		security = "none"
	default:
		security = "tls"
	}
	params := map[string]any{
		"server":   u.Hostname(),
		"port":     portOr(u.Port(), 443),
		"uuid":     u.User.Username(),
		"network":  netType(q.Get("type")),
		"security": security,
		"insecure": imBool(q.Get("allowInsecure")) || imBool(q.Get("insecure")),
	}
	for _, k := range []string{"flow", "path", "host", "serviceName", "sni", "fp", "pbk", "sid", "spx"} {
		if v := q.Get(k); v != "" {
			params[k] = v
		}
	}
	if a := imStrs(q.Get("alpn")); a != nil {
		params["alpn"] = a
	}
	return baseProfile(linkFragment(raw), "vless", params), nil
}

// ---------- trojan:// ----------

func parseTrojanLink(raw string) (*Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, imErrf("trojan: %v", err)
	}
	if u.Hostname() == "" {
		return nil, imErrf("trojan: expected password@host:port")
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			password = password + ":" + pw
		}
	}
	q := u.Query()
	params := map[string]any{
		"server":   u.Hostname(),
		"port":     portOr(u.Port(), 443),
		"password": password,
		"network":  netType(q.Get("type")),
		"sni":      q.Get("sni"),
		"insecure": imBool(q.Get("allowInsecure")) || imBool(q.Get("insecure")),
	}
	for _, k := range []string{"path", "host", "serviceName", "fp"} {
		if v := q.Get(k); v != "" {
			params[k] = v
		}
	}
	if a := imStrs(q.Get("alpn")); a != nil {
		params["alpn"] = a
	}
	return baseProfile(linkFragment(raw), "trojan", params), nil
}

// ---------- hysteria2:// ----------

func parseHy2Link(raw string) (*Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, imErrf("hysteria2: %v", err)
	}
	if u.Hostname() == "" {
		return nil, imErrf("hysteria2: expected auth@host:port")
	}
	q := u.Query()
	auth := u.User.Username()
	if a := q.Get("auth"); a != "" && auth == "" {
		auth = a
	}
	params := map[string]any{
		"server":   u.Hostname(),
		"port":     portOr(u.Port(), 443),
		"auth":     auth,
		"obfs":     defStr(q.Get("obfs"), "none"),
		"insecure": imBool(q.Get("insecure")),
	}
	if pw := q.Get("obfs-password"); pw != "" {
		params["obfs_password"] = pw
	}
	if s := q.Get("sni"); s != "" {
		params["sni"] = s
	}
	if v := q.Get("pinSHA256"); v != "" {
		params["pin_sha256"] = v
	}
	if v := q.Get("mport"); v != "" {
		params["ports"] = v
	}
	if v := q.Get("up"); v != "" {
		params["up_mbps"] = imInt(v)
	}
	if v := q.Get("down"); v != "" {
		params["down_mbps"] = imInt(v)
	}
	if params["obfs"] != "salamander" {
		delete(params, "obfs_password")
	}
	return baseProfile(linkFragment(raw), "hysteria2", params), nil
}

// ---------- tuic:// ----------

func parseTUICLink(raw string) (*Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, imErrf("tuic: %v", err)
	}
	if u.User == nil || u.Hostname() == "" {
		return nil, imErrf("tuic: expected uuid:password@host:port")
	}
	q := u.Query()
	password := ""
	if pw, ok := u.User.Password(); ok {
		password = pw
	}
	params := map[string]any{
		"server":             u.Hostname(),
		"port":               portOr(u.Port(), 443),
		"uuid":               u.User.Username(),
		"password":           password,
		"congestion_control": defStr(q.Get("congestion_control"), "bbr"),
		"udp_relay_mode":     defStr(q.Get("udp_relay_mode"), "native"),
		"insecure":           imBool(q.Get("allow_insecure")) || imBool(q.Get("allowInsecure")),
	}
	if s := q.Get("sni"); s != "" {
		params["sni"] = s
	}
	if a := imStrs(q.Get("alpn")); a != nil {
		params["alpn"] = a
	}
	return baseProfile(linkFragment(raw), "tuic", params), nil
}

// ---------- wireguard:// ----------

// parseWireGuardLink parses best-effort wireguard:// URIs. Two dialects
// are accepted: private key in the userinfo slot or in a
// private_key/privateKey query parameter; peer public key in
// peer/publicKey/public_key.
func parseWireGuardLink(raw string) (*Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, imErrf("wireguard: %v", err)
	}
	if u.Hostname() == "" {
		return nil, imErrf("wireguard: expected [key@]host:port")
	}
	q := u.Query()
	priv := ""
	if u.User != nil {
		priv = u.User.Username()
	}
	for _, k := range []string{"private_key", "privateKey", "key"} {
		if v := q.Get(k); v != "" {
			priv = v
			break
		}
	}
	pub := ""
	for _, k := range []string{"peer", "publicKey", "public_key"} {
		if v := q.Get(k); v != "" {
			pub = v
			break
		}
	}
	endpoint := u.Host
	if u.Port() == "" {
		endpoint = u.Hostname() + ":51820"
	}
	peer := map[string]any{
		"public_key": pub,
		"endpoint":   endpoint,
	}
	if v := q.Get("presharedKey"); v != "" {
		peer["preshared_key"] = v
	}
	if v := q.Get("allowedIPs"); v != "" {
		peer["allowed_ips"] = imStrs(v)
	}
	if v := q.Get("keepalive"); v != "" {
		peer["keepalive_s"] = imInt(v)
	}
	params := map[string]any{
		"private_key": priv,
		"peers":       []any{peer},
	}
	if v := q.Get("address"); v != "" {
		params["addresses"] = imStrs(v)
	}
	for _, k := range []string{"dns", "mtu", "listen_port"} {
		if v := q.Get(k); v != "" {
			params[k] = v
		}
	}
	return baseProfile(linkFragment(raw), "wireguard", params), nil
}

// ---------- warp:// ----------

// parseWarpLink produces a warp_wg stub profile. Real credentials are
// minted by the warp provider's registration flow; the stub carries the
// endpoint (and reserved bytes when present) so the engine can route it.
func parseWarpLink(raw string) (*Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, imErrf("warp: %v", err)
	}
	endpoint := "engage.cloudflareclient.com:2408"
	if u.Host != "" {
		endpoint = u.Host
		if u.Port() == "" {
			endpoint = u.Hostname() + ":2408"
		}
	}
	q := u.Query()
	params := map[string]any{
		"endpoint": endpoint,
		"peers": []any{map[string]any{
			"endpoint":    endpoint,
			"allowed_ips": []string{"0.0.0.0/0", "::/0"},
		}},
	}
	if cid := q.Get("client_id"); cid != "" || q.Get("reserved") != "" {
		if r := reservedFromB64(defStr(q.Get("client_id"), q.Get("reserved"))); r != nil {
			params["reserved"] = r
			peer := params["peers"].([]any)[0].(map[string]any)
			peer["reserved"] = r
		}
	}
	name := linkFragment(raw)
	if name == "" {
		name = "WARP"
	}
	p := baseProfile(name, "warp_wg", params)
	p.Meta["stub"] = "true"
	p.Meta["note"] = "register via the warp provider for real credentials"
	return p, nil
}

// ---------- shared helpers ----------

func defStr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func portOr(p string, def int) int {
	if n, err := strconv.Atoi(p); err == nil && n > 0 {
		return n
	}
	return def
}

func netType(t string) string {
	switch strings.ToLower(t) {
	case "ws", "grpc", "tcp", "http":
		return strings.ToLower(t)
	case "h2":
		return "tcp"
	case "":
		return "tcp"
	}
	return strings.ToLower(t)
}

// applyCommonQuery copies path/host/sni/alpn/fp query parameters that
// mean the same thing across URI dialects.
func applyCommonQuery(params map[string]any, q url.Values) {
	for _, k := range []string{"path", "host", "sni", "serviceName", "fp", "flow"} {
		if v := q.Get(k); v != "" {
			params[k] = v
		}
	}
	if a := imStrs(q.Get("alpn")); a != nil {
		params["alpn"] = a
	}
}

// applyTLSFromQuery sets tls/sni/insecure from security/sni/allowInsecure.
func applyTLSFromQuery(params map[string]any, q url.Values) {
	switch strings.ToLower(q.Get("security")) {
	case "tls", "reality":
		params["tls"] = true
	}
	if s := q.Get("sni"); s != "" {
		params["sni"] = s
	}
	if v := q.Get("allowInsecure"); v != "" {
		params["insecure"] = imBool(v)
	}
}

// reservedFromB64 decodes a WARP client_id (base64, 3 bytes) to reserved
// bytes as ints.
func reservedFromB64(s string) []int {
	if s == "" {
		return nil
	}
	b, err := b64Flexible(s)
	if err != nil || len(b) == 0 {
		return nil
	}
	out := make([]int, len(b))
	for i, c := range b {
		out[i] = int(c)
	}
	return out
}
