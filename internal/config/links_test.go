package config

import (
	"strings"
	"testing"
)

func paramsOf(t *testing.T, p Profile) map[string]any {
	t.Helper()
	if err := p.Validate(); err != nil {
		t.Fatalf("profile invalid: %v", err)
	}
	return p.Params
}

func TestParseShareLinkSSModernAndLegacy(t *testing.T) {
	// Vector verified with python3: base64url("aes-256-gcm:testpass").
	modern := "ss://YWVzLTI1Ni1nY206dGVzdHBhc3M@192.168.100.1:8388#My%20SS"
	ps, err := ParseShareLinks(modern)
	if err != nil {
		t.Fatalf("modern ss: %v", err)
	}
	p := ps[0]
	if p.Name != "My SS" || p.Driver != "shadowsocks" || p.Source != "import:uri" {
		t.Fatalf("meta fields: %#v", p)
	}
	par := paramsOf(t, p)
	if par["server"] != "192.168.100.1" || par["port"] != 8388 ||
		par["method"] != "aes-256-gcm" || par["password"] != "testpass" {
		t.Fatalf("ss params = %#v", par)
	}

	// Legacy whole-payload base64.
	legacy := "ss://YWVzLTI1Ni1nY206dGVzdHBhc3NAMTkyLjE2OC4xMDAuMTo4Mzg4#legacy"
	ps, err = ParseShareLinks(legacy)
	if err != nil {
		t.Fatalf("legacy ss: %v", err)
	}
	par = paramsOf(t, ps[0])
	if par["server"] != "192.168.100.1" || par["port"] != 8388 ||
		par["method"] != "aes-256-gcm" || par["password"] != "testpass" {
		t.Fatalf("legacy ss params = %#v", par)
	}

	// SIP003 plugin query parameter.
	withPlugin := "ss://YWVzLTI1Ni1nY206dGVzdHBhc3M@192.168.100.1:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#p"
	ps, err = ParseShareLinks(withPlugin)
	if err != nil {
		t.Fatalf("ss plugin: %v", err)
	}
	par = paramsOf(t, ps[0])
	if par["plugin"] != "obfs-local" || par["plugin_opts"] != "obfs=http;obfs-host=example.com" {
		t.Fatalf("ss plugin params = %#v", par)
	}
}

func TestParseShareLinkVmessJSON(t *testing.T) {
	// Vector verified with python3 (base64 of the JSON document below).
	raw := "vmess://eyJ2IjoiMiIsInBzIjoibXktdm1lc3MiLCJhZGQiOiIyMDMuMC4xMTMuMTAiLCJwb3J0IjoiNDQzIiwiaWQiOiJiODMxMzgxZC02MzI0LTRkNTMtYWQ0Zi04Y2RhNDhiMzA4MTEiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6IndzIiwiaG9zdCI6ImNkbi5leGFtcGxlLmNvbSIsInBhdGgiOiIvd3NwYXRoIiwidGxzIjoidGxzIiwic25pIjoic25pLmV4YW1wbGUuY29tIiwiYWxwbiI6ImgyLGh0dHAvMS4xIiwiZnAiOiJjaHJvbWUifQ=="
	ps, err := ParseShareLinks(raw)
	if err != nil {
		t.Fatalf("vmess: %v", err)
	}
	p := ps[0]
	if p.Name != "my-vmess" || p.Driver != "vmess" {
		t.Fatalf("vmess profile = %#v", p)
	}
	par := paramsOf(t, p)
	if par["server"] != "203.0.113.10" || par["port"] != 443 ||
		par["uuid"] != "b831381d-6324-4d53-ad4f-8cda48b30811" ||
		par["aid"] != 0 || par["scy"] != "auto" || par["network"] != "ws" {
		t.Fatalf("vmess params = %#v", par)
	}
	if par["tls"] != true || par["host"] != "cdn.example.com" || par["path"] != "/wspath" {
		t.Fatalf("vmess ws/tls params = %#v", par)
	}
	if par["sni"] != "sni.example.com" || par["fp"] != "chrome" {
		t.Fatalf("vmess tls params = %#v", par)
	}
	if alpn, ok := par["alpn"].([]string); !ok || len(alpn) != 2 || alpn[0] != "h2" {
		t.Fatalf("vmess alpn = %#v", par["alpn"])
	}
}

func TestParseShareLinkVmessURIForm(t *testing.T) {
	raw := "vmess://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.10:8388?encryption=auto&type=ws&path=%2Fv&host=cdn.example.com#vm-uri"
	ps, err := ParseShareLinks(raw)
	if err != nil {
		t.Fatalf("vmess uri: %v", err)
	}
	par := paramsOf(t, ps[0])
	if par["server"] != "203.0.113.10" || par["port"] != 8388 || par["network"] != "ws" {
		t.Fatalf("vmess uri params = %#v", par)
	}
}

func TestParseShareLinkVlessReality(t *testing.T) {
	raw := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@9.9.9.9:443" +
		"?encryption=none&security=reality&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc" +
		"&sid=6ba85179&fp=chrome&type=tcp&flow=xtls-rprx-vision&sni=www.microsoft.com#RealityNode"
	ps, err := ParseShareLinks(raw)
	if err != nil {
		t.Fatalf("vless: %v", err)
	}
	p := ps[0]
	if p.Driver != "vless" || p.Name != "RealityNode" {
		t.Fatalf("vless profile = %#v", p)
	}
	par := paramsOf(t, p)
	if par["security"] != "reality" || par["pbk"] != "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc" ||
		par["sid"] != "6ba85179" || par["flow"] != "xtls-rprx-vision" ||
		par["sni"] != "www.microsoft.com" || par["fp"] != "chrome" || par["network"] != "tcp" {
		t.Fatalf("vless reality params = %#v", par)
	}
}

func TestParseShareLinkTrojan(t *testing.T) {
	raw := "trojan://hunter2@example.com:443?sni=example.com&type=ws&path=%2Ftrojan&host=ws.example.com&allowInsecure=1#Troj"
	ps, err := ParseShareLinks(raw)
	if err != nil {
		t.Fatalf("trojan: %v", err)
	}
	par := paramsOf(t, ps[0])
	if par["server"] != "example.com" || par["port"] != 443 || par["password"] != "hunter2" {
		t.Fatalf("trojan params = %#v", par)
	}
	if par["sni"] != "example.com" || par["network"] != "ws" || par["path"] != "/trojan" ||
		par["host"] != "ws.example.com" || par["insecure"] != true {
		t.Fatalf("trojan ws params = %#v", par)
	}
}

func TestParseShareLinkHysteria2(t *testing.T) {
	raw := "hysteria2://letmein@example.com:8443?obfs=salamander&obfs-password=obfspass" +
		"&sni=example.com&insecure=1&pinSHA256=BA88A1B2&mport=20000-20100#Hy2"
	ps, err := ParseShareLinks(raw)
	if err != nil {
		t.Fatalf("hy2: %v", err)
	}
	par := paramsOf(t, ps[0])
	if par["server"] != "example.com" || par["auth"] != "letmein" ||
		par["obfs"] != "salamander" || par["obfs_password"] != "obfspass" ||
		par["ports"] != "20000-20100" || par["pin_sha256"] != "BA88A1B2" ||
		par["insecure"] != true {
		t.Fatalf("hy2 params = %#v", par)
	}
	// hy2:// alias scheme
	raw2 := strings.Replace(raw, "hysteria2://", "hy2://", 1)
	ps2, err := ParseShareLinks(raw2)
	if err != nil {
		t.Fatalf("hy2 alias: %v", err)
	}
	if paramsOf(t, ps2[0])["auth"] != "letmein" {
		t.Fatalf("hy2 alias params = %#v", paramsOf(t, ps2[0]))
	}
}

func TestParseShareLinkTUIC(t *testing.T) {
	raw := "tuic://f0e1d2c3-aabb-ccdd-eeff-001122334455:secret@example.com:443" +
		"?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=example.com&allow_insecure=1#TUIC-Node"
	ps, err := ParseShareLinks(raw)
	if err != nil {
		t.Fatalf("tuic: %v", err)
	}
	par := paramsOf(t, ps[0])
	if par["uuid"] != "f0e1d2c3-aabb-ccdd-eeff-001122334455" || par["password"] != "secret" ||
		par["congestion_control"] != "bbr" || par["udp_relay_mode"] != "native" ||
		par["insecure"] != true {
		t.Fatalf("tuic params = %#v", par)
	}
	if alpn, ok := par["alpn"].([]string); !ok || alpn[0] != "h3" {
		t.Fatalf("tuic alpn = %#v", par["alpn"])
	}
}

func TestParseShareLinkWireGuardAndWarp(t *testing.T) {
	raw := "wireguard://cGVlcnByaXZrZXk=@203.0.113.7:51820" +
		"?peer=cHViaw%3D%3D&address=10.7.0.2%2F32&mtu=1420&allowedIPs=0.0.0.0%2F0&keepalive=25#wg-link"
	ps, err := ParseShareLinks(raw)
	if err != nil {
		t.Fatalf("wg link: %v", err)
	}
	par := paramsOf(t, ps[0])
	if par["private_key"] != "cGVlcnByaXZrZXk=" {
		t.Fatalf("wg private_key = %#v", par["private_key"])
	}
	peers := par["peers"].([]any)
	peer := peers[0].(map[string]any)
	if peer["public_key"] != "cHViaw==" || peer["endpoint"] != "203.0.113.7:51820" {
		t.Fatalf("wg peer = %#v", peer)
	}
	if par["mtu"] != "1420" {
		t.Fatalf("wg mtu = %#v", par["mtu"])
	}

	warp := "warp://engage.cloudflareclient.com:2408?client_id=AQID#WARP-Stub"
	ps, err = ParseShareLinks(warp)
	if err != nil {
		t.Fatalf("warp link: %v", err)
	}
	p := ps[0]
	if p.Driver != "warp_wg" || p.Name != "WARP-Stub" || p.Meta["stub"] != "true" {
		t.Fatalf("warp profile = %#v", p)
	}
	par = paramsOf(t, p)
	if par["endpoint"] != "engage.cloudflareclient.com:2408" {
		t.Fatalf("warp endpoint = %#v", par["endpoint"])
	}
	if r, ok := par["reserved"].([]int); !ok || len(r) != 3 || r[0] != 1 || r[1] != 2 || r[2] != 3 {
		t.Fatalf("warp reserved = %#v", par["reserved"])
	}
}

func TestParseShareLinksMultiLine(t *testing.T) {
	text := strings.Join([]string{
		"# subscription dump",
		"ss://YWVzLTI1Ni1nY206dGVzdHBhc3NAMTkyLjE2OC4xMDAuMTo4Mzg4#A",
		"",
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@9.9.9.9:443?security=reality&pbk=K&sni=www.microsoft.com#B",
		"this line is not a link and must be skipped",
		"trojan://pw@example.com:443#C",
	}, "\n")
	ps, err := ParseShareLinks(text)
	if err != nil {
		t.Fatalf("multi-line: %v", err)
	}
	if len(ps) != 3 {
		t.Fatalf("want 3 profiles, got %d", len(ps))
	}
	if ps[0].Driver != "shadowsocks" || ps[1].Driver != "vless" || ps[2].Driver != "trojan" {
		t.Fatalf("drivers = %s %s %s", ps[0].Driver, ps[1].Driver, ps[2].Driver)
	}
}

func TestParseShareLinksAllFail(t *testing.T) {
	_, err := ParseShareLinks("vless://not-a-uuid@:xx?sni=#broken")
	if err == nil {
		t.Fatal("want error when nothing parses")
	}
}
