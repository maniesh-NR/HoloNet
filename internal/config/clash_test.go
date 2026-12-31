package config

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const clashRealityFixture = `
# Clash fixture with reality-opts + ws-opts
mixed-port: 7890
proxies:
  - name: "reality-1"
    type: vless
    server: 203.0.113.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    flow: xtls-rprx-vision
    tls: true
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc
      short-id: 6ba85179
    smux:
      enabled: false
  - name: "ws-1"
    type: vmess
    server: 203.0.113.2
    port: 80
    uuid: 914c3f34-6d85-4b0c-9f53-6d2b7d7eb0b8
    alterId: 0
    cipher: auto
    udp: true
    tls: false
    network: ws
    ws-opts:
      path: /wspath
      headers:
        Host: cdn.example.com
  - name: "ss-1"
    type: ss
    server: 203.0.113.3
    port: 8388
    cipher: aes-256-gcm
    password: "pass#1"
    udp: true
  - name: "hy2-1"
    type: hysteria2
    server: 203.0.113.4
    port: 443
    password: hy2pass
    obfs: salamander
    obfs-password: obfspw
    sni: example.com
    skip-cert-verify: true
    ports: 20000-20100
  - name: "troj-1"
    type: trojan
    server: 203.0.113.5
    port: 443
    password: tpw
    sni: troj.example.com
    alpn:
      - h2
      - http/1.1
    skip-cert-verify: false
  - name: "tuic-1"
    type: tuic
    server: 203.0.113.6
    port: 443
    uuid: f0e1d2c3-aabb-ccdd-eeff-001122334455
    password: tuicpw
    congestion-controller: bbr
    udp-relay-mode: native
    sni: tuic.example.com
    alpn:
      - h3
  - name: "wg-1"
    type: wireguard
    server: 203.0.113.7
    port: 51820
    ip: 172.16.0.2
    private-key: cHJpdmF0ZWtleQ==
    public-key: cHVibGlja2V5
    pre-shared-key: cHNoaw==
    mtu: 1408
    reserved: [1, 2, 3]
`

func TestImportClashFixture(t *testing.T) {
	ps, err := ImportClash(clashRealityFixture, nil)
	if err != nil {
		t.Fatalf("ImportClash: %v", err)
	}
	if len(ps) != 7 {
		t.Fatalf("want 7 profiles, got %d", len(ps))
	}
	for _, p := range ps {
		if p.Source != "import:clash" || p.ID == "" {
			t.Fatalf("bad meta on %+v", p)
		}
	}
	byName := map[string]Profile{}
	for _, p := range ps {
		byName[p.Name] = p
	}

	// VLESS with reality-opts.
	vl := byName["reality-1"]
	if vl.Driver != "vless" {
		t.Fatalf("vless driver = %s", vl.Driver)
	}
	par := paramsOf(t, vl)
	if par["security"] != "reality" || par["pbk"] != "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc" ||
		par["sid"] != "6ba85179" || par["flow"] != "xtls-rprx-vision" ||
		par["sni"] != "www.microsoft.com" || par["fp"] != "chrome" || par["port"] != 443 {
		t.Fatalf("vless params = %#v", par)
	}

	// VMess with ws-opts (path + headers.Host).
	vm := byName["ws-1"]
	par = paramsOf(t, vm)
	if par["network"] != "ws" || par["path"] != "/wspath" || par["host"] != "cdn.example.com" {
		t.Fatalf("vmess ws params = %#v", par)
	}
	if _, has := par["tls"]; has {
		t.Fatalf("vmess tls must be absent when false: %#v", par)
	}
	if par["aid"] != 0 || par["scy"] != "auto" {
		t.Fatalf("vmess core params = %#v", par)
	}

	// Shadowsocks.
	ss := byName["ss-1"]
	if ss.Driver != "shadowsocks" {
		t.Fatalf("ss driver = %s", ss.Driver)
	}
	par = paramsOf(t, ss)
	if par["method"] != "aes-256-gcm" || par["password"] != "pass#1" || par["udp"] != true {
		t.Fatalf("ss params = %#v", par)
	}

	// Hysteria2.
	h2 := byName["hy2-1"]
	par = paramsOf(t, h2)
	if par["auth"] != "hy2pass" || par["obfs"] != "salamander" ||
		par["obfs_password"] != "obfspw" || par["ports"] != "20000-20100" ||
		par["insecure"] != true {
		t.Fatalf("hy2 params = %#v", par)
	}

	// Trojan with alpn.
	tr := byName["troj-1"]
	par = paramsOf(t, tr)
	if alpn, ok := par["alpn"].([]string); !ok || len(alpn) != 2 || alpn[0] != "h2" {
		t.Fatalf("trojan alpn = %#v", par["alpn"])
	}

	// TUIC.
	tu := byName["tuic-1"]
	par = paramsOf(t, tu)
	if par["congestion_control"] != "bbr" || par["udp_relay_mode"] != "native" {
		t.Fatalf("tuic params = %#v", par)
	}

	// WireGuard.
	wg := byName["wg-1"]
	par = paramsOf(t, wg)
	if par["private_key"] != "cHJpdmF0ZWtleQ==" {
		t.Fatalf("wg private_key = %#v", par["private_key"])
	}
	if addrs, ok := par["addresses"].([]string); !ok || addrs[0] != "172.16.0.2" {
		t.Fatalf("wg addresses = %#v", par["addresses"])
	}
	peer := par["peers"].([]any)[0].(map[string]any)
	if peer["public_key"] != "cHVibGlja2V5" || peer["preshared_key"] != "cHNoaw==" ||
		peer["endpoint"] != "203.0.113.7:51820" {
		t.Fatalf("wg peer = %#v", peer)
	}
	if r, ok := peer["reserved"].([]int); !ok || len(r) != 3 || r[2] != 3 {
		t.Fatalf("wg reserved = %#v", peer["reserved"])
	}
}

func TestImportClashInstallConfigURL(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "text/yaml")
		_, _ = w.Write([]byte("proxies:\n  - name: remote-ss\n    type: ss\n    server: 10.1.1.1\n    port: 9999\n    cipher: aes-128-gcm\n    password: remote\n"))
	}))
	defer srv.Close()

	link := "clash://install-config?url=" + srv.URL + "/sub?token%3Dabc"
	ps, err := ImportClash(link, srv.Client())
	if err != nil {
		t.Fatalf("ImportClash url: %v", err)
	}
	if gotPath != "/sub" {
		t.Fatalf("fetched path = %q", gotPath)
	}
	if len(ps) != 1 || ps[0].Name != "remote-ss" {
		t.Fatalf("profiles = %#v", ps)
	}
	if ps[0].Meta["kind"] != "clash-url" || ps[0].Meta["remoteURL"] != srv.URL+"/sub?token=abc" {
		t.Fatalf("meta = %#v", ps[0].Meta)
	}
	paramsOf(t, ps[0])
}

func TestImportClashErrors(t *testing.T) {
	if _, err := ImportClash("proxies: []", nil); err == nil {
		t.Fatal("want error for empty proxies")
	}
	if _, err := ImportClash("clash://install-config?url=ftp://x/y", nil); err == nil {
		t.Fatal("want error for non-http url")
	}
}
