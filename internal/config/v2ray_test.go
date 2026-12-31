package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

const v2rayFixture = `{
  "log": {"loglevel": "warning"},
  "inbounds": [{"port": 10808, "protocol": "socks"}],
  "outbounds": [
    {
      "tag": "proxy-vless",
      "protocol": "vless",
      "settings": {
        "vnext": [{
          "address": "203.0.113.20",
          "port": 443,
          "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none", "flow": "xtls-rprx-vision"}]
        }]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "serverName": "www.samsung.com",
          "fingerprint": "chrome",
          "publicKey": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
          "shortId": "6ba85179",
          "spiderX": "/"
        }
      }
    },
    {
      "tag": "proxy-vmess",
      "protocol": "vmess",
      "settings": {
        "vnext": [{
          "address": "203.0.113.21",
          "port": 8880,
          "users": [{"id": "914c3f34-6d85-4b0c-9f53-6d2b7d7eb0b8", "alterId": 0, "security": "auto"}]
        }]
      },
      "streamSettings": {
        "network": "ws",
        "security": "tls",
        "tlsSettings": {"serverName": "vm.example.com", "allowInsecure": true, "alpn": "h2,http/1.1", "fingerprint": "firefox"},
        "wsSettings": {"path": "/ray", "headers": {"Host": "ws.example.com"}}
      }
    },
    {
      "tag": "proxy-trojan",
      "protocol": "trojan",
      "settings": {"servers": [{"address": "203.0.113.22", "port": 443, "password": "tpw2"}]},
      "streamSettings": {"network": "grpc", "security": "tls", "grpcSettings": {"serviceName": "grpc-svc"}}
    },
    {
      "tag": "proxy-ss",
      "protocol": "shadowsocks",
      "settings": {"servers": [{"address": "203.0.113.23", "port": 8388, "method": "aes-256-gcm", "password": "sspw"}]}
    }
  ]
}`

func TestImportV2RayStreamSettings(t *testing.T) {
	ps, err := ImportV2Ray(v2rayFixture)
	if err != nil {
		t.Fatalf("ImportV2Ray: %v", err)
	}
	if len(ps) != 4 {
		t.Fatalf("want 4 profiles, got %d", len(ps))
	}
	byTag := map[string]Profile{}
	for _, p := range ps {
		byTag[p.Name] = p
		if p.Source != "import:v2ray" {
			t.Fatalf("source = %s", p.Source)
		}
	}

	vl := byTag["proxy-vless"]
	if vl.Driver != "vless" {
		t.Fatalf("vless driver = %s", vl.Driver)
	}
	par := paramsOf(t, vl)
	if par["security"] != "reality" || par["sni"] != "www.samsung.com" ||
		par["pbk"] != "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc" ||
		par["sid"] != "6ba85179" || par["spx"] != "/" || par["fp"] != "chrome" ||
		par["flow"] != "xtls-rprx-vision" {
		t.Fatalf("vless reality params = %#v", par)
	}

	vm := byTag["proxy-vmess"]
	par = paramsOf(t, vm)
	if par["network"] != "ws" || par["path"] != "/ray" || par["host"] != "ws.example.com" ||
		par["tls"] != true || par["sni"] != "vm.example.com" ||
		par["insecure"] != true || par["fp"] != "firefox" {
		t.Fatalf("vmess stream params = %#v", par)
	}
	if alpn, ok := par["alpn"].([]string); !ok || len(alpn) != 2 || alpn[1] != "http/1.1" {
		t.Fatalf("vmess alpn = %#v", par["alpn"])
	}

	tr := byTag["proxy-trojan"]
	par = paramsOf(t, tr)
	if par["network"] != "grpc" || par["serviceName"] != "grpc-svc" || par["password"] != "tpw2" {
		t.Fatalf("trojan params = %#v", par)
	}

	ss := byTag["proxy-ss"]
	par = paramsOf(t, ss)
	if par["method"] != "aes-256-gcm" || par["password"] != "sspw" || par["port"] != 8388 {
		t.Fatalf("ss params = %#v", par)
	}
}

func TestImportV2RayBase64Subscription(t *testing.T) {
	links := strings.Join([]string{
		"ss://YWVzLTI1Ni1nY206dGVzdHBhc3NAMTkyLjE2OC4xMDAuMTo4Mzg4#subA",
		"vmess://eyJ2IjoiMiIsInBzIjoic3ViQiIsImFkZCI6IjIwMy4wLjExMy4xMCIsInBvcnQiOiI0NDMiLCJpZCI6ImI4MzEzODFkLTYzMjQtNGQ1My1hZDRmLThjZGE0OGIzMDgxMSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJob3N0IjoiY2RuLmV4YW1wbGUuY29tIiwicGF0aCI6Ii93c3BhdGgiLCJ0bHMiOiJ0bHMiLCJzbmkiOiJzbmkuZXhhbXBsZS5jb20iLCJhbHBuIjoiaDIsaHR0cC8xLjEiLCJmcCI6ImNocm9tZSJ9",
		"",
	}, "\n")
	// Wrap in the v2rayN subscription style: the whole blob is base64.
	blob := base64.StdEncoding.EncodeToString([]byte(links))
	ps, err := ImportV2Ray(blob)
	if err != nil {
		t.Fatalf("ImportV2Ray subscription: %v", err)
	}
	if len(ps) != 2 {
		t.Fatalf("want 2 profiles, got %d", len(ps))
	}
	if ps[0].Name != "subA" || ps[0].Driver != "shadowsocks" {
		t.Fatalf("ps[0] = %#v", ps[0])
	}
	if ps[1].Name != "subB" || ps[1].Driver != "vmess" {
		t.Fatalf("ps[1] = %#v", ps[1])
	}
	if ps[0].Source != "import:v2ray" || ps[0].Meta["kind"] != "subscription" {
		t.Fatalf("subscription meta = %#v", ps[0].Meta)
	}
	paramsOf(t, ps[0])
	paramsOf(t, ps[1])
}

func TestImportV2RayErrors(t *testing.T) {
	if _, err := ImportV2Ray("{\"outbounds\": []}"); err == nil {
		t.Fatal("want error for zero outbounds")
	}
	if _, err := ImportV2Ray("garbage!!!"); err == nil {
		t.Fatal("want error for garbage")
	}
	if _, err := ImportV2Ray(`{"outbounds":[{"protocol":"quic","settings":{}}]}`); err == nil {
		t.Fatal("want error for unsupported protocol")
	}
}
