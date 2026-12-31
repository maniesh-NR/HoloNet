package config

import "testing"

const singboxFixture = `{
  "log": {"level": "info"},
  "outbounds": [
    {
      "type": "vless",
      "tag": "sb-vless",
      "server": "203.0.113.30",
      "server_port": 443,
      "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
      "flow": "xtls-rprx-vision",
      "tls": {
        "enabled": true,
        "server_name": "www.apple.com",
        "insecure": false,
        "utls": {"enabled": true, "fingerprint": "safari"},
        "reality": {
          "enabled": true,
          "public_key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
          "short_id": "0123abcd"
        }
      }
    },
    {
      "type": "hysteria2",
      "tag": "sb-hy2",
      "server": "203.0.113.31",
      "server_port": 36712,
      "password": "hy2pw",
      "obfs": {"type": "salamander", "password": "hy2obfs"},
      "up_mbps": 50,
      "down_mbps": 200
    },
    {
      "type": "tuic",
      "tag": "sb-tuic",
      "server": "203.0.113.32",
      "server_port": 443,
      "uuid": "f0e1d2c3-aabb-ccdd-eeff-001122334455",
      "password": "tuicpw",
      "congestion_control": "bbr",
      "udp_relay_mode": "quic",
      "tls": {"enabled": true, "server_name": "tuic.example.com", "alpn": ["h3"]}
    },
    {
      "type": "shadowsocks",
      "tag": "sb-ss",
      "server": "203.0.113.33",
      "server_port": 8388,
      "method": "chacha20-ietf-poly1305",
      "password": "sspw2"
    },
    {
      "type": "vmess",
      "tag": "sb-vmess",
      "server": "203.0.113.34",
      "server_port": 8080,
      "uuid": "914c3f34-6d85-4b0c-9f53-6d2b7d7eb0b8",
      "security": "auto",
      "alter_id": 16,
      "tls": {"enabled": true, "server_name": "vm2.example.com"}
    },
    {
      "type": "trojan",
      "tag": "sb-trojan",
      "server": "203.0.113.35",
      "server_port": 443,
      "password": "trojpw"
    }
  ],
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "sb-wg",
      "address": ["172.19.0.2/32", "fdfe:dcba:9876::2/128"],
      "private_key": "eCtXOAmvNrqLKXRCGB3nhfGGHk09bAwNLEVOtiBQiVs=",
      "mtu": 1408,
      "peers": [
        {
          "address": "162.159.193.10",
          "port": 2408,
          "public_key": "bmV3cHVia2V5",
          "pre_shared_key": "cHNoazEyMw==",
          "allowed_ips": ["0.0.0.0/0", "::/0"],
          "reserved": [42, 13, 37]
        }
      ]
    }
  ]
}`

func TestImportSingboxOutbounds(t *testing.T) {
	ps, err := ImportSingbox(singboxFixture)
	if err != nil {
		t.Fatalf("ImportSingbox: %v", err)
	}
	if len(ps) != 7 {
		t.Fatalf("want 7 profiles, got %d", len(ps))
	}
	byTag := map[string]Profile{}
	for _, p := range ps {
		byTag[p.Name] = p
		if p.Source != "import:singbox" {
			t.Fatalf("source = %s", p.Source)
		}
	}

	vl := byTag["sb-vless"]
	par := paramsOf(t, vl)
	if par["security"] != "reality" || par["sni"] != "www.apple.com" ||
		par["pbk"] != "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc" ||
		par["sid"] != "0123abcd" || par["fp"] != "safari" ||
		par["flow"] != "xtls-rprx-vision" || par["port"] != 443 {
		t.Fatalf("vless params = %#v", par)
	}

	h2 := byTag["sb-hy2"]
	par = paramsOf(t, h2)
	if par["auth"] != "hy2pw" || par["obfs"] != "salamander" ||
		par["obfs_password"] != "hy2obfs" || par["up_mbps"] != 50 || par["down_mbps"] != 200 {
		t.Fatalf("hy2 params = %#v", par)
	}

	tu := byTag["sb-tuic"]
	par = paramsOf(t, tu)
	if par["udp_relay_mode"] != "quic" || par["sni"] != "tuic.example.com" {
		t.Fatalf("tuic params = %#v", par)
	}
	if alpn, ok := par["alpn"].([]string); !ok || alpn[0] != "h3" {
		t.Fatalf("tuic alpn = %#v", par["alpn"])
	}

	ss := byTag["sb-ss"]
	par = paramsOf(t, ss)
	if par["method"] != "chacha20-ietf-poly1305" {
		t.Fatalf("ss params = %#v", par)
	}

	vm := byTag["sb-vmess"]
	par = paramsOf(t, vm)
	if par["aid"] != 16 || par["tls"] != true || par["sni"] != "vm2.example.com" {
		t.Fatalf("vmess params = %#v", par)
	}

	wg := byTag["sb-wg"]
	par = paramsOf(t, wg)
	if par["private_key"] != "eCtXOAmvNrqLKXRCGB3nhfGGHk09bAwNLEVOtiBQiVs=" {
		t.Fatalf("wg private_key = %#v", par["private_key"])
	}
	if addrs, ok := par["addresses"].([]string); !ok || len(addrs) != 2 || addrs[1] != "fdfe:dcba:9876::2/128" {
		t.Fatalf("wg addresses = %#v", par["addresses"])
	}
	peer := par["peers"].([]any)[0].(map[string]any)
	if peer["endpoint"] != "162.159.193.10:2408" || peer["public_key"] != "bmV3cHVia2V5" ||
		peer["preshared_key"] != "cHNoazEyMw==" {
		t.Fatalf("wg peer = %#v", peer)
	}
	if aips, ok := peer["allowed_ips"].([]string); !ok || len(aips) != 2 || aips[1] != "::/0" {
		t.Fatalf("wg allowed_ips = %#v", peer["allowed_ips"])
	}
	if r, ok := peer["reserved"].([]int); !ok || len(r) != 3 || r[0] != 42 || r[1] != 13 || r[2] != 37 {
		t.Fatalf("wg reserved = %#v", peer["reserved"])
	}
}

func TestImportSingboxErrors(t *testing.T) {
	if _, err := ImportSingbox("not json"); err == nil {
		t.Fatal("want error for non-json")
	}
	if _, err := ImportSingbox(`{"outbounds": [{"type": "direct", "tag": "d"}]}`); err == nil {
		t.Fatal("want error when nothing importable")
	}
}
