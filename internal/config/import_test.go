package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestImportProfilesAutoDetectsEachFormat(t *testing.T) {
	cases := []struct {
		name     string
		data     string
		driver   string
		minCount int
	}{
		{
			name:     "share links",
			data:     "ss://YWVzLTI1Ni1nY206dGVzdHBhc3NAMTkyLjE2OC4xMDAuMTo4Mzg4#A\nvless://b831381d-6324-4d53-ad4f-8cda48b30811@9.9.9.9:443?security=tls&sni=x.com#B",
			driver:   "shadowsocks",
			minCount: 2,
		},
		{name: "clash yaml", data: clashRealityFixture, driver: "vless", minCount: 7},
		{name: "v2ray json", data: v2rayFixture, driver: "vless", minCount: 4},
		{name: "singbox json", data: singboxFixture, driver: "vless", minCount: 7},
		{name: "wireguard ini", data: wgINIamnezia, driver: "amneziawg", minCount: 1},
		{
			name:     "base64 subscription",
			data:     base64.StdEncoding.EncodeToString([]byte("trojan://pw@example.com:443#SubAuto")),
			driver:   "trojan",
			minCount: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps, err := ImportProfiles(ImportKindAuto, tc.data, nil)
			if err != nil {
				t.Fatalf("ImportProfiles auto: %v", err)
			}
			if len(ps) < tc.minCount {
				t.Fatalf("got %d profiles, want >= %d", len(ps), tc.minCount)
			}
			if ps[0].Driver != tc.driver {
				t.Fatalf("first driver = %s, want %s", ps[0].Driver, tc.driver)
			}
			for _, p := range ps {
				if p.ID == "" || p.Name == "" {
					t.Fatalf("profile missing id/name: %+v", p)
				}
				paramsOf(t, p)
			}
		})
	}
}

func TestImportProfilesKindDispatch(t *testing.T) {
	ps, err := ImportProfiles(ImportKindURI, "trojan://pw@example.com:443#K", nil)
	if err != nil || len(ps) != 1 || ps[0].Driver != "trojan" {
		t.Fatalf("uri kind: %v %#v", err, ps)
	}
	ps, err = ImportProfiles(ImportKindWireGuard, wgINIPlain, nil)
	if err != nil || len(ps) != 1 || ps[0].Driver != "wireguard" {
		t.Fatalf("wireguard kind: %v %#v", err, ps)
	}
	ps, err = ImportProfiles(ImportKindSingbox, singboxFixture, nil)
	if err != nil || len(ps) != 7 {
		t.Fatalf("singbox kind: %v %#v", err, ps)
	}
	ps, err = ImportProfiles(ImportKindV2Ray, v2rayFixture, nil)
	if err != nil || len(ps) != 4 {
		t.Fatalf("v2ray kind: %v %#v", err, ps)
	}
	ps, err = ImportProfiles(ImportKindClash, clashRealityFixture, nil)
	if err != nil || len(ps) != 7 {
		t.Fatalf("clash kind: %v %#v", err, ps)
	}
}

func TestImportProfilesFileKind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.conf")
	if err := os.WriteFile(path, []byte(wgINIPlain), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, err := ImportProfiles(ImportKindFile, path, nil)
	if err != nil {
		t.Fatalf("file kind: %v", err)
	}
	if len(ps) != 1 || ps[0].Driver != "wireguard" {
		t.Fatalf("file profiles = %#v", ps)
	}
	if _, err := ImportProfiles(ImportKindFile, filepath.Join(dir, "missing.conf"), nil); err == nil {
		t.Fatal("want error for missing file")
	}
}

func TestImportProfilesUnknownKind(t *testing.T) {
	if _, err := ImportProfiles("nope", "x", nil); err == nil {
		t.Fatal("want error for unknown kind")
	}
	if _, err := ImportProfiles(ImportKindAuto, "   ", nil); err == nil {
		t.Fatal("want error for empty payload")
	}
}
