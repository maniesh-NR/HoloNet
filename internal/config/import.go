// Package config — import.go is the importer dispatcher. ImportProfiles
// converts foreign configuration payloads (share-link URIs, Clash YAML,
// V2Ray/sing-box JSON, WireGuard INI, files) into §6-registry Profiles.
package config

import (
	"net/http"
	"os"
	"strings"
)

// Import kinds accepted by ImportProfiles.
const (
	ImportKindAuto      = "auto"
	ImportKindURI       = "uri"
	ImportKindClash     = "clash"
	ImportKindClashURL  = "clash-url"
	ImportKindV2Ray     = "v2ray"
	ImportKindSingbox   = "singbox"
	ImportKindWireGuard = "wireguard"
	ImportKindFile      = "file"
)

// ImportProfiles imports profiles from data (a configuration text or, for
// kind "file", a filesystem path). httpc is used for remote
// clash://install-config fetches; nil selects a default client.
//
// Every returned profile has ID=config.NewID(), a Name derived from the
// entry's tag/comment and Source="import:<format>".
func ImportProfiles(kind string, data string, httpc *http.Client) ([]Profile, error) {
	switch kind {
	case ImportKindFile:
		b, err := os.ReadFile(data)
		if err != nil {
			return nil, imErrf("config: import file: %v", err)
		}
		return ImportProfiles(ImportKindAuto, string(b), httpc)
	case ImportKindURI:
		return ParseShareLinks(data)
	case ImportKindClash, ImportKindClashURL:
		return ImportClash(data, httpc)
	case ImportKindV2Ray:
		return ImportV2Ray(data)
	case ImportKindSingbox:
		return ImportSingbox(data)
	case ImportKindWireGuard:
		return ImportWireGuardINI(data)
	case ImportKindAuto:
		return importAuto(data, httpc, 0)
	}
	return nil, imErrf("config: unknown import kind %q (want auto|uri|clash|v2ray|singbox|wireguard|file)", kind)
}

// importAuto detects the payload format. Detection order: multi-line share
// links, base64 subscription blobs (recursing once decoded), Clash YAML
// ("proxies:"), JSON with "outbounds" (sing-box "type" vs V2Ray
// "protocol"), WireGuard INI ("[Interface]").
func importAuto(data string, httpc *http.Client, depth int) ([]Profile, error) {
	s := strings.TrimSpace(data)
	if s == "" {
		return nil, imErrf("config: empty import payload")
	}
	if depth > 2 {
		return nil, imErrf("config: import payload nesting too deep")
	}
	// 1. Share-link URIs (one or more lines).
	if hasShareLink(s) {
		ps, err := ParseShareLinks(s)
		if err == nil && len(ps) > 0 {
			return ps, nil
		}
	}
	// 2. Base64 subscription blob (vmess:// style whole-payload base64).
	if looksBase64(s) {
		if dec, err := b64Flexible(s); err == nil {
			if ps, err := importAuto(string(dec), httpc, depth+1); err == nil && len(ps) > 0 {
				return ps, nil
			}
		}
	}
	// 3. Clash YAML with a proxies: section.
	if strings.Contains(s, "proxies:") {
		if ps, err := ImportClash(s, httpc); err == nil {
			return ps, nil
		}
	}
	// 4. JSON with outbounds (sing-box first: "type", then V2Ray: "protocol").
	if strings.HasPrefix(s, "{") {
		if ps, err := ImportSingbox(s); err == nil {
			return ps, nil
		}
		if ps, err := ImportV2Ray(s); err == nil {
			return ps, nil
		}
	}
	// 5. WireGuard / AmneziaWG INI.
	if strings.Contains(s, "[Interface]") {
		return ImportWireGuardINI(s)
	}
	return nil, imErrf("config: could not detect import format (tried uri, base64, clash, v2ray, singbox, wireguard)")
}

// hasShareLink reports whether any line starts with a known share-link
// scheme.
func hasShareLink(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		for _, sc := range shareLinkSchemes {
			if strings.HasPrefix(lower, sc) {
				return true
			}
		}
	}
	return false
}

// looksBase64 reports whether s is plausibly one base64 blob (one logical
// token, no scheme markers or structural characters).
func looksBase64(s string) bool {
	if len(s) < 16 || strings.Count(s, "\n") > 4 {
		return false
	}
	if strings.ContainsAny(s, "{}[]:<>\"'") || strings.Contains(s, "//") {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '+', c == '/', c == '=', c == '-', c == '_', c == '\n', c == '\r', c == ' ':
		default:
			return false
		}
	}
	return true
}
