// Package config — v2ray.go imports V2Ray/v2rayN core JSON configurations
// (the "outbounds" schema) plus v2rayN-style base64 subscription payloads
// (a base64 blob whose decoded lines are share links).
package config

import (
	"encoding/json"
	"strings"
)

// ImportV2Ray imports a V2Ray/v2rayN JSON config (outbounds[]) or a
// base64-encoded subscription blob of share links.
func ImportV2Ray(data string) ([]Profile, error) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return nil, imErrf("config: empty v2ray payload")
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(trimmed), &root); err == nil && root != nil {
		outbounds, _ := root["outbounds"].([]any)
		if len(outbounds) == 0 {
			return nil, imErrf("config: v2ray json: no outbounds[]")
		}
		var out []Profile
		for i, raw := range outbounds {
			ob := imMap(raw)
			if ob == nil {
				continue
			}
			p, err := v2rayOutboundToProfile(ob)
			if err != nil {
				return nil, imErrf("config: v2ray outbounds[%d]: %v", i, err)
			}
			out = append(out, *p)
		}
		if len(out) == 0 {
			return nil, imErrf("config: v2ray json: no importable outbounds")
		}
		return out, nil
	}
	// Base64 subscription payload (possibly with line breaks between
	// base64 blocks). Decode, then treat each line as a share link.
	dec, err := b64Flexible(trimmed)
	if err != nil {
		return nil, imErrf("config: v2ray: not JSON and not base64: %v", err)
	}
	ps, err := ParseShareLinks(string(dec))
	if err != nil {
		return nil, imErrf("config: v2ray subscription: %v", err)
	}
	for i := range ps {
		ps[i].Source = "import:v2ray"
		ps[i].Meta["kind"] = "subscription"
	}
	return ps, nil
}

// v2rayOutboundToProfile maps one V2Ray outbound to a §6 profile.
func v2rayOutboundToProfile(ob map[string]any) (*Profile, error) {
	protocol := strings.ToLower(imStr(ob["protocol"]))
	settings := imMap(ob["settings"])
	stream := imMap(ob["streamSettings"])
	tag := imStr(ob["tag"])

	var params map[string]any
	switch protocol {
	case "vmess":
		vnext := firstMap(settings["vnext"])
		if vnext == nil {
			return nil, imErrf("vmess outbound has no settings.vnext")
		}
		user := firstMap(vnext["users"])
		params = map[string]any{
			"server":  imStr(vnext["address"]),
			"port":    imInt(vnext["port"]),
			"uuid":    imStr(user["id"]),
			"aid":     imInt(defAny(user["alterId"], 0)),
			"scy":     defStr(imStr(user["security"]), "auto"),
			"network": v2rayNetwork(stream),
			"udp":     true,
		}
		applyV2rayStream(params, stream)
	case "vless":
		vnext := firstMap(settings["vnext"])
		if vnext == nil {
			return nil, imErrf("vless outbound has no settings.vnext")
		}
		user := firstMap(vnext["users"])
		security := "none"
		if stream != nil {
			switch strings.ToLower(imStr(stream["security"])) {
			case "tls", "reality":
				security = strings.ToLower(imStr(stream["security"]))
			}
		}
		params = map[string]any{
			"server":   imStr(vnext["address"]),
			"port":     imInt(vnext["port"]),
			"uuid":     imStr(user["id"]),
			"network":  v2rayNetwork(stream),
			"security": security,
			"udp":      true,
		}
		if f := imStr(user["flow"]); f != "" {
			params["flow"] = f
		}
		applyV2rayStream(params, stream)
	case "trojan":
		srv := firstMap(settings["servers"])
		if srv == nil {
			return nil, imErrf("trojan outbound has no settings.servers")
		}
		params = map[string]any{
			"server":   imStr(srv["address"]),
			"port":     imInt(srv["port"]),
			"password": imStr(srv["password"]),
			"network":  v2rayNetwork(stream),
			"udp":      true,
		}
		applyV2rayStream(params, stream)
	case "shadowsocks":
		srv := firstMap(settings["servers"])
		if srv == nil {
			return nil, imErrf("shadowsocks outbound has no settings.servers")
		}
		params = map[string]any{
			"server":   imStr(srv["address"]),
			"port":     imInt(srv["port"]),
			"method":   imStr(srv["method"]),
			"password": imStr(srv["password"]),
			"udp":      true,
		}
		// V2Ray shadowsocks uses OTA/plugin rarely; stream is not applicable.
	default:
		return nil, imErrf("unsupported protocol %q", protocol)
	}

	driver := protocol
	if protocol == "shadowsocks" {
		driver = "shadowsocks"
	}
	name := tag
	if name == "" {
		name = driver + " " + imStr(params["server"])
	}
	return &Profile{
		ID:     NewID(),
		Name:   name,
		Source: "import:v2ray",
		Driver: driver,
		Params: params,
		Meta:   map[string]string{"kind": "v2ray"},
	}, nil
}

// v2rayNetwork maps streamSettings.network to registry network values.
func v2rayNetwork(stream map[string]any) string {
	n := strings.ToLower(imStr(stream["network"]))
	switch n {
	case "ws", "grpc":
		return n
	case "http", "h2":
		return "tcp"
	case "":
		return "tcp"
	}
	return n
}

// applyV2rayStream maps tlsSettings/realitySettings/wsSettings/
// grpcSettings onto registry keys.
func applyV2rayStream(params, stream map[string]any) {
	if stream == nil {
		return
	}
	security := strings.ToLower(imStr(stream["security"]))
	if security == "tls" || security == "reality" {
		params["tls"] = true
	}
	if ts := imMap(stream["tlsSettings"]); ts != nil {
		if s := imStr(ts["serverName"]); s != "" {
			params["sni"] = s
		}
		if imBool(ts["allowInsecure"]) {
			params["insecure"] = true
		}
		if a := imStrs(ts["alpn"]); a != nil {
			params["alpn"] = a
		}
		if f := imStr(ts["fingerprint"]); f != "" {
			params["fp"] = f
		}
	}
	if rs := imMap(stream["realitySettings"]); rs != nil {
		params["security"] = "reality"
		if s := imStr(rs["serverName"]); s != "" {
			params["sni"] = s
		}
		if f := imStr(rs["fingerprint"]); f != "" {
			params["fp"] = f
		}
		if pk := imStr(rs["publicKey"]); pk != "" {
			params["pbk"] = pk
		}
		if sid := imStr(rs["shortId"]); sid != "" {
			params["sid"] = sid
		}
		if spx := imStr(rs["spiderX"]); spx != "" {
			params["spx"] = spx
		}
	}
	switch imStr(params["network"]) {
	case "ws":
		if ws := imMap(stream["wsSettings"]); ws != nil {
			if p := imStr(ws["path"]); p != "" {
				params["path"] = p
			}
			if hh := imMap(ws["headers"]); hh != nil {
				if h := imStr(hh["Host"]); h != "" {
					params["host"] = h
				}
			}
		}
	case "grpc":
		if gs := imMap(stream["grpcSettings"]); gs != nil {
			if sn := imStr(gs["serviceName"]); sn != "" {
				params["serviceName"] = sn
			}
		}
	}
}

// firstMap returns the first element of a JSON array-of-objects field.
func firstMap(v any) map[string]any {
	if arr, ok := v.([]any); ok && len(arr) > 0 {
		return imMap(arr[0])
	}
	return imMap(v)
}
