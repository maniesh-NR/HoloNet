// Package config — singbox.go imports sing-box JSON configurations
// (https://sing-box.sagernet.org/configuration/outbound/) with outbounds
// of type vless, vmess, trojan, shadowsocks, hysteria2, tuic and wireguard
// (endpoint style with peers[]).
package config

import (
	"encoding/json"
	"strconv"
	"strings"
)

// ImportSingbox imports a sing-box JSON configuration.
func ImportSingbox(data string) ([]Profile, error) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return nil, imErrf("config: empty sing-box payload")
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		return nil, imErrf("config: sing-box: bad json: %v", err)
	}
	// sing-box >= 1.11 moved wireguard to top-level "endpoints".
	blocks := [][]any{}
	if obs, ok := root["outbounds"].([]any); ok {
		blocks = append(blocks, obs)
	}
	if eps, ok := root["endpoints"].([]any); ok {
		blocks = append(blocks, eps)
	}
	var out []Profile
	for bi, block := range blocks {
		for i, raw := range block {
			ob := imMap(raw)
			if ob == nil {
				continue
			}
			typ := strings.ToLower(imStr(ob["type"]))
			switch typ {
			case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard":
				p, err := singboxOutboundToProfile(ob)
				if err != nil {
					return nil, imErrf("config: sing-box block %d outbound %d: %v", bi, i, err)
				}
				out = append(out, *p)
			}
		}
	}
	if len(out) == 0 {
		return nil, imErrf("config: sing-box: no importable outbounds")
	}
	return out, nil
}

func singboxOutboundToProfile(ob map[string]any) (*Profile, error) {
	typ := strings.ToLower(imStr(ob["type"]))
	tag := imStr(ob["tag"])
	var params map[string]any
	switch typ {
	case "vless":
		params = map[string]any{
			"server":   imStr(ob["server"]),
			"port":     imInt(ob["server_port"]),
			"uuid":     imStr(ob["uuid"]),
			"network":  singboxNetwork(ob),
			"security": "none",
			"udp":      true,
		}
		if f := imStr(ob["flow"]); f != "" {
			params["flow"] = f
		}
		applySingboxTLS(params, ob)
		applySingboxTransport(params, ob)
	case "vmess":
		params = map[string]any{
			"server":  imStr(ob["server"]),
			"port":    imInt(ob["server_port"]),
			"uuid":    imStr(ob["uuid"]),
			"aid":     imInt(defAny(ob["alter_id"], 0)),
			"scy":     defStr(imStr(ob["security"]), "auto"),
			"network": singboxNetwork(ob),
			"udp":     true,
		}
		applySingboxTLS(params, ob)
		applySingboxTransport(params, ob)
	case "trojan":
		params = map[string]any{
			"server":   imStr(ob["server"]),
			"port":     imInt(ob["server_port"]),
			"password": imStr(ob["password"]),
			"network":  singboxNetwork(ob),
			"udp":      true,
		}
		if s := imStr(ob["sni"]); s != "" {
			params["sni"] = s
		}
		applySingboxTLS(params, ob)
		applySingboxTransport(params, ob)
	case "shadowsocks":
		params = map[string]any{
			"server":   imStr(ob["server"]),
			"port":     imInt(ob["server_port"]),
			"method":   imStr(ob["method"]),
			"password": imStr(ob["password"]),
			"udp":      true,
		}
		if pl := imStr(ob["plugin"]); pl != "" {
			params["plugin"] = pl
			if o := imStr(ob["plugin_opts"]); o != "" {
				params["plugin_opts"] = o
			}
		}
	case "hysteria2":
		params = map[string]any{
			"server":    imStr(ob["server"]),
			"port":      imInt(ob["server_port"]),
			"auth":      imStr(ob["password"]),
			"obfs":      "none",
			"insecure":  false,
			"up_mbps":   imInt(ob["up_mbps"]),
			"down_mbps": imInt(ob["down_mbps"]),
		}
		if obf := imMap(ob["obfs"]); obf != nil {
			params["obfs"] = imStr(obf["type"])
			if pw := imStr(obf["password"]); pw != "" {
				params["obfs_password"] = pw
			}
		}
		if sp := imStrs(ob["server_ports"]); sp != nil {
			params["ports"] = strings.Join(sp, ",")
		} else if sp := imStr(ob["ports"]); sp != "" {
			params["ports"] = sp
		}
		applySingboxTLS(params, ob)
	case "tuic":
		params = map[string]any{
			"server":             imStr(ob["server"]),
			"port":               imInt(ob["server_port"]),
			"uuid":               imStr(ob["uuid"]),
			"password":           imStr(ob["password"]),
			"congestion_control": defStr(imStr(ob["congestion_control"]), "bbr"),
			"udp_relay_mode":     defStr(imStr(ob["udp_relay_mode"]), "native"),
		}
		applySingboxTLS(params, ob)
	case "wireguard":
		wg, err := singboxWireGuard(ob)
		if err != nil {
			return nil, err
		}
		params = wg
	default:
		return nil, imErrf("unsupported type %q", typ)
	}
	name := tag
	if name == "" {
		name = typ + " " + imStr(params["server"])
	}
	return &Profile{
		ID:     NewID(),
		Name:   name,
		Source: "import:singbox",
		Driver: typ,
		Params: params,
		Meta:   map[string]string{"kind": "singbox"},
	}, nil
}

func singboxNetwork(ob map[string]any) string {
	tr := imMap(ob["transport"])
	switch strings.ToLower(imStr(tr["type"])) {
	case "ws":
		return "ws"
	case "grpc":
		return "grpc"
	}
	return "tcp"
}

// applySingboxTLS maps tls{enabled,server_name,insecure,alpn,utls,reality}.
func applySingboxTLS(params, ob map[string]any) {
	tls := imMap(ob["tls"])
	if tls == nil || !imBool(tls["enabled"]) {
		return
	}
	params["tls"] = true
	if s := imStr(tls["server_name"]); s != "" {
		params["sni"] = s
	}
	if imBool(tls["insecure"]) {
		params["insecure"] = true
	}
	if a := imStrs(tls["alpn"]); a != nil {
		params["alpn"] = a
	}
	if utls := imMap(tls["utls"]); utls != nil {
		if f := imStr(utls["fingerprint"]); f != "" {
			params["fp"] = f
		}
	}
	if r := imMap(tls["reality"]); r != nil && imBool(r["enabled"]) {
		params["security"] = "reality"
		if pk := imStr(r["public_key"]); pk != "" {
			params["pbk"] = pk
		}
		if sid := imStr(r["short_id"]); sid != "" {
			params["sid"] = sid
		}
	}
}

// applySingboxTransport maps transport{ws,grpc}.
func applySingboxTransport(params, ob map[string]any) {
	tr := imMap(ob["transport"])
	if tr == nil {
		return
	}
	switch strings.ToLower(imStr(tr["type"])) {
	case "ws":
		params["network"] = "ws"
		if p := imStr(tr["path"]); p != "" {
			params["path"] = p
		}
		if hh := imMap(tr["headers"]); hh != nil {
			if h := imStr(hh["Host"]); h != "" {
				params["host"] = h
			}
		}
	case "grpc":
		params["network"] = "grpc"
		if sn := imStr(tr["service_name"]); sn != "" {
			params["serviceName"] = sn
		}
	}
}

// singboxWireGuard maps a wireguard outbound/endpoint:
// {address[], private_key, mtu, peers[{address, port, public_key,
// pre_shared_key, allowed_ips, reserved}]}.
func singboxWireGuard(ob map[string]any) (map[string]any, error) {
	priv := imStr(ob["private_key"])
	if priv == "" {
		return nil, imErrf("wireguard outbound has no private_key")
	}
	params := map[string]any{
		"private_key": priv,
		"addresses":   imStrs(ob["address"]),
	}
	if mtu := imInt(ob["mtu"]); mtu > 0 {
		params["mtu"] = mtu
	}
	if dns := imStrs(ob["dns"]); dns != nil {
		params["dns"] = dns
	}
	peers := []any{}
	for _, raw := range ob["peers"].([]any) {
		pm := imMap(raw)
		if pm == nil {
			continue
		}
		addr := imStr(pm["address"])
		port := imInt(pm["port"])
		peer := map[string]any{
			"public_key": imStr(pm["public_key"]),
			"endpoint":   joinHostPort(addr, port),
		}
		if psk := imStr(pm["pre_shared_key"]); psk != "" {
			peer["preshared_key"] = psk
		}
		if aips := imStrs(pm["allowed_ips"]); aips != nil {
			peer["allowed_ips"] = aips
		}
		if r := imInts(pm["reserved"]); r != nil {
			peer["reserved"] = r
		}
		if ka := imInt(pm["persistent_keepalive_interval"]); ka > 0 {
			peer["keepalive_s"] = ka
		}
		peers = append(peers, peer)
	}
	if len(peers) == 0 {
		return nil, imErrf("wireguard outbound has no peers")
	}
	params["peers"] = peers
	return params, nil
}

func joinHostPort(host string, port int) string {
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") { // IPv6 literal
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}
