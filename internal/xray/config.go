package xray

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"chainx/internal/crypto"
	"chainx/internal/model"
)

// BuildConfig builds a full Xray-core JSON structure from the current ChainX state.
// Server-side chains share the 6 base ingress ports via deterministic per-(user,chain) credentials
// and routing rules matching email "<userId>@<chainId>".
func BuildConfig(st model.State) map[string]any {
	exitMap := make(map[string]model.ExitNode, len(st.Exits))
	for _, ex := range st.Exits {
		exitMap[ex.ID] = ex
	}

	apiPort := st.Settings.XrayAPIPort
	if apiPort <= 0 {
		apiPort = 40999
	}

	inbounds := []any{
		map[string]any{
			"tag":      "api-in",
			"listen":   "127.0.0.1",
			"port":     apiPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{
				"address": "127.0.0.1",
			},
		},
	}

	for _, ib := range st.Inbounds {
		if !ib.Enabled {
			continue
		}
		inbounds = append(inbounds, buildInbound(ib, st))
	}

	ds := st.DNS.QueryStrategy
	if ds != "UseIPv4" && ds != "UseIP" && ds != "UseIPv6" {
		ds = "UseIPv4"
	}
	outbounds := []any{
		map[string]any{
			"tag":      "direct",
			"protocol": "freedom",
			"settings": map[string]any{},
			"streamSettings": map[string]any{
				"sockopt": map[string]any{
					"tcpNoDelay":     true,
					"tcpFastOpen":    true,
					"domainStrategy": ds,
				},
			},
		},
	}

	// Register all non-direct exits as reusable outbounds
	for _, ex := range st.Exits {
		if ex.Protocol == "direct" {
			continue
		}
		if ob := BuildExitOutbound("exit-"+ex.ID, ex, ""); ob != nil {
			outbounds = append(outbounds, ob)
		}
	}

	routingRules := []any{
		map[string]any{
			"type":        "field",
			"inboundTag":  []string{"api-in"},
			"outboundTag": "api",
		},
	}

	// Build routing rules & derived 2-hop outbounds for server-side chains
	for _, ch := range st.Chains {
		if !ch.Enabled || ch.Mode != "server" || len(ch.ExitIDs) == 0 {
			continue
		}
		ex1, ok := exitMap[ch.ExitIDs[0]]
		if !ok {
			continue
		}

		targetTag := "direct"
		if ex1.Protocol != "direct" {
			targetTag = "exit-" + ex1.ID
		}

		// Optional 2-hop cascade: exit2 dials through exit1 via streamSettings.sockopt.dialerProxy
		if len(ch.ExitIDs) >= 2 {
			if ex2, ok := exitMap[ch.ExitIDs[1]]; ok && ex2.Protocol != "direct" {
				chainTag := fmt.Sprintf("chain-%s-hop2", ch.ID)
				dialerTag := targetTag
				if dialerTag == "direct" {
					dialerTag = ""
				}
				if ob := BuildExitOutbound(chainTag, ex2, dialerTag); ob != nil {
					outbounds = append(outbounds, ob)
					targetTag = chainTag
				}
			}
		}

		var matchUsers []string
		for _, u := range st.Users {
			if !u.Enabled || !userHasChain(u, ch.ID) {
				continue
			}
			matchUsers = append(matchUsers, fmt.Sprintf("%s@%s", u.ID, ch.ID))
		}
		if len(matchUsers) > 0 {
			routingRules = append(routingRules, map[string]any{
				"type":        "field",
				"user":        matchUsers,
				"outboundTag": targetTag,
			})
		}
	}

	lvl := strings.ToLower(strings.TrimSpace(st.Settings.XrayLogLevel))
	switch lvl {
	case "debug", "info", "warning", "error":
	default:
		lvl = "warning"
	}
	logCfg := map[string]any{
		"loglevel": lvl,
	}
	if st.Settings.DataDir != "" {
		logCfg["error"] = filepath.ToSlash(filepath.Join(st.Settings.DataDir, "xray", "error.log"))
		if lvl == "info" || lvl == "debug" {
			logCfg["access"] = filepath.ToSlash(filepath.Join(st.Settings.DataDir, "xray", "access.log"))
		} else {
			logCfg["access"] = "none"
		}
	}

	cfg := map[string]any{
		"log":   logCfg,
		"stats": map[string]any{},
		"api": map[string]any{
			"tag":      "api",
			"listen":   fmt.Sprintf("127.0.0.1:%d", apiPort),
			"services": []string{"HandlerService", "StatsService", "RoutingService"},
		},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": map[string]any{
				"statsInboundUplink":    true,
				"statsInboundDownlink":  true,
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          routingRules,
		},
	}
	if dnsObj := BuildDNSObject(st.DNS, true); dnsObj != nil {
		cfg["dns"] = dnsObj
	}
	return cfg
}

// BuildDNSObject constructs an Xray-compatible "dns" configuration block.
// When localMode is true, https/quic/tcp schemes are rewritten to +local so the VPS resolves directly.
func BuildDNSObject(cfg model.DNSConfig, localMode bool) map[string]any {
	if !cfg.Enabled || len(cfg.Servers) == 0 {
		return nil
	}
	var servers []any
	for _, s := range cfg.Servers {
		if !s.Enabled {
			continue
		}
		addr := formatXrayDNSAddr(s, localMode)
		if addr == "" {
			continue
		}
		if len(s.Domains) > 0 {
			servers = append(servers, map[string]any{
				"address": addr,
				"domains": s.Domains,
			})
		} else {
			servers = append(servers, addr)
		}
	}
	if len(servers) == 0 {
		return nil
	}
	qs := cfg.QueryStrategy
	if qs == "" {
		qs = "UseIPv4"
	}
	return map[string]any{
		"queryStrategy":   qs,
		"disableCache":    cfg.DisableCache,
		"disableFallback": cfg.DisableFallback,
		"servers":         servers,
	}
}

func formatXrayDNSAddr(s model.DNSServer, localMode bool) string {
	addr := strings.TrimSpace(s.Address)
	if addr == "" {
		return ""
	}
	switch s.Protocol {
	case "doh":
		if localMode && strings.HasPrefix(addr, "https://") {
			return "https+local://" + strings.TrimPrefix(addr, "https://")
		}
		return addr
	case "doq":
		if localMode && strings.HasPrefix(addr, "quic://") {
			return "quic+local://" + strings.TrimPrefix(addr, "quic://")
		}
		return addr
	case "tcp":
		if localMode && strings.HasPrefix(addr, "tcp://") {
			return "tcp+local://" + strings.TrimPrefix(addr, "tcp://")
		}
		return addr
	case "dot":
		if strings.HasPrefix(addr, "tls://") {
			return addr
		}
		return "tls://" + addr
	case "udp":
		// Strip default :53 for clean Xray bare IP syntax
		a := strings.TrimPrefix(addr, "udp://")
		if strings.HasSuffix(a, ":53") {
			a = strings.TrimSuffix(a, ":53")
		}
		return a
	default:
		return addr
	}
}

func buildInbound(ib model.Inbound, st model.State) map[string]any {
	clients := make([]any, 0, len(st.Users))
	for _, u := range st.Users {
		if !u.Enabled {
			continue
		}
		if ib.Protocol == "hysteria" {
			clients = append(clients, map[string]any{
				"auth":  u.HY2Auth,
				"email": u.ID,
			})
			for _, ch := range st.Chains {
				if ch.Enabled && ch.Mode == "server" && ch.InboundID == ib.ID && userHasChain(u, ch.ID) {
					clients = append(clients, map[string]any{
						"auth":  crypto.DeriveAuth(u.HY2Auth, ch.ID),
						"email": fmt.Sprintf("%s@%s", u.ID, ch.ID),
					})
				}
			}
		} else {
			baseClient := map[string]any{
				"id":    u.UUID,
				"email": u.ID,
			}
			if ib.Flow != "" {
				baseClient["flow"] = ib.Flow
			}
			clients = append(clients, baseClient)
			for _, ch := range st.Chains {
				if ch.Enabled && ch.Mode == "server" && ch.InboundID == ib.ID && userHasChain(u, ch.ID) {
					c := map[string]any{
						"id":    crypto.DeriveCredential(u.UUID, ch.ID),
						"email": fmt.Sprintf("%s@%s", u.ID, ch.ID),
					}
					if ib.Flow != "" {
						c["flow"] = ib.Flow
					}
					clients = append(clients, c)
				}
			}
		}
	}

	settings := map[string]any{
		"clients": clients,
	}
	if ib.Protocol == "hysteria" {
		settings["version"] = 2
	} else {
		settings["decryption"] = "none"
	}

	stream := map[string]any{
		"network":  ib.Network,
		"security": ib.Security,
	}

	sni := ib.SNI
	if sni == "" {
		sni = st.Settings.SNI
	}

	switch ib.Security {
	case "reality":
		shortIDs := []string{st.Settings.RealityShortID, ""}
		rs := map[string]any{
			"show":        false,
			"dest":        sni + ":443",
			"xver":        0,
			"serverNames": []string{sni},
			"privateKey":  st.Settings.RealityPrivateKey,
			"publicKey":   st.Settings.RealityPublicKey,
			"shortIds":    shortIDs,
		}
		if ib.ID == "xhttp-h2" {
			rs["alpn"] = []string{"h2"}
		}
		stream["realitySettings"] = rs
	case "tls":
		alpn := []string{"h2", "http/1.1"}
		if ib.Protocol == "hysteria" || ib.ID == "xhttp-h3" {
			alpn = []string{"h3"}
		}
		stream["tlsSettings"] = map[string]any{
			"serverNames": []string{sni},
			"alpn":        alpn,
			"certificates": []any{
				map[string]any{
					"certificateFile": st.Settings.TLSCertPath,
					"keyFile":         st.Settings.TLSKeyPath,
				},
			},
		}
	}

	switch ib.Network {
	case "ws":
		stream["wsSettings"] = map[string]any{
			"path": ib.Path,
		}
	case "grpc":
		stream["grpcSettings"] = map[string]any{
			"serviceName": ib.ServiceName,
			"multiMode":   false,
		}
	case "xhttp":
		stream["xhttpSettings"] = map[string]any{
			"path": ib.Path,
			"mode": "auto",
		}
	}

	listen := ib.Listen
	if listen == "" {
		listen = "0.0.0.0"
	}

	if ib.Protocol != "hysteria" {
		stream["sockopt"] = map[string]any{
			"tcpNoDelay":           true,
			"tcpFastOpen":          true,
			"tcpKeepAliveIdle":     60,
			"tcpKeepAliveInterval": 15,
		}
	}

	return map[string]any{
		"tag":            "in-" + ib.ID,
		"listen":         listen,
		"port":           ib.Port,
		"protocol":       ib.Protocol,
		"settings":       settings,
		"streamSettings": stream,
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls", "quic"},
			"routeOnly":    true,
		},
	}
}

// BuildExitOutbound builds a flat Xray 26.12+ outbound object for an ExitNode.
func BuildExitOutbound(tag string, ex model.ExitNode, dialerProxy string) map[string]any {
	var ob map[string]any

	switch ex.Protocol {
	case "masque":
		// Built-in placeholder outbound (avoids deprecated freedom.domainStrategy in Xray 26.12+)
		ob = map[string]any{
			"tag":      tag,
			"protocol": "freedom",
			"settings": map[string]any{},
		}
	case "vless":
		settings := map[string]any{
			"address":    ex.Address,
			"port":       ex.Port,
			"id":         ex.Params["uuid"],
			"encryption": defaultVal(ex.Params["encryption"], "none"),
		}
		if f := ex.Params["flow"]; f != "" {
			settings["flow"] = f
		}
		stream := map[string]any{
			"network":  defaultVal(ex.Params["network"], "tcp"),
			"security": defaultVal(ex.Params["security"], "none"),
		}
		if ex.Params["security"] == "reality" {
			stream["realitySettings"] = map[string]any{
				"serverName":  ex.Params["sni"],
				"fingerprint": defaultVal(ex.Params["fp"], "chrome"),
				"publicKey":   ex.Params["pbk"],
				"shortId":     ex.Params["sid"],
			}
		} else if ex.Params["security"] == "tls" {
			tlsCfg := map[string]any{
				"serverName":  ex.Params["sni"],
				"fingerprint": defaultVal(ex.Params["fp"], "chrome"),
			}
			if alpnRaw := strings.TrimSpace(ex.Params["alpn"]); alpnRaw != "" {
				var alpn []string
				for _, part := range strings.Split(alpnRaw, ",") {
					if t := strings.TrimSpace(part); t != "" {
						alpn = append(alpn, t)
					}
				}
				if len(alpn) > 0 {
					tlsCfg["alpn"] = alpn
				}
			}
			if pin := cleanPinHex(firstNonEmpty(ex.Params["pinSHA256"], ex.Params["pcs"])); pin != "" {
				tlsCfg["pinnedPeerCertSha256"] = pin
			}
			stream["tlsSettings"] = tlsCfg
		}
		if ex.Params["network"] == "ws" {
			ws := map[string]any{"path": ex.Params["path"]}
			if h := ex.Params["host"]; h != "" {
				ws["headers"] = map[string]any{"Host": h}
			}
			stream["wsSettings"] = ws
		} else if ex.Params["network"] == "grpc" {
			stream["grpcSettings"] = map[string]any{
				"serviceName":          ex.Params["serviceName"],
				"multiMode":            false,
				"initial_windows_size": 65536,
			}
		} else if ex.Params["network"] == "xhttp" {
			mode := defaultVal(ex.Params["mode"], "auto")
			stream["xhttpSettings"] = map[string]any{
				"path": ex.Params["path"],
				"mode": mode,
			}
		}
		ob = map[string]any{
			"tag":            tag,
			"protocol":       "vless",
			"settings":       settings,
			"streamSettings": stream,
		}
	case "ss":
		ob = map[string]any{
			"tag":      tag,
			"protocol": "shadowsocks",
			"settings": map[string]any{
				"address":  ex.Address,
				"port":     ex.Port,
				"method":   defaultVal(ex.Params["method"], "aes-256-gcm"),
				"password": ex.Params["password"],
			},
		}
	case "hy2":
		tlsCfg := map[string]any{
			"serverName": defaultVal(ex.Params["sni"], ex.Address),
			"alpn":       []string{"h3"},
		}
		if pin := cleanPinHex(firstNonEmpty(ex.Params["pinSHA256"], ex.Params["pcs"])); pin != "" {
			tlsCfg["pinnedPeerCertSha256"] = pin
		}
		ob = map[string]any{
			"tag":      tag,
			"protocol": "hysteria",
			"settings": map[string]any{
				"version": 2,
				"address": ex.Address,
				"port":    ex.Port,
			},
			"streamSettings": map[string]any{
				"network":     "hysteria",
				"security":    "tls",
				"tlsSettings": tlsCfg,
				"hysteriaSettings": map[string]any{
					"version":         2,
					"auth":            ex.Params["auth"],
					"keepAlivePeriod": 10,
				},
				"finalmask": map[string]any{
					"quicParams": map[string]any{
						"congestion":      "bbr",
						"keepAlivePeriod": 10,
						"maxIdleTimeout":  60,
					},
				},
			},
		}
	case "trojan":
		stream := map[string]any{
			"network":  defaultVal(ex.Params["network"], "tcp"),
			"security": "tls",
			"tlsSettings": map[string]any{
				"serverName":  defaultVal(ex.Params["sni"], ex.Address),
				"fingerprint": defaultVal(ex.Params["fp"], "chrome"),
			},
		}
		ob = map[string]any{
			"tag":      tag,
			"protocol": "trojan",
			"settings": map[string]any{
				"address":  ex.Address,
				"port":     ex.Port,
				"password": ex.Params["password"],
			},
			"streamSettings": stream,
		}
	case "socks5":
		settings := map[string]any{
			"address": ex.Address,
			"port":    ex.Port,
		}
		if u := ex.Params["user"]; u != "" {
			settings["user"] = u
			settings["pass"] = ex.Params["password"]
		}
		ob = map[string]any{
			"tag":      tag,
			"protocol": "socks",
			"settings": settings,
		}
	case "wireguard":
		mtu := 1280
		if m, err := strconv.Atoi(ex.Params["mtu"]); err == nil && m > 0 {
			mtu = m
		}
		addrs := []string{"10.0.0.2/32"}
		if la := ex.Params["localAddress"]; la != "" {
			parts := strings.Split(la, ",")
			addrs = addrs[:0]
			for _, p := range parts {
				if t := strings.TrimSpace(p); t != "" {
					addrs = append(addrs, t)
				}
			}
		}
		peer := map[string]any{
			"publicKey": ex.Params["publicKey"],
			"endpoint":  fmt.Sprintf("%s:%d", ex.Address, ex.Port),
		}
		if psk := ex.Params["preSharedKey"]; psk != "" {
			peer["preSharedKey"] = psk
		}
		ob = map[string]any{
			"tag":      tag,
			"protocol": "wireguard",
			"settings": map[string]any{
				"secretKey": ex.Params["secretKey"],
				"address":   addrs,
				"mtu":       mtu,
				"peers":     []any{peer},
			},
		}
	default:
		return nil
	}

	isTCPOutbound := ex.Protocol == "ss" || ex.Protocol == "trojan" || ex.Protocol == "socks5" ||
		(ex.Protocol == "vless" && !strings.Contains(strings.ToLower(ex.Params["alpn"]), "h3"))
	if isTCPOutbound || dialerProxy != "" {
		ss, ok := ob["streamSettings"].(map[string]any)
		if !ok || ss == nil {
			ss = map[string]any{}
			ob["streamSettings"] = ss
		}
		sockopt, ok := ss["sockopt"].(map[string]any)
		if !ok || sockopt == nil {
			sockopt = map[string]any{}
			ss["sockopt"] = sockopt
		}
		if isTCPOutbound {
			sockopt["tcpNoDelay"] = true
			sockopt["tcpFastOpen"] = true
			sockopt["tcpKeepAliveIdle"] = 60
			sockopt["tcpKeepAliveInterval"] = 15
		}
		if dialerProxy != "" {
			sockopt["dialerProxy"] = dialerProxy
		}
	}
	return ob
}

func userHasChain(u model.User, chainID string) bool {
	for _, cid := range u.ChainIDs {
		if cid == chainID {
			return true
		}
	}
	return false
}

func defaultVal(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func cleanPinHex(pin string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pin), ":", ""))
}
