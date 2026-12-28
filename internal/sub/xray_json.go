package sub

import (
	"encoding/json"
	"fmt"

	"chainx/internal/crypto"
	"chainx/internal/model"
	"chainx/internal/xray"
)

// RenderXrayDNS generates a ready-to-drop 03_dns.json fragment for XKeen-Xray.
func RenderXrayDNS(st model.State) (string, error) {
	dnsObj := xray.BuildDNSObject(st.DNS, false)
	if dnsObj == nil {
		dnsObj = map[string]any{
			"queryStrategy": "UseIPv4",
			"servers":       []string{"https://1.1.1.1/dns-query"},
		}
	}
	doc := map[string]any{"dns": dnsObj}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// RenderXrayOutbounds generates a ready-to-drop 04_outbounds.json fragment for XKeen-Xray.
func RenderXrayOutbounds(st model.State, u model.User) (string, error) {
	inboundMap := make(map[string]model.Inbound, len(st.Inbounds))
	for _, ib := range st.Inbounds {
		inboundMap[ib.ID] = ib
	}
	exitMap := make(map[string]model.ExitNode, len(st.Exits))
	for _, ex := range st.Exits {
		exitMap[ex.ID] = ex
	}

	var outbounds []any

	if shouldExportLocalInbounds(st) {
		for _, ib := range st.Inbounds {
			if !ib.Enabled {
				continue
			}
			outbounds = append(outbounds, buildXrayClientOutbound(
				"cx-"+ib.ID, st, ib, u.UUID, u.HY2Auth, "",
			))
		}
	} else {
		for _, ex := range externalExits(st) {
			if ob := xray.BuildExitOutbound("direct-"+ex.ID, ex, ""); ob != nil {
				outbounds = append(outbounds, ob)
			}
		}
	}

	// User chains
	for _, ch := range st.Chains {
		if !ch.Enabled || !hasChain(u, ch.ID) {
			continue
		}
		ib, ok := inboundMap[ch.InboundID]
		if !ok || !ib.Enabled {
			continue
		}
		if ch.Mode == "e2e" && len(ch.ExitIDs) > 0 {
			dialerTag := ""
			if ex, ok := exitMap[ch.ExitIDs[0]]; ok && ex.Protocol != "direct" && ex.Protocol != "masque" {
				dialerTag = "exit-" + ex.ID
				outbounds = append(outbounds, map[string]any{
					"tag":      dialerTag,
					"protocol": ex.Protocol,
					"settings": map[string]any{
						"address": ex.Address,
						"port":    ex.Port,
					},
				})
			}
			outbounds = append(outbounds, buildXrayClientOutbound(
				fmt.Sprintf("chain-%s-%s", ch.ID, ib.ID), st, ib, u.UUID, u.HY2Auth, dialerTag,
			))
		} else {
			outbounds = append(outbounds, buildXrayClientOutbound(
				fmt.Sprintf("chain-%s-%s", ch.ID, ib.ID),
				st,
				ib,
				crypto.DeriveCredential(u.UUID, ch.ID),
				crypto.DeriveAuth(u.HY2Auth, ch.ID),
				"",
			))
		}
	}

	outbounds = append(outbounds,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"},
	)

	doc := map[string]any{
		"outbounds": outbounds,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func buildXrayClientOutbound(tag string, st model.State, ib model.Inbound, uuid, hy2Auth, dialerProxy string) map[string]any {
	sni := defaultS(ib.SNI, st.Settings.SNI)
	fp := defaultS(st.Settings.Fingerprint, "chrome")
	server := st.Settings.ServerHost
	port := ib.Port

	var ob map[string]any
	if ib.Protocol == "hysteria" {
		tlsCfg := map[string]any{
			"serverName": sni,
			"alpn":       []string{"h3"},
		}
		if st.Settings.TLSCertSHA256 != "" {
			tlsCfg["pinnedPeerCertSha256"] = st.Settings.TLSCertSHA256
		}
		ob = map[string]any{
			"tag":      tag,
			"protocol": "hysteria",
			"settings": map[string]any{
				"version": 2,
				"address": server,
				"port":    port,
			},
			"streamSettings": map[string]any{
				"network":     "hysteria",
				"security":    "tls",
				"tlsSettings": tlsCfg,
				"hysteriaSettings": map[string]any{
					"version": 2,
					"auth":    hy2Auth,
				},
			},
		}
	} else {
		if ib.Network == "ws" && st.Settings.ArgoDomain != "" {
			server = defaultS(st.Settings.PreferredCDN, st.Settings.ArgoDomain)
			port = 443
			sni = st.Settings.ArgoDomain
		}
		settings := map[string]any{
			"address":    server,
			"port":       port,
			"id":         uuid,
			"encryption": "none",
		}
		if ib.Flow != "" {
			settings["flow"] = ib.Flow
		}
		stream := map[string]any{
			"network":  ib.Network,
			"security": ib.Security,
		}
		if ib.Security == "reality" {
			stream["realitySettings"] = map[string]any{
				"serverName":  sni,
				"fingerprint": fp,
				"publicKey":   st.Settings.RealityPublicKey,
				"shortId":     st.Settings.RealityShortID,
			}
		} else if ib.Security == "tls" {
			tlsCfg := map[string]any{
				"serverName":  sni,
				"fingerprint": fp,
			}
			if st.Settings.TLSCertSHA256 != "" {
				tlsCfg["pinnedPeerCertSha256"] = st.Settings.TLSCertSHA256
			}
			stream["tlsSettings"] = tlsCfg
		} else if ib.Network == "ws" && st.Settings.ArgoDomain != "" {
			stream["security"] = "tls"
			stream["tlsSettings"] = map[string]any{
				"serverName":  sni,
				"fingerprint": fp,
			}
		}
		switch ib.Network {
		case "ws":
			stream["wsSettings"] = map[string]any{
				"path":    ib.Path,
				"headers": map[string]any{"Host": sni},
			}
		case "grpc":
			stream["grpcSettings"] = map[string]any{
				"serviceName": ib.ServiceName,
			}
		case "xhttp":
			stream["xhttpSettings"] = map[string]any{
				"path": ib.Path,
			}
		}
		ob = map[string]any{
			"tag":            tag,
			"protocol":       "vless",
			"settings":       settings,
			"streamSettings": stream,
		}
	}

	if dialerProxy != "" {
		ss := ob["streamSettings"].(map[string]any)
		ss["sockopt"] = map[string]any{
			"dialerProxy": dialerProxy,
		}
	}
	return ob
}
