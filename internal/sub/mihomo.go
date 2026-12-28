package sub

import (
	"fmt"
	"strings"

	"chainx/internal/crypto"
	"chainx/internal/model"
)

// RenderMihomoProvider generates a Mihomo/Clash.Meta proxy-provider YAML for the given user.
func RenderMihomoProvider(st model.State, u model.User) string {
	var b strings.Builder
	b.WriteString("# ChainX proxy-provider (Mihomo / XKeen-Mihomo)\n")
	b.WriteString("proxies:\n")

	exitMap := make(map[string]model.ExitNode, len(st.Exits))
	for _, ex := range st.Exits {
		exitMap[ex.ID] = ex
	}
	inboundMap := make(map[string]model.Inbound, len(st.Inbounds))
	for _, ib := range st.Inbounds {
		inboundMap[ib.ID] = ib
	}

	// Base direct ingress proxies (6 protocols)
	for _, ib := range st.Inbounds {
		if !ib.Enabled {
			continue
		}
		writeMihomoProxy(&b, st, ib, ib.Name, u.UUID, u.HY2Auth, "")
	}

	// Chain entries assigned to this user
	for _, ch := range st.Chains {
		if !ch.Enabled || !hasChain(u, ch.ID) {
			continue
		}
		ib, ok := inboundMap[ch.InboundID]
		if !ok || !ib.Enabled {
			continue
		}
		label := ch.Name
		if ch.Mode == "e2e" && len(ch.ExitIDs) > 0 {
			ex, ok := exitMap[ch.ExitIDs[0]]
			if !ok {
				continue
			}
			// Emit the exit node itself so dialer-proxy can reference it
			exitName := "Exit: " + ex.Name
			writeMihomoExit(&b, ex, exitName, "")
			dialer := exitName
			if len(ch.ExitIDs) >= 2 {
				if ex2, ok := exitMap[ch.ExitIDs[1]]; ok {
					exit2Name := "Exit2: " + ex2.Name
					writeMihomoExit(&b, ex2, exit2Name, exitName)
					dialer = exit2Name
				}
			}
			writeMihomoProxy(&b, st, ib, label, u.UUID, u.HY2Auth, dialer)
		} else {
			if len(ch.ExitIDs) > 0 {
				if ex, ok := exitMap[ch.ExitIDs[0]]; ok && ex.Region != "" {
					label = fmt.Sprintf("%s [%s]", ch.Name, ex.Region)
				}
			}
			writeMihomoProxy(&b, st, ib, label,
				crypto.DeriveCredential(u.UUID, ch.ID),
				crypto.DeriveAuth(u.HY2Auth, ch.ID),
				"")
		}
	}

	return b.String()
}

// RenderMihomoFull generates a complete Mihomo config.yaml with DNS, Auto-Best, and Chains groups.
func RenderMihomoFull(st model.State, u model.User) string {
	var b strings.Builder
	writeMihomoDNS(&b, st.DNS)
	b.WriteString(RenderMihomoProvider(st, u))

	var allNames []string
	var chainNames []string
	for _, ib := range st.Inbounds {
		if ib.Enabled {
			allNames = append(allNames, ib.Name)
		}
	}
	exitMap := make(map[string]model.ExitNode, len(st.Exits))
	for _, ex := range st.Exits {
		exitMap[ex.ID] = ex
	}
	for _, ch := range st.Chains {
		if !ch.Enabled || !hasChain(u, ch.ID) {
			continue
		}
		label := ch.Name
		if ch.Mode == "server" && len(ch.ExitIDs) > 0 {
			if ex, ok := exitMap[ch.ExitIDs[0]]; ok && ex.Region != "" {
				label = fmt.Sprintf("%s [%s]", ch.Name, ex.Region)
			}
		}
		chainNames = append(chainNames, label)
		allNames = append(allNames, label)
	}

	b.WriteString("\nproxy-groups:\n")
	b.WriteString("  - name: \"🚀 Auto-Best\"\n")
	b.WriteString("    type: url-test\n")
	b.WriteString("    url: https://www.gstatic.com/generate_204\n")
	b.WriteString("    interval: 180\n")
	b.WriteString("    tolerance: 40\n")
	b.WriteString("    proxies:\n")
	for _, n := range allNames {
		fmt.Fprintf(&b, "      - %q\n", n)
	}

	if len(chainNames) > 0 {
		b.WriteString("\n  - name: \"⛓ Chains\"\n")
		b.WriteString("    type: select\n")
		b.WriteString("    proxies:\n")
		for _, n := range chainNames {
			fmt.Fprintf(&b, "      - %q\n", n)
		}
	}

	b.WriteString("\n  - name: \"Proxy\"\n")
	b.WriteString("    type: select\n")
	b.WriteString("    proxies:\n")
	b.WriteString("      - \"🚀 Auto-Best\"\n")
	if len(chainNames) > 0 {
		b.WriteString("      - \"⛓ Chains\"\n")
	}
	for _, n := range allNames {
		fmt.Fprintf(&b, "      - %q\n", n)
	}
	b.WriteString("      - DIRECT\n")

	b.WriteString("\nrules:\n")
	b.WriteString("  - GEOIP,LAN,DIRECT,no-resolve\n")
	b.WriteString("  - MATCH,Proxy\n")
	return b.String()
}

func writeMihomoDNS(b *strings.Builder, cfg model.DNSConfig) {
	if !cfg.Enabled || len(cfg.Servers) == 0 {
		return
	}
	var bootstrap, primary, fallback []string
	type policyEntry struct {
		domains []string
		addr    string
	}
	var policies []policyEntry

	for _, s := range cfg.Servers {
		if !s.Enabled {
			continue
		}
		addr := strings.TrimSpace(s.Address)
		if addr == "" {
			continue
		}
		if s.Protocol == "udp" && strings.HasSuffix(addr, ":53") {
			addr = strings.TrimSuffix(addr, ":53")
		}
		if len(s.Domains) > 0 {
			policies = append(policies, policyEntry{domains: s.Domains, addr: addr})
			continue
		}
		switch s.Role {
		case "bootstrap":
			bootstrap = append(bootstrap, addr)
		case "fallback":
			fallback = append(fallback, addr)
		default:
			primary = append(primary, addr)
		}
	}
	if len(bootstrap) == 0 && len(primary) == 0 && len(fallback) == 0 && len(policies) == 0 {
		return
	}

	ipv6 := cfg.QueryStrategy != "UseIPv4"
	mode := cfg.MihomoMode
	if mode == "" {
		mode = "fake-ip"
	}
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	fmt.Fprintf(b, "  ipv6: %v\n", ipv6)
	fmt.Fprintf(b, "  enhanced-mode: %s\n", mode)
	if len(bootstrap) > 0 {
		b.WriteString("  default-nameserver:\n")
		for _, a := range bootstrap {
			fmt.Fprintf(b, "    - %q\n", a)
		}
	}
	if len(primary) > 0 {
		b.WriteString("  nameserver:\n")
		for _, a := range primary {
			fmt.Fprintf(b, "    - %q\n", a)
		}
	}
	if len(fallback) > 0 {
		b.WriteString("  fallback:\n")
		for _, a := range fallback {
			fmt.Fprintf(b, "    - %q\n", a)
		}
	}
	if len(policies) > 0 {
		b.WriteString("  nameserver-policy:\n")
		for _, pe := range policies {
			for _, d := range pe.domains {
				fmt.Fprintf(b, "    %q: %q\n", d, pe.addr)
			}
		}
	}
	b.WriteString("\n")
}

func writeMihomoProxy(b *strings.Builder, st model.State, ib model.Inbound, name, uuid, hy2Auth, dialerProxy string) {
	server := st.Settings.ServerHost
	port := ib.Port
	sni := ib.SNI
	if sni == "" {
		sni = st.Settings.SNI
	}
	fp := st.Settings.Fingerprint
	if fp == "" {
		fp = "chrome"
	}

	fmt.Fprintf(b, "  - name: %q\n", name)
	if ib.Protocol == "hysteria" {
		b.WriteString("    type: hysteria2\n")
		fmt.Fprintf(b, "    server: %s\n", server)
		fmt.Fprintf(b, "    port: %d\n", port)
		if ib.PortHopping != "" {
			fmt.Fprintf(b, "    ports: %s\n", strings.ReplaceAll(ib.PortHopping, ":", "-"))
		}
		fmt.Fprintf(b, "    password: %s\n", hy2Auth)
		fmt.Fprintf(b, "    sni: %s\n", sni)
		if st.Settings.TLSCertSHA256 != "" {
			fmt.Fprintf(b, "    fingerprint: %s\n", st.Settings.TLSCertSHA256)
		}
		b.WriteString("    skip-cert-verify: true\n")
		b.WriteString("    udp: true\n")
	} else {
		b.WriteString("    type: vless\n")
		if ib.Network == "ws" && st.Settings.ArgoDomain != "" {
			fmt.Fprintf(b, "    server: %s\n", defaultS(st.Settings.PreferredCDN, st.Settings.ArgoDomain))
			b.WriteString("    port: 443\n")
			sni = st.Settings.ArgoDomain
		} else {
			fmt.Fprintf(b, "    server: %s\n", server)
			fmt.Fprintf(b, "    port: %d\n", port)
		}
		fmt.Fprintf(b, "    uuid: %s\n", uuid)
		b.WriteString("    udp: true\n")
		if ib.Flow != "" {
			fmt.Fprintf(b, "    flow: %s\n", ib.Flow)
		}
		b.WriteString("    tls: true\n")
		fmt.Fprintf(b, "    servername: %s\n", sni)
		fmt.Fprintf(b, "    client-fingerprint: %s\n", fp)
		if ib.Security == "reality" {
			b.WriteString("    reality-opts:\n")
			fmt.Fprintf(b, "      public-key: %s\n", st.Settings.RealityPublicKey)
			fmt.Fprintf(b, "      short-id: %s\n", st.Settings.RealityShortID)
		}
		if ib.ID == "xhttp-h3" {
			b.WriteString("    skip-cert-verify: true\n")
			b.WriteString("    alpn: [h3]\n")
		}
		switch ib.Network {
		case "ws":
			b.WriteString("    network: ws\n")
			b.WriteString("    ws-opts:\n")
			fmt.Fprintf(b, "      path: %q\n", ib.Path)
			fmt.Fprintf(b, "      headers:\n        Host: %s\n", sni)
		case "grpc":
			b.WriteString("    network: grpc\n")
			b.WriteString("    grpc-opts:\n")
			fmt.Fprintf(b, "      grpc-service-name: %q\n", ib.ServiceName)
		case "xhttp":
			b.WriteString("    network: xhttp\n")
			b.WriteString("    xhttp-opts:\n")
			fmt.Fprintf(b, "      path: %q\n", ib.Path)
		}
	}
	if dialerProxy != "" {
		fmt.Fprintf(b, "    dialer-proxy: %q\n", dialerProxy)
	}
}

func writeMihomoExit(b *strings.Builder, ex model.ExitNode, name, dialerProxy string) {
	if ex.Protocol == "direct" || ex.Protocol == "masque" {
		return
	}
	fmt.Fprintf(b, "  - name: %q\n", name)
	switch ex.Protocol {
	case "ss":
		b.WriteString("    type: ss\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		fmt.Fprintf(b, "    cipher: %s\n", defaultS(ex.Params["method"], "aes-256-gcm"))
		fmt.Fprintf(b, "    password: %q\n", ex.Params["password"])
		b.WriteString("    udp: true\n")
	case "hy2":
		b.WriteString("    type: hysteria2\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		fmt.Fprintf(b, "    password: %q\n", ex.Params["auth"])
		fmt.Fprintf(b, "    sni: %s\n", defaultS(ex.Params["sni"], ex.Address))
		b.WriteString("    udp: true\n")
	case "vless":
		b.WriteString("    type: vless\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		fmt.Fprintf(b, "    uuid: %s\n", ex.Params["uuid"])
		b.WriteString("    udp: true\n")
		if f := ex.Params["flow"]; f != "" {
			fmt.Fprintf(b, "    flow: %s\n", f)
		}
		if ex.Params["security"] == "reality" || ex.Params["security"] == "tls" {
			b.WriteString("    tls: true\n")
			fmt.Fprintf(b, "    servername: %s\n", defaultS(ex.Params["sni"], ex.Address))
		}
		if ex.Params["security"] == "reality" {
			b.WriteString("    reality-opts:\n")
			fmt.Fprintf(b, "      public-key: %s\n", ex.Params["pbk"])
			fmt.Fprintf(b, "      short-id: %s\n", ex.Params["sid"])
		}
	case "trojan":
		b.WriteString("    type: trojan\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		fmt.Fprintf(b, "    password: %q\n", ex.Params["password"])
		fmt.Fprintf(b, "    sni: %s\n", defaultS(ex.Params["sni"], ex.Address))
		b.WriteString("    udp: true\n")
	case "socks5":
		b.WriteString("    type: socks5\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		if u := ex.Params["user"]; u != "" {
			fmt.Fprintf(b, "    username: %q\n", u)
			fmt.Fprintf(b, "    password: %q\n", ex.Params["password"])
		}
	case "wireguard":
		b.WriteString("    type: wireguard\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		fmt.Fprintf(b, "    private-key: %s\n", ex.Params["secretKey"])
		fmt.Fprintf(b, "    public-key: %s\n", ex.Params["publicKey"])
		b.WriteString("    udp: true\n")
	}
	if dialerProxy != "" {
		fmt.Fprintf(b, "    dialer-proxy: %q\n", dialerProxy)
	}
}

func hasChain(u model.User, chainID string) bool {
	for _, cid := range u.ChainIDs {
		if cid == chainID {
			return true
		}
	}
	return false
}

func defaultS(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
