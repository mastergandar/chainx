package sub

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"chainx/internal/model"
)

func testState() (model.State, model.User) {
	u := model.User{
		ID:       "u1",
		Name:     "Owner",
		Token:    "cx_test",
		UUID:     "11111111-1111-4111-8111-111111111111",
		HY2Auth:  "hy2secret",
		ChainIDs: []string{"c-srv", "c-e2e"},
		Enabled:  true,
	}
	st := model.State{
		Settings: model.ServerSettings{
			ServerHost:       "1.2.3.4",
			ArgoDomain:       "edge.example.com",
			PreferredCDN:     "skk.moe",
			SNI:              "addons.mozilla.org",
			RealityPublicKey: "PUBKEY",
			RealityShortID:   "01020304",
			TLSCertSHA256:    "1fc00b46ac8c7dbf34a613a30dcfd414213ade58b61fb9e7b09bff1914a2c463",
			Fingerprint:      "chrome",
		},
		Inbounds: []model.Inbound{
			{ID: "vision", Name: "VLESS Reality Vision", Protocol: "vless", Port: 40001, Network: "tcp", Security: "reality", Flow: "xtls-rprx-vision", Enabled: true},
			{ID: "hy2", Name: "HY2", Protocol: "hysteria", Port: 40002, Network: "hysteria", Security: "tls", PortHopping: "52000:53000", Enabled: true},
			{ID: "ws", Name: "VLESS WS", Protocol: "vless", Port: 40004, Network: "ws", Security: "none", Path: "/cx-ws", Enabled: true},
		},
		Exits: []model.ExitNode{
			{ID: "de", Name: "DE-SS22", Protocol: "ss", Address: "10.0.0.1", Port: 41022, Region: "DE", Params: map[string]string{"method": "aes-256-gcm", "password": "pw"}},
		},
		Chains: []model.Chain{
			{ID: "c-srv", Name: "Gaming DE", Mode: "server", InboundID: "hy2", ExitIDs: []string{"de"}, Enabled: true},
			{ID: "c-e2e", Name: "E2E Vision", Mode: "e2e", InboundID: "vision", ExitIDs: []string{"de"}, Enabled: true},
		},
		Users: []model.User{u},
		DNS: model.DNSConfig{
			Enabled:       true,
			QueryStrategy: "UseIPv4",
			MihomoMode:    "fake-ip",
			Servers: []model.DNSServer{
				{ID: "d1", Name: "CF DoH", Protocol: "doh", Address: "https://1.1.1.1/dns-query", Role: "primary", Enabled: true},
				{ID: "d2", Name: "Quad9 DoT", Protocol: "dot", Address: "tls://dns.quad9.net:853", Role: "fallback", Enabled: true},
				{ID: "d3", Name: "CF UDP", Protocol: "udp", Address: "1.1.1.1:53", Role: "bootstrap", Enabled: true},
				{ID: "d4", Name: "Split", Protocol: "doh", Address: "https://dns.google/dns-query", Role: "primary", Domains: []string{"geosite:google"}, Enabled: true},
			},
		},
	}
	return st, u
}

func TestRenderMihomoFull_WithExternalExits(t *testing.T) {
	st, u := testState()
	out := RenderMihomoFull(st, u)
	for _, must := range []string{
		"dns:", "enhanced-mode: fake-ip", "default-nameserver:", "nameserver-policy:",
		"proxies:", "Auto-Best", "dialer-proxy:", "hysteria2", "Gaming DE [DE]",
		"Direct · DE-SS22 [DE]",
		"support-x25519mlkem768: true",
		"1F:C0:0B:46:AC:8C:7D:BF:34:A6:13:A3:0D:CF:D4:14:21:3A:DE:58:B6:1F:B9:E7:B0:9B:FF:19:14:A2:C4:63",
		"hop-interval: 30",
	} {
		if !strings.Contains(out, must) {
			t.Errorf("Mihomo YAML missing %q", must)
		}
	}
	// Local non-chain inbound names must NOT appear when external exits exist and IncludeLocalInbounds=false
	for _, forbidden := range []string{`name: "VLESS Reality Vision"`, `name: "HY2"`, `name: "VLESS WS"`} {
		if strings.Contains(out, forbidden) {
			t.Errorf("expected local inbound %q to be excluded when external exits exist", forbidden)
		}
	}
}

func TestRenderMihomoFull_SingleVPSLocalInbounds(t *testing.T) {
	st, u := testState()
	st.Exits = []model.ExitNode{{ID: "direct", Protocol: "direct", Builtin: true}}
	st.Chains = nil
	out := RenderMihomoFull(st, u)
	for _, must := range []string{`name: "VLESS Reality Vision"`, `name: "HY2"`, `name: "VLESS WS"`, "skk.moe", "max-early-data: 2560"} {
		if !strings.Contains(out, must) {
			t.Errorf("expected %q on single VPS without external exits", must)
		}
	}
}

func TestRenderXKeenMihomo(t *testing.T) {
	st, u := testState()
	out := RenderXKeenMihomo(st, u)
	for _, must := range []string{
		"tproxy-port: 1181",
		"redir-port: 1182",
		"zashboard",
		"external-controller: 0.0.0.0:9090",
		"dns:",
		"proxies:",
		"⛓Chains",
		"🎯Delta Force (EU)",
		"⚔️Path of Exile (EU)",
		"playdeltaforce.com",
		"pathofexile.com",
		"DST-PORT,6112",
		"DST-PORT,20481",
		"support-x25519mlkem768: true",
		"IP-CIDR,1.2.3.4/32,DIRECT,no-resolve",
		"IP-CIDR,10.0.0.1/32,DIRECT,no-resolve",
	} {
		if !strings.Contains(out, must) {
			t.Errorf("XKeen-Mihomo YAML missing %q", must)
		}
	}
}

func TestRenderXrayDNS(t *testing.T) {
	st, _ := testState()
	out, err := RenderXrayDNS(st)
	if err != nil {
		t.Fatalf("RenderXrayDNS error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !strings.Contains(out, "https://1.1.1.1/dns-query") || !strings.Contains(out, "tls://dns.quad9.net:853") {
		t.Errorf("unexpected 03_dns.json: %s", out)
	}
}

func TestRenderXrayOutbounds(t *testing.T) {
	st, u := testState()
	out, err := RenderXrayOutbounds(st, u)
	if err != nil {
		t.Fatalf("RenderXrayOutbounds error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !strings.Contains(out, "dialerProxy") {
		t.Error("expected dialerProxy for E2E chain")
	}
	if strings.Contains(out, `"vnext"`) {
		t.Error("04_outbounds.json must use flat VLESS settings without legacy vnext")
	}
}

func TestRenderURIBase64(t *testing.T) {
	st, u := testState()
	st.Exits[0].RawURI = "ss://YWVzLTI1Ni1nY206cHc=@10.0.0.1:41022#DE-SS22"
	b64 := RenderURIBase64(st, u)
	dec, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	text := string(dec)
	if !strings.Contains(text, "ss://") || !strings.Contains(text, "hysteria2://") {
		t.Errorf("unexpected URI list: %s", text)
	}
}

func TestWriteMihomoExit_XHTTPH3TLSFallback(t *testing.T) {
	var b strings.Builder
	writeMihomoExit(&b, model.ExitNode{
		ID:       "ex-rawip",
		Name:     "VLESS xHTTP H3 Raw",
		Protocol: "vless",
		Address:  "13.143.128.207",
		Port:     40006,
		Params: map[string]string{
			"uuid":     "11111111-1111-4111-8111-111111111111",
			"network":  "xhttp",
			"security": "tls",
			"sni":      "addons.mozilla.org",
			"alpn":     "h3",
			"path":     "/cx-xh3",
		},
	}, "Direct · H3 Raw", "")
	rawOut := b.String()
	for _, must := range []string{"skip-cert-verify: true", "alpn: [h3]", "mode: stream-up"} {
		if !strings.Contains(rawOut, must) {
			t.Errorf("raw IP xhttp-h3 exit missing %q:\n%s", must, rawOut)
		}
	}

	b.Reset()
	writeMihomoExit(&b, model.ExitNode{
		ID:       "ex-pinned",
		Name:     "VLESS xHTTP H3 Pinned",
		Protocol: "vless",
		Address:  "13.143.128.207",
		Port:     40006,
		Params: map[string]string{
			"uuid":      "11111111-1111-4111-8111-111111111111",
			"network":   "xhttp",
			"security":  "tls",
			"sni":       "addons.mozilla.org",
			"alpn":      "h3",
			"path":      "/cx-xh3",
			"pinSHA256": "1fc00b46ac8c7dbf34a613a30dcfd414213ade58b61fb9e7b09bff1914a2c463",
		},
	}, "Direct · H3 Pinned", "")
	pinnedOut := b.String()
	for _, must := range []string{
		"skip-cert-verify: false",
		"fingerprint: 1F:C0:0B:46:AC:8C:7D:BF:34:A6:13:A3:0D:CF:D4:14:21:3A:DE:58:B6:1F:B9:E7:B0:9B:FF:19:14:A2:C4:63",
		"alpn: [h3]",
		"mode: stream-up",
	} {
		if !strings.Contains(pinnedOut, must) {
			t.Errorf("pinned xhttp-h3 exit missing %q:\n%s", must, pinnedOut)
		}
	}
}

func TestRenderXKeenMihomo_DomainServerHost(t *testing.T) {
	st, u := testState()
	st.Settings.ServerHost = "ssk.automait.ru"
	st.Exits = append(st.Exits, model.ExitNode{
		ID:       "direct",
		Name:     "VPS Direct",
		Protocol: "direct",
		Address:  "2.26.79.35",
		Builtin:  true,
	})
	out := RenderXKeenMihomo(st, u)
	for _, must := range []string{
		"DOMAIN,ssk.automait.ru,DIRECT",
		"IP-CIDR,2.26.79.35/32,DIRECT,no-resolve",
		"proxy-server-nameserver:",
	} {
		if !strings.Contains(out, must) {
			t.Errorf("XKeen-Mihomo YAML missing %q:\n%s", must, out)
		}
	}
}
