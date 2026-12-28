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

func TestRenderMihomoFull(t *testing.T) {
	st, u := testState()
	out := RenderMihomoFull(st, u)
	for _, must := range []string{"dns:", "enhanced-mode: fake-ip", "default-nameserver:", "nameserver-policy:", "proxies:", "Auto-Best", "dialer-proxy:", "hysteria2", "Gaming DE [DE]", "skk.moe"} {
		if !strings.Contains(out, must) {
			t.Errorf("Mihomo YAML missing %q", must)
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
}

func TestRenderURIBase64(t *testing.T) {
	st, u := testState()
	b64 := RenderURIBase64(st, u)
	dec, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	text := string(dec)
	if !strings.Contains(text, "vless://") || !strings.Contains(text, "hysteria2://") {
		t.Errorf("unexpected URI list: %s", text)
	}
}
