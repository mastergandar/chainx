package xray

import (
	"encoding/json"
	"testing"

	"chainx/internal/model"
)

func TestBuildConfig_SixInboundsAndTwoHopChain(t *testing.T) {
	st := model.State{
		Settings: model.ServerSettings{
			ServerHost:        "1.2.3.4",
			XrayAPIPort:       40999,
			SNI:               "addons.mozilla.org",
			RealityPrivateKey: "PRIV",
			RealityPublicKey:  "PUB",
			RealityShortID:    "01020304",
			TLSCertPath:       "/tmp/cert.pem",
			TLSKeyPath:        "/tmp/key.pem",
		},
		Inbounds: []model.Inbound{
			{ID: "vision", Protocol: "vless", Port: 40001, Listen: "0.0.0.0", Network: "tcp", Security: "reality", Flow: "xtls-rprx-vision", Enabled: true},
			{ID: "hy2", Protocol: "hysteria", Port: 40002, Listen: "0.0.0.0", Network: "hysteria", Security: "tls", Enabled: true},
			{ID: "grpc", Protocol: "vless", Port: 40003, Listen: "0.0.0.0", Network: "grpc", Security: "reality", ServiceName: "cx-grpc", Enabled: true},
			{ID: "ws", Protocol: "vless", Port: 40004, Listen: "127.0.0.1", Network: "ws", Security: "none", Path: "/cx-ws", Enabled: true},
			{ID: "xhttp-h2", Protocol: "vless", Port: 40005, Listen: "0.0.0.0", Network: "xhttp", Security: "reality", Path: "/cx-xh2", Enabled: true},
			{ID: "xhttp-h3", Protocol: "vless", Port: 40006, Listen: "0.0.0.0", Network: "xhttp", Security: "tls", Path: "/cx-xh3", Enabled: true},
		},
		Exits: []model.ExitNode{
			{ID: "direct", Protocol: "direct"},
			{ID: "de", Name: "DE", Protocol: "ss", Address: "10.0.0.1", Port: 41022, Params: map[string]string{"method": "aes-256-gcm", "password": "pw"}},
			{ID: "nl", Name: "NL", Protocol: "vless", Address: "10.0.0.2", Port: 443, Params: map[string]string{"uuid": "u1", "network": "tcp", "security": "reality", "pbk": "p", "sni": "example.com"}},
			{ID: "h3ex", Name: "H3Exit", Protocol: "vless", Address: "10.0.0.3", Port: 40006, Params: map[string]string{"uuid": "u2", "network": "xhttp", "security": "tls", "sni": "addons.mozilla.org", "alpn": "h3", "pinSHA256": "1F:C0:0B:46:AC:8C:7D:BF:34:A6:13:A3:0D:CF:D4:14:21:3A:DE:58:B6:1F:B9:E7:B0:9B:FF:19:14:A2:C4:63", "path": "/cx-xh3"}},
			{ID: "hy2ex", Name: "HY2Exit", Protocol: "hy2", Address: "10.0.0.5", Port: 40002, Params: map[string]string{"auth": "pw", "sni": "addons.mozilla.org", "pinSHA256": "1F:C0:0B:46:AC:8C:7D:BF:34:A6:13:A3:0D:CF:D4:14:21:3A:DE:58:B6:1F:B9:E7:B0:9B:FF:19:14:A2:C4:63"}},
			{ID: "grpcex", Name: "GRPCExit", Protocol: "vless", Address: "10.0.0.4", Port: 40003, Params: map[string]string{"uuid": "u3", "network": "grpc", "security": "reality", "pbk": "p", "sni": "addons.mozilla.org", "serviceName": "cx-grpc"}},
		},
		Chains: []model.Chain{
			{ID: "c1", Name: "1hop", Mode: "server", InboundID: "hy2", ExitIDs: []string{"de"}, Enabled: true},
			{ID: "c2", Name: "2hop", Mode: "server", InboundID: "vision", ExitIDs: []string{"de", "nl"}, Enabled: true},
		},
		Users: []model.User{
			{ID: "u1", Name: "Me", UUID: "11111111-1111-4111-8111-111111111111", HY2Auth: "auth1", ChainIDs: []string{"c1", "c2"}, Enabled: true},
		},
		DNS: model.DNSConfig{
			Enabled:       true,
			QueryStrategy: "UseIPv4",
			Servers: []model.DNSServer{
				{ID: "d1", Protocol: "doh", Address: "https://1.1.1.1/dns-query", Enabled: true},
				{ID: "d2", Protocol: "dot", Address: "tls://dns.quad9.net:853", Enabled: true},
				{ID: "d3", Protocol: "udp", Address: "1.1.1.1:53", Enabled: true},
			},
		},
	}

	cfg := BuildConfig(st)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("empty config JSON")
	}

	dnsCfg, ok := cfg["dns"].(map[string]any)
	if !ok {
		t.Fatal("expected dns section in Xray config")
	}
	servers := dnsCfg["servers"].([]any)
	if len(servers) != 3 {
		t.Fatalf("len(dns.servers) = %d, want 3", len(servers))
	}
	if servers[0] != "https+local://1.1.1.1/dns-query" {
		t.Errorf("servers[0] = %v, want https+local://1.1.1.1/dns-query", servers[0])
	}
	if servers[1] != "tls://dns.quad9.net:853" {
		t.Errorf("servers[1] = %v, want tls://dns.quad9.net:853", servers[1])
	}
	if servers[2] != "1.1.1.1" {
		t.Errorf("servers[2] = %v, want 1.1.1.1", servers[2])
	}

	api := cfg["api"].(map[string]any)
	if api["listen"] != "127.0.0.1:40999" {
		t.Errorf("api.listen = %v, want 127.0.0.1:40999", api["listen"])
	}

	inbounds := cfg["inbounds"].([]any)
	// 1 api-in + 6 protocol inbounds = 7
	if len(inbounds) != 7 {
		t.Errorf("len(inbounds) = %d, want 7", len(inbounds))
	}
	foundH3Inbound := false
	for _, item := range inbounds {
		ib := item.(map[string]any)
		if ib["tag"] == "in-xhttp-h3" {
			foundH3Inbound = true
			ss := ib["streamSettings"].(map[string]any)
			xs := ss["xhttpSettings"].(map[string]any)
			if xs["mode"] != "auto" {
				t.Errorf("in-xhttp-h3 xhttpSettings.mode = %v, want auto", xs["mode"])
			}
			sn := ib["sniffing"].(map[string]any)
			if sn["routeOnly"] != true {
				t.Errorf("in-xhttp-h3 sniffing.routeOnly = %v, want true", sn["routeOnly"])
			}
		}
	}
	if !foundH3Inbound {
		t.Error("expected inbound in-xhttp-h3")
	}

	// Verify 2-hop derived outbound has dialerProxy and xhttp-h3 exit keeps allowInsecure+alpn
	outbounds := cfg["outbounds"].([]any)
	foundDialer := false
	foundH3 := false
	foundGRPC := false
	foundHY2 := false
	foundDirectOpt := false
	for _, item := range outbounds {
		ob := item.(map[string]any)
		if ob["tag"] == "direct" {
			ss := ob["streamSettings"].(map[string]any)
			so := ss["sockopt"].(map[string]any)
			if so["tcpNoDelay"] == true && so["tcpFastOpen"] == true {
				foundDirectOpt = true
			}
		}
		if ob["tag"] == "exit-hy2ex" {
			ss := ob["streamSettings"].(map[string]any)
			fm := ss["finalmask"].(map[string]any)
			qp := fm["quicParams"].(map[string]any)
			if qp["keepAlivePeriod"] == 10 && qp["maxIdleTimeout"] == 60 {
				foundHY2 = true
			}
		}
		if ob["tag"] == "exit-grpcex" {
			ss := ob["streamSettings"].(map[string]any)
			gs := ss["grpcSettings"].(map[string]any)
			_, hasPermit := gs["permit_without_stream"]
			if gs["multiMode"] == false && gs["initial_windows_size"] == 65536 && !hasPermit {
				foundGRPC = true
			}
		}
		if ob["tag"] == "chain-c2-hop2" {
			ss := ob["streamSettings"].(map[string]any)
			sockopt := ss["sockopt"].(map[string]any)
			if sockopt["dialerProxy"] == "exit-de" {
				foundDialer = true
			}
		}
		if ob["tag"] == "exit-h3ex" {
			ss := ob["streamSettings"].(map[string]any)
			tlsCfg := ss["tlsSettings"].(map[string]any)
			if tlsCfg["pinnedPeerCertSha256"] == "1fc00b46ac8c7dbf34a613a30dcfd414213ade58b61fb9e7b09bff1914a2c463" {
				foundH3 = true
			}
			if _, hasInsecure := tlsCfg["allowInsecure"]; hasInsecure {
				t.Error("exit-h3ex must not use removed allowInsecure")
			}
		}
		if ob["protocol"] == "blackhole" {
			t.Error("did not expect unused blackhole outbound")
		}
	}
	if !foundDialer {
		t.Error("expected derived outbound chain-c2-hop2 with sockopt.dialerProxy=exit-de")
	}
	if !foundH3 {
		t.Error("expected exit-h3ex outbound with tlsSettings.allowInsecure=true")
	}
	if !foundGRPC {
		t.Error("expected exit-grpcex outbound with grpcSettings multiMode=false, initial_windows_size=65536, and no permit_without_stream")
	}
	if !foundHY2 {
		t.Error("expected exit-hy2ex outbound with finalmask.quicParams keepAlivePeriod=10, maxIdleTimeout=60")
	}
	if !foundDirectOpt {
		t.Error("expected direct outbound with streamSettings.sockopt tcpNoDelay=true and tcpFastOpen=true")
	}
	// Ensure no removed legacy vnext/servers wrappers remain (Xray 26.12+)
	for _, item := range outbounds {
		ob := item.(map[string]any)
		settings, ok := ob["settings"].(map[string]any)
		if !ok {
			continue
		}
		if _, hasVnext := settings["vnext"]; hasVnext {
			t.Errorf("outbound %v must not use legacy settings.vnext", ob["tag"])
		}
		if _, hasServers := settings["servers"]; hasServers {
			t.Errorf("outbound %v must not use legacy settings.servers", ob["tag"])
		}
	}
}
