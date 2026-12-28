package parser

import (
	"encoding/base64"
	"testing"

	"chainx/internal/model"
)

func TestParseURI_AllFormats(t *testing.T) {
	ssCred := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secretpass"))

	cases := []struct {
		name     string
		input    string
		wantProt string
		wantHost string
		wantPort int
		wantUDP  model.UDPQuality
	}{
		{
			name:     "vless reality vision",
			input:    "vless://11111111-1111-4111-8111-111111111111@45.88.12.90:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=addons.mozilla.org&fp=chrome&pbk=TESTPBK&sid=01020304&type=tcp#NL-Amsterdam",
			wantProt: "vless",
			wantHost: "45.88.12.90",
			wantPort: 443,
			wantUDP:  model.UDPQualityXUDP,
		},
		{
			name:     "vless ws cdn",
			input:    "vless://11111111-1111-4111-8111-111111111111@edge.example.com:443?security=tls&type=ws&path=/ws#CF-Edge",
			wantProt: "vless",
			wantHost: "edge.example.com",
			wantPort: 443,
			wantUDP:  model.UDPQualityTCP,
		},
		{
			name:     "hysteria2",
			input:    "hy2://mypw@91.199.4.12:4433?sni=addons.mozilla.org&insecure=1&mport=50000-51000#FI-Helsinki",
			wantProt: "hy2",
			wantHost: "91.199.4.12",
			wantPort: 4433,
			wantUDP:  model.UDPQualityNative,
		},
		{
			name:     "shadowsocks sip002",
			input:    "ss://" + ssCred + "@185.10.20.30:8388#DE-Frankfurt",
			wantProt: "ss",
			wantHost: "185.10.20.30",
			wantPort: 8388,
			wantUDP:  model.UDPQualityNative,
		},
		{
			name:     "shadowsocks 2022 plain",
			input:    "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==@185.10.20.31:41022#DE-SS22",
			wantProt: "ss",
			wantHost: "185.10.20.31",
			wantPort: 41022,
			wantUDP:  model.UDPQualityNative,
		},
		{
			name:     "trojan",
			input:    "trojan://trpass@10.20.30.40:443?sni=example.com#TR-Node",
			wantProt: "trojan",
			wantHost: "10.20.30.40",
			wantPort: 443,
			wantUDP:  model.UDPQualityXUDP,
		},
		{
			name:     "socks5 with auth",
			input:    "socks5://user:pass@192.0.2.44:1080#PL-Res",
			wantProt: "socks5",
			wantHost: "192.0.2.44",
			wantPort: 1080,
			wantUDP:  model.UDPQualityTCP,
		},
		{
			name: "wireguard ini",
			input: `[Interface]
PrivateKey = PRIVKEY123=
Address = 10.0.0.2/32
MTU = 1280

[Peer]
PublicKey = PUBKEY456=
Endpoint = 198.51.100.5:51820`,
			wantProt: "wireguard",
			wantHost: "198.51.100.5",
			wantPort: 51820,
			wantUDP:  model.UDPQualityNative,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseURI(tc.input)
			if err != nil {
				t.Fatalf("ParseURI failed: %v", err)
			}
			if got.Protocol != tc.wantProt {
				t.Errorf("protocol = %q, want %q", got.Protocol, tc.wantProt)
			}
			if got.Address != tc.wantHost {
				t.Errorf("address = %q, want %q", got.Address, tc.wantHost)
			}
			if got.Port != tc.wantPort {
				t.Errorf("port = %d, want %d", got.Port, tc.wantPort)
			}
			if got.UDPQuality != tc.wantUDP {
				t.Errorf("udpQuality = %q, want %q", got.UDPQuality, tc.wantUDP)
			}
		})
	}
}

func TestParseURI_Invalid(t *testing.T) {
	invalids := []string{
		"",
		"http://example.com",
		"vless://@host:443",
		"hy2://host:443",
		"ss://notvalid",
	}
	for _, raw := range invalids {
		if _, err := ParseURI(raw); err == nil {
			t.Errorf("expected error for %q, got nil", raw)
		}
	}
}
