package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"chainx/internal/crypto"
	"chainx/internal/model"
)

// Store manages persisted ChainX state with atomic JSON writes.
type Store struct {
	mu          sync.RWMutex
	path        string
	state       model.State
	initialPass string
}

// Config controls store initialization.
type Config struct {
	DataDir      string
	PanelPort    int
	XrayAPIPort  int
	XrayBin      string
	ServerHost   string
	ArgoDomain   string
	PreferredCDN string
	AdminPass    string
	SeedDemo     bool
}

// persistedState keeps server secrets in chainx.json while model.ServerSettings omits them from API JSON.
type persistedState struct {
	model.State
	AdminPasswordHash string `json:"adminPasswordHash"`
	RealityPrivateKey string `json:"realityPrivateKey"`
}

// Open loads existing chainx.json or initializes a fresh state with generated Reality/TLS keys.
func Open(cfg Config) (*Store, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "/opt/chainx/data"
	}
	if cfg.PanelPort <= 0 {
		cfg.PanelPort = 48080
	}
	if cfg.XrayAPIPort <= 0 {
		cfg.XrayAPIPort = 40999
	}
	if cfg.XrayBin == "" {
		cfg.XrayBin = "/opt/chainx/bin/xray"
	}
	if cfg.ServerHost == "" {
		cfg.ServerHost = "127.0.0.1"
	}
	if cfg.PreferredCDN == "" {
		cfg.PreferredCDN = "skk.moe"
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	statePath := filepath.Join(cfg.DataDir, "chainx.json")
	s := &Store{path: statePath}

	if data, err := os.ReadFile(statePath); err == nil {
		var ps persistedState
		if err := json.Unmarshal(data, &ps); err != nil {
			return nil, fmt.Errorf("parse %s: %w", statePath, err)
		}
		s.state = ps.State
		s.state.Settings.AdminPasswordHash = ps.AdminPasswordHash
		s.state.Settings.RealityPrivateKey = ps.RealityPrivateKey
		if cfg.XrayBin != "" {
			s.state.Settings.XrayBin = cfg.XrayBin
		}
		s.state.Settings.DataDir = cfg.DataDir
		if len(s.state.DNS.Servers) == 0 {
			s.state.DNS = DefaultDNSConfig()
		}
		if s.state.Settings.XrayLogLevel == "" {
			s.state.Settings.XrayLogLevel = "warning"
		}
		if s.state.Settings.TLSCertPath != "" {
			if info := crypto.InspectCert(s.state.Settings.TLSCertPath); info.Exists && info.SHA256 != "" {
				s.state.Settings.TLSCertSHA256 = info.SHA256
			}
		}
		return s, nil
	}

	// Fresh initialization
	priv, pub, err := crypto.GenerateRealityKeypair()
	if err != nil {
		return nil, err
	}
	certPath := filepath.Join(cfg.DataDir, "cert", "cert.pem")
	keyPath := filepath.Join(cfg.DataDir, "cert", "key.pem")
	sni := "addons.mozilla.org"
	certFP, err := crypto.EnsureSelfSignedCert(certPath, keyPath, sni)
	if err != nil {
		return nil, err
	}

	adminPass := cfg.AdminPass
	if adminPass == "" {
		adminPass = crypto.NewPassword(14)
	}
	s.initialPass = adminPass

	ownerID := "u-owner"
	owner := model.User{
		ID:       ownerID,
		Name:     "Вы (Owner)",
		CoreHint: "mihomo",
		Token:    crypto.NewToken("cx_"),
		UUID:     crypto.NewUUID(),
		HY2Auth:  crypto.NewPassword(20),
		ChainIDs: []string{},
		Enabled:  true,
	}

	exits := []model.ExitNode{
		{
			ID:         "direct",
			Name:       "VPS Direct",
			Protocol:   "direct",
			Tag:        "direct / udp",
			Address:    cfg.ServerHost,
			Port:       0,
			Region:     "LOC",
			PingMs:     0,
			UDPQuality: model.UDPQualityNative,
			Builtin:    true,
		},
		{
			ID:         "warp-masque",
			Name:       "WARP MASQUE",
			Protocol:   "masque",
			Tag:        "masque / tcp",
			Address:    "engage.cloudflareclient.com",
			Port:       443,
			Region:     "CF",
			PingMs:     26,
			UDPQuality: model.UDPQualityTCP,
			Builtin:    true,
		},
	}

	chains := []model.Chain{}
	if cfg.SeedDemo {
		exits = append(exits,
			model.ExitNode{
				ID:         "demo-de-ss22",
				Name:       "DE-Frankfurt",
				Protocol:   "ss",
				Tag:        "ss22 / udp",
				Address:    "185.10.20.30",
				Port:       41022,
				Region:     "DE",
				PingMs:     18,
				UDPQuality: model.UDPQualityNative,
				Params: map[string]string{
					"method":   "2022-blake3-aes-128-gcm",
					"password": "AAAAAAAAAAAAAAAAAAAAAA==",
				},
			},
			model.ExitNode{
				ID:         "demo-nl-vision",
				Name:       "NL-Amsterdam",
				Protocol:   "vless",
				Tag:        "vless / xudp",
				Address:    "45.88.12.90",
				Port:       443,
				Region:     "NL",
				PingMs:     24,
				UDPQuality: model.UDPQualityXUDP,
				Params: map[string]string{
					"uuid":     crypto.NewUUID(),
					"network":  "tcp",
					"security": "reality",
					"sni":      "addons.mozilla.org",
					"pbk":      pub,
					"sid":      crypto.NewShortID(),
					"flow":     "xtls-rprx-vision",
					"fp":       "chrome",
				},
			},
		)
		chains = append(chains,
			model.Chain{
				ID:        "c-gaming",
				Name:      "Gaming Route (RU → DE)",
				Mode:      "server",
				InboundID: "hy2",
				ExitIDs:   []string{"demo-de-ss22"},
				Enabled:   true,
				CreatedAt: time.Now(),
			},
			model.Chain{
				ID:        "c-fastweb",
				Name:      "Fast Web & H3 Cascade",
				Mode:      "server",
				InboundID: "xhttp-h3",
				ExitIDs:   []string{"demo-nl-vision"},
				Enabled:   true,
				CreatedAt: time.Now(),
			},
			model.Chain{
				ID:        "c-stealth",
				Name:      "Stealth Double-Hop (E2E)",
				Mode:      "e2e",
				InboundID: "ws",
				ExitIDs:   []string{"demo-nl-vision", "warp-masque"},
				Enabled:   true,
				CreatedAt: time.Now(),
			},
		)
		owner.ChainIDs = []string{"c-gaming", "c-fastweb", "c-stealth"}
	}

	users := []model.User{owner}
	if cfg.SeedDemo {
		users = append(users,
			model.User{
				ID:       "u-friend1",
				Name:     "Друг #1 (Xray)",
				CoreHint: "xray",
				Token:    crypto.NewToken("cx_"),
				UUID:     crypto.NewUUID(),
				HY2Auth:  crypto.NewPassword(20),
				ChainIDs: []string{"c-gaming", "c-fastweb"},
				Enabled:  true,
			},
			model.User{
				ID:       "u-friend2",
				Name:     "Друг #2 (Android)",
				CoreHint: "android",
				Token:    crypto.NewToken("cx_"),
				UUID:     crypto.NewUUID(),
				HY2Auth:  crypto.NewPassword(20),
				ChainIDs: []string{"c-fastweb"},
				Enabled:  true,
			},
		)
	}

	s.state = model.State{
		Settings: model.ServerSettings{
			ServerHost:        cfg.ServerHost,
			ArgoDomain:        cfg.ArgoDomain,
			PreferredCDN:      cfg.PreferredCDN,
			PanelPort:         cfg.PanelPort,
			XrayAPIPort:       cfg.XrayAPIPort,
			AdminPath:         "/panel",
			AdminPasswordHash: crypto.HashPassword(adminPass),
			SNI:               sni,
			RealityPrivateKey: priv,
			RealityPublicKey:  pub,
			RealityShortID:    crypto.NewShortID(),
			TLSCertPath:       certPath,
			TLSKeyPath:        keyPath,
			TLSCertSHA256:     certFP,
			XrayLogLevel:      "warning",
			Fingerprint:       "chrome",
			DataDir:           cfg.DataDir,
			XrayBin:           cfg.XrayBin,
		},
		DNS:      DefaultDNSConfig(),
		Inbounds: defaultInbounds(sni),
		Exits:    exits,
		Chains:   chains,
		Users:    users,
	}

	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// DefaultDNSConfig returns the default plain and encrypted DNS presets.
func DefaultDNSConfig() model.DNSConfig {
	return model.DNSConfig{
		Enabled:       true,
		QueryStrategy: "UseIPv4",
		MihomoMode:    "fake-ip",
		TestDomain:    "cloudflare.com",
		Servers: []model.DNSServer{
			{
				ID:       "dns-cf-doh",
				Name:     "Cloudflare DoH",
				Protocol: "doh",
				Address:  "https://1.1.1.1/dns-query",
				Role:     "primary",
				Enabled:  true,
				Builtin:  true,
			},
			{
				ID:       "dns-google-doh",
				Name:     "Google DoH",
				Protocol: "doh",
				Address:  "https://dns.google/dns-query",
				Role:     "fallback",
				Enabled:  true,
				Builtin:  true,
			},
			{
				ID:       "dns-quad9-dot",
				Name:     "Quad9 DoT",
				Protocol: "dot",
				Address:  "tls://dns.quad9.net:853",
				Role:     "fallback",
				Enabled:  true,
				Builtin:  true,
			},
			{
				ID:       "dns-adguard-doq",
				Name:     "AdGuard DoQ",
				Protocol: "doq",
				Address:  "quic://dns.adguard-dns.com:853",
				Role:     "fallback",
				Enabled:  false,
				Builtin:  true,
			},
			{
				ID:       "dns-cf-udp",
				Name:     "Cloudflare UDP (Bootstrap)",
				Protocol: "udp",
				Address:  "1.1.1.1:53",
				Role:     "bootstrap",
				Enabled:  true,
				Builtin:  true,
			},
			{
				ID:       "dns-google-tcp",
				Name:     "Google TCP",
				Protocol: "tcp",
				Address:  "8.8.8.8:53",
				Role:     "fallback",
				Enabled:  false,
				Builtin:  true,
			},
		},
	}
}

func defaultInbounds(sni string) []model.Inbound {
	return []model.Inbound{
		{
			ID:         "vision",
			Name:       "VLESS Reality Vision",
			Short:      "Reality Vision",
			Protocol:   "vless",
			Tag:        "vless / xudp",
			Port:       40001,
			Listen:     "0.0.0.0",
			Network:    "tcp",
			Security:   "reality",
			Flow:       "xtls-rprx-vision",
			SNI:        sni,
			UDPQuality: model.UDPQualityXUDP,
			Enabled:    true,
			Note:       "Основной стабильный вход для веба и Android. UDP идёт через XUDP поверх TCP.",
		},
		{
			ID:          "hy2",
			Name:        "HY2",
			Short:       "HY2",
			Protocol:    "hysteria",
			Tag:         "hy2 / udp",
			Port:        40002,
			Listen:      "0.0.0.0",
			Network:     "hysteria",
			Security:    "tls",
			PortHopping: "52000:53000",
			SNI:         sni,
			UDPQuality:  model.UDPQualityNative,
			Enabled:     true,
			Note:        "Лучший вход для игр и нестабильной линии: нативные QUIC datagrams без HoL-blocking.",
		},
		{
			ID:          "grpc",
			Name:        "VLESS Reality gRPC",
			Short:       "Reality gRPC",
			Protocol:    "vless",
			Tag:         "vless / xudp",
			Port:        40003,
			Listen:      "0.0.0.0",
			Network:     "grpc",
			Security:    "reality",
			ServiceName: "cx-grpc",
			SNI:         sni,
			UDPQuality:  model.UDPQualityXUDP,
			Enabled:     true,
			Note:        "Мультиплексированный резервный вход, хорошо проходит через строгие прокси.",
		},
		{
			ID:         "ws",
			Name:       "VLESS WS",
			Short:      "VLESS WS",
			Protocol:   "vless",
			Tag:        "vless / xudp",
			Port:       40004,
			Listen:     "127.0.0.1",
			Network:    "ws",
			Security:   "none",
			Path:       "/cx-ws",
			SNI:        sni,
			UDPQuality: model.UDPQualityTCP,
			Enabled:    true,
			Note:       "Неубиваемый резерв через Cloudflare Argo. Идёт через встроенный Go reverse proxy (без Nginx).",
		},
		{
			ID:         "xhttp-h2",
			Name:       "VLESS xHTTP H2",
			Short:      "xHTTP H2",
			Protocol:   "vless",
			Tag:        "vless / xudp",
			Port:       40005,
			Listen:     "0.0.0.0",
			Network:    "xhttp",
			Security:   "reality",
			Path:       "/cx-xh2",
			SNI:        sni,
			UDPQuality: model.UDPQualityXUDP,
			Enabled:    true,
			Note:       "Современный транспорт Xray поверх HTTP/2 с Reality маскировкой.",
		},
		{
			ID:         "xhttp-h3",
			Name:       "VLESS xHTTP H3",
			Short:      "xHTTP H3",
			Protocol:   "vless",
			Tag:        "vless / xudp",
			Port:       40006,
			Listen:     "0.0.0.0",
			Network:    "xhttp",
			Security:   "tls",
			Path:       "/cx-xh3",
			SNI:        sni,
			UDPQuality: model.UDPQualityNative,
			Enabled:    true,
			Note:       "Быстрый прямой QUIC/H3 транспорт с самоподписным TLS и SHA-256 пином.",
		},
	}
}

// InitialPassword returns the generated admin password if this was a fresh initialization.
func (s *Store) InitialPassword() string {
	return s.initialPass
}

// Snapshot returns a deep copy of the current state safe for reading without holding the lock.
func (s *Store) Snapshot() model.State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneState(s.state)
}

// Update runs fn under write lock and atomically persists state if fn returns nil.
func (s *Store) Update(fn func(st *model.State) error) (model.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copyState := cloneState(s.state)
	if err := fn(&copyState); err != nil {
		return model.State{}, err
	}
	s.state = copyState
	if err := s.saveLocked(); err != nil {
		return model.State{}, err
	}
	return cloneState(s.state), nil
}

func (s *Store) saveLocked() error {
	ps := persistedState{
		State:             s.state,
		AdminPasswordHash: s.state.Settings.AdminPasswordHash,
		RealityPrivateKey: s.state.Settings.RealityPrivateKey,
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp state: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("rename state: %w", err)
	}
	return nil
}

func cloneState(st model.State) model.State {
	data, _ := json.Marshal(st)
	var out model.State
	_ = json.Unmarshal(data, &out)
	// Preserve unexported-from-json secrets manually
	out.Settings.AdminPasswordHash = st.Settings.AdminPasswordHash
	out.Settings.RealityPrivateKey = st.Settings.RealityPrivateKey
	return out
}
