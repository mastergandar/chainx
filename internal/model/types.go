package model

import "time"

// UDPQuality describes how well a protocol or hop preserves UDP traffic for gaming.
type UDPQuality string

const (
	UDPQualityNative UDPQuality = "native" // QUIC / SS-2022 / WireGuard
	UDPQualityXUDP   UDPQuality = "xudp"   // XUDP over TCP (VLESS/Trojan)
	UDPQualityTCP    UDPQuality = "tcp"    // UDP-over-TCP / CDN / MASQUE
)

// Inbound represents one of the 6 supported server ingress protocols.
type Inbound struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Short       string     `json:"short"`
	Protocol    string     `json:"protocol"` // vless | hysteria
	Tag         string     `json:"tag"`      // display badge: "vless / xudp", "hy2 / udp"
	Port        int        `json:"port"`
	Listen      string     `json:"listen"` // 0.0.0.0 or 127.0.0.1
	Network     string     `json:"network"`
	Security    string     `json:"security"` // reality | tls | none
	Flow        string     `json:"flow,omitempty"`
	Path        string     `json:"path,omitempty"`
	ServiceName string     `json:"serviceName,omitempty"`
	PortHopping string     `json:"portHopping,omitempty"`
	SNI         string     `json:"sni"`
	UDPQuality  UDPQuality `json:"udpQuality"`
	Enabled     bool       `json:"enabled"`
	Note        string     `json:"note"`
}

// ExitNode represents an upstream egress server or built-in exit (Direct / WARP MASQUE).
type ExitNode struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Protocol   string            `json:"protocol"` // direct | masque | vless | hy2 | ss | trojan | socks5 | wireguard
	Tag        string            `json:"tag"`
	Address    string            `json:"address"`
	Port       int               `json:"port"`
	Region     string            `json:"region"`
	PingMs     int               `json:"pingMs"`
	UDPQuality UDPQuality        `json:"udpQuality"`
	Builtin    bool              `json:"builtin,omitempty"`
	RawURI     string            `json:"rawUri,omitempty"`
	Params     map[string]string `json:"params,omitempty"`
	LastCheck  *time.Time        `json:"lastCheck,omitempty"`
}

// Chain represents a Server-side cascade or Client-side E2E proxy chain.
type Chain struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Mode      string    `json:"mode"` // "server" | "e2e"
	InboundID string    `json:"inboundId"`
	ExitIDs   []string  `json:"exitIds"` // 1 or 2 hop exit IDs
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
}

// UDPAssessment is the computed gaming/UDP compatibility verdict for a route.
type UDPAssessment struct {
	Level           string `json:"level"` // ok | warn | err
	Label           string `json:"label"`
	Short           string `json:"short"`
	Description     string `json:"description"`
	EstimatedPingMs int    `json:"estimatedPingMs"`
}

// ChainView enriches Chain with computed UDP assessment and display metadata.
type ChainView struct {
	Chain
	Assessment  UDPAssessment `json:"assessment"`
	ActiveUsers int           `json:"activeUsers"`
}

// User represents a panel subscriber (owner, friends, devices).
type User struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	CoreHint      string   `json:"coreHint"` // mihomo | xray | android
	Token         string   `json:"token"`
	UUID          string   `json:"uuid"`
	HY2Auth       string   `json:"hy2Auth"`
	ChainIDs      []string `json:"chainIds"`
	Enabled       bool     `json:"enabled"`
	UplinkBytes   int64    `json:"uplinkBytes"`
	DownlinkBytes int64    `json:"downlinkBytes"`
}

// ServerSettings holds global server, panel, and TLS/Reality configuration.
type ServerSettings struct {
	ServerHost        string `json:"serverHost"`
	ArgoDomain        string `json:"argoDomain"`
	PreferredCDN      string `json:"preferredCdn"`
	PanelPort         int    `json:"panelPort"`
	XrayAPIPort       int    `json:"xrayApiPort"`
	AdminPath         string `json:"adminPath"`
	AdminPasswordHash string `json:"-"`
	SNI               string `json:"sni"`
	RealityPrivateKey string `json:"-"`
	RealityPublicKey  string `json:"realityPublicKey"`
	RealityShortID    string `json:"realityShortId"`
	TLSCertPath       string `json:"tlsCertPath"`
	TLSKeyPath        string `json:"tlsKeyPath"`
	TLSCertSHA256     string `json:"tlsCertSha256"`
	Fingerprint          string `json:"fingerprint"`
	IncludeLocalInbounds bool   `json:"includeLocalInbounds"`
	XrayLogLevel         string `json:"xrayLogLevel"`
	DataDir              string `json:"dataDir"`
	XrayBin              string `json:"xrayBin"`
}

// CertInfo describes the active TLS certificate on disk.
type CertInfo struct {
	Exists     bool     `json:"exists"`
	SelfSigned bool     `json:"selfSigned"`
	Subject    string   `json:"subject"`
	Issuer     string   `json:"issuer"`
	DNSNames   []string `json:"dnsNames,omitempty"`
	NotBefore  string   `json:"notBefore,omitempty"`
	NotAfter   string   `json:"notAfter,omitempty"`
	DaysLeft   int      `json:"daysLeft"`
	SHA256     string   `json:"sha256"`
}

// CertStatus combines certificate metadata, port 80 readiness, and live issuance job logs.
type CertStatus struct {
	Cert       CertInfo `json:"cert"`
	Port80Free bool     `json:"port80Free"`
	Port80Note string   `json:"port80Note,omitempty"`
	JobState   string   `json:"jobState"` // idle | running | succeeded | failed
	JobDomain  string   `json:"jobDomain,omitempty"`
	StartedAt  string   `json:"startedAt,omitempty"`
	FinishedAt string   `json:"finishedAt,omitempty"`
	LastError  string   `json:"lastError,omitempty"`
	Logs       []string `json:"logs"`
}

// DNSServer represents a plain or encrypted DNS resolver entry.
type DNSServer struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Protocol string   `json:"protocol"` // doh | dot | doq | udp | tcp
	Address  string   `json:"address"`
	Role     string   `json:"role"` // primary | fallback | bootstrap
	Domains  []string `json:"domains,omitempty"`
	Enabled  bool     `json:"enabled"`
	Builtin  bool     `json:"builtin,omitempty"`
}

// DNSConfig stores global DNS settings exported to Xray, Mihomo, and XKeen-Xray 03_dns.json.
type DNSConfig struct {
	Enabled         bool        `json:"enabled"`
	QueryStrategy   string      `json:"queryStrategy"` // UseIPv4 | UseIP | UseIPv6
	MihomoMode      string      `json:"mihomoMode"`    // fake-ip | redir-host
	DisableCache    bool        `json:"disableCache"`
	DisableFallback bool        `json:"disableFallback"`
	TestDomain      string      `json:"testDomain"`
	Servers         []DNSServer `json:"servers"`
}

// DNSProbeResult holds the live diagnostic result of querying a single DNS server.
type DNSProbeResult struct {
	ServerID  string   `json:"serverId"`
	Name      string   `json:"name"`
	Protocol  string   `json:"protocol"`
	Address   string   `json:"address"`
	Domain    string   `json:"domain"`
	OK        bool     `json:"ok"`
	LatencyMs int      `json:"latencyMs"`
	Answers   []string `json:"answers,omitempty"`
	TLSInfo   string   `json:"tlsInfo,omitempty"`
	Poisoned  bool     `json:"poisoned"`
	Note      string   `json:"note,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// State is the full persisted configuration state stored atomically in chainx.json.
type State struct {
	Settings ServerSettings `json:"settings"`
	DNS      DNSConfig      `json:"dns"`
	Inbounds []Inbound      `json:"inbounds"`
	Exits    []ExitNode     `json:"exits"`
	Chains   []Chain        `json:"chains"`
	Users    []User         `json:"users"`
}

// ArgoXAuditItem describes one resource checked for conflict with fscarmen/ArgoX.
type ArgoXAuditItem struct {
	Resource string `json:"resource"`
	ArgoX    string `json:"argox"`
	ChainX   string `json:"chainx"`
	Status   string `json:"status"` // ok | warn
	Detail   string `json:"detail"`
}

// XrayStatus describes runtime health of the managed Xray process.
type XrayStatus struct {
	Running     bool   `json:"running"`
	DryRun      bool   `json:"dryRun"`
	ConfigPath  string `json:"configPath"`
	APIServer   string `json:"apiServer"`
	LastReload  string `json:"lastReload"`
	LastError   string `json:"lastError,omitempty"`
	ReloadCount int    `json:"reloadCount"`
}

// APIState is the sanitized payload returned to the web UI by GET /api/state.
type APIState struct {
	Settings   ServerSettings   `json:"settings"`
	DNS        DNSConfig        `json:"dns"`
	Inbounds   []Inbound        `json:"inbounds"`
	Exits      []ExitNode       `json:"exits"`
	Chains     []ChainView      `json:"chains"`
	Users      []User           `json:"users"`
	XrayStatus XrayStatus       `json:"xrayStatus"`
	ArgoXAudit []ArgoXAuditItem `json:"argoxAudit"`
}

// SysctlItem describes one Linux kernel network parameter check.
type SysctlItem struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Current     string `json:"current"`
	Recommended string `json:"recommended"`
	OK          bool   `json:"ok"`
}

// NetAudit summarizes host load, memory, and kernel low-latency tuning status.
type NetAudit struct {
	LoadAvg    string       `json:"loadAvg"`
	MemSummary string       `json:"memSummary"`
	AllOK      bool         `json:"allOk"`
	Items      []SysctlItem `json:"items"`
}

// ExitBenchResult holds multi-sample RTT, jitter, and packet-loss metrics for one exit node.
type ExitBenchResult struct {
	ExitID   string `json:"exitId"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Samples  int    `json:"samples"`
	MinMs    int    `json:"minMs"`
	AvgMs    int    `json:"avgMs"`
	MaxMs    int    `json:"maxMs"`
	JitterMs int    `json:"jitterMs"`
	LossPct  int    `json:"lossPct"`
	Verdict  string `json:"verdict"` // excellent | good | unstable | down
}
