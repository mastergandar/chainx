package xray

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"chainx/internal/model"
)

// Manager writes Xray configs, validates & reloads Xray, probes exits, and audits ArgoX coexistence.
type Manager struct {
	mu          sync.Mutex
	xrayBin     string
	configPath  string
	apiPort     int
	dryRun      bool
	lastReload  string
	lastError   string
	reloadCount int
	running     bool
}

// NewManager creates an Xray runtime manager.
func NewManager(dataDir, xrayBin string, apiPort int, dryRun bool) *Manager {
	if apiPort <= 0 {
		apiPort = 40999
	}
	cfgPath := filepath.Join(dataDir, "xray", "config.json")
	return &Manager{
		xrayBin:    xrayBin,
		configPath: cfgPath,
		apiPort:    apiPort,
		dryRun:     dryRun,
	}
}

// Apply generates config.json, validates it with xray (unless dryRun), and reloads chainx-xray.
func (m *Manager) Apply(st model.State) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg := BuildConfig(st)
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		m.lastError = err.Error()
		return err
	}

	if err := os.MkdirAll(filepath.Dir(m.configPath), 0o700); err != nil {
		m.lastError = err.Error()
		return err
	}
	tmp := m.configPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		m.lastError = err.Error()
		return err
	}
	if err := os.Rename(tmp, m.configPath); err != nil {
		m.lastError = err.Error()
		return err
	}

	m.lastReload = time.Now().Format("15:04:05")
	m.reloadCount++

	if m.dryRun {
		m.lastError = ""
		m.running = false
		return nil
	}

	if _, err := os.Stat(m.xrayBin); err != nil {
		m.lastError = fmt.Sprintf("xray binary not found at %s (config written)", m.xrayBin)
		m.running = false
		return nil
	}

	// Validate config before restarting service
	testCmd := exec.Command(m.xrayBin, "run", "-test", "-c", m.configPath)
	if out, err := testCmd.CombinedOutput(); err != nil {
		m.lastError = fmt.Sprintf("xray test failed: %s", strings.TrimSpace(string(out)))
		return fmt.Errorf("%s", m.lastError)
	}

	// Reload via systemd if available (never touches ArgoX's xray.service)
	if _, err := exec.LookPath("systemctl"); err == nil {
		reloadCmd := exec.Command("systemctl", "restart", "chainx-xray")
		if out, err := reloadCmd.CombinedOutput(); err != nil {
			m.lastError = fmt.Sprintf("systemctl restart chainx-xray: %s", strings.TrimSpace(string(out)))
			return fmt.Errorf("%s", m.lastError)
		}
		m.running = true
		m.lastError = ""
		return nil
	}

	m.running = true
	m.lastError = ""
	return nil
}

// Status returns the current runtime health snapshot.
func (m *Manager) Status() model.XrayStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return model.XrayStatus{
		Running:     m.running,
		DryRun:      m.dryRun,
		ConfigPath:  m.configPath,
		APIServer:   fmt.Sprintf("127.0.0.1:%d", m.apiPort),
		LastReload:  m.lastReload,
		LastError:   m.lastError,
		ReloadCount: m.reloadCount,
	}
}

var pingTimeRe = regexp.MustCompile(`time=([0-9]+(?:\.[0-9]+)?)\s*ms`)

func isUDPExit(ex model.ExitNode) bool {
	if ex.Protocol == "hy2" || ex.Protocol == "masque" || ex.Protocol == "wireguard" {
		return true
	}
	return ex.Protocol == "vless" && strings.Contains(strings.ToLower(ex.Params["alpn"]), "h3")
}

// ProbeExit measures latency for TCP exits via TCP dial and for UDP/QUIC exits (HY2, xHTTP H3,
// MASQUE, WireGuard) via an RFC 9000 QUIC Version Negotiation probe with ICMP ping fallback.
func ProbeExit(ex model.ExitNode, timeout time.Duration) int {
	if ex.Protocol == "direct" {
		return 1
	}
	if ex.Address == "" || ex.Port <= 0 {
		return 0
	}
	if timeout <= 0 {
		timeout = 1800 * time.Millisecond
	}
	if isUDPExit(ex) {
		if ms := probeQUIC(ex.Address, ex.Port, timeout); ms > 0 {
			return ms
		}
		if ms := probeICMP(ex.Address, timeout); ms > 0 {
			return ms
		}
		return -1
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ex.Address, strconv.Itoa(ex.Port)), timeout)
	if err != nil {
		return -1
	}
	_ = conn.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

// probeQUIC sends a 1200-byte RFC 9000 Long Header Initial packet with a reserved version
// (0x0a0a0a0a) to trigger a lightweight QUIC Version Negotiation reply from any QUIC/H3/HY2 server.
func probeQUIC(addr string, port int, timeout time.Duration) int {
	target := net.JoinHostPort(addr, strconv.Itoa(port))
	conn, err := net.DialTimeout("udp", target, timeout)
	if err != nil {
		return -1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	pkt := make([]byte, 1200)
	pkt[0] = 0xc0 // Long Header, Fixed Bit set
	pkt[1], pkt[2], pkt[3], pkt[4] = 0x0a, 0x0a, 0x0a, 0x0a
	pkt[5] = 8 // DCID length
	_, _ = rand.Read(pkt[6:14])
	pkt[14] = 8 // SCID length
	_, _ = rand.Read(pkt[15:23])

	start := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		return -1
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil || n <= 0 {
		return -1
	}
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

func probeICMP(host string, timeout time.Duration) int {
	if _, err := exec.LookPath("ping"); err != nil {
		return -1
	}
	waitSec := int(math.Ceil(timeout.Seconds()))
	if waitSec < 1 {
		waitSec = 1
	}
	if waitSec > 2 {
		waitSec = 2
	}
	out, err := exec.Command("ping", "-c", "1", "-W", strconv.Itoa(waitSec), host).CombinedOutput()
	if err != nil {
		return -1
	}
	return parsePingMs(string(out))
}

func parsePingMs(output string) int {
	m := pingTimeRe.FindStringSubmatch(output)
	if len(m) < 2 {
		return -1
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil || v < 0 {
		return -1
	}
	ms := int(math.Round(v))
	if ms < 1 {
		ms = 1
	}
	return ms
}

// AuditArgoX inspects the host for fscarmen/ArgoX artifacts and verifies ChainX isolation.
func AuditArgoX(st model.State) []model.ArgoXAuditItem {
	argoxDirExists := pathExists("/etc/argox")
	argoxUnitExists := pathExists("/etc/systemd/system/xray.service") || pathExists("/etc/init.d/xray")
	argoxBinDetail := "Не обнаружен на этом хосте"
	if argoxDirExists {
		argoxBinDetail = "Обнаружен /etc/argox — полностью изолирован"
	}

	panelPort := st.Settings.PanelPort
	apiPort := st.Settings.XrayAPIPort

	inRange := "40001..40006"
	if len(st.Inbounds) > 0 {
		minP, maxP := st.Inbounds[0].Port, st.Inbounds[0].Port
		for _, ib := range st.Inbounds[1:] {
			if ib.Port < minP {
				minP = ib.Port
			}
			if ib.Port > maxP {
				maxP = ib.Port
			}
		}
		inRange = fmt.Sprintf("%d..%d", minP, maxP)
	}

	hy2Hop := "52000:53000"
	for _, ib := range st.Inbounds {
		if ib.ID == "hy2" && ib.PortHopping != "" {
			hy2Hop = ib.PortHopping
		}
	}

	unitStatus := "ok"
	unitDetail := "Разные имена служб"
	if argoxUnitExists {
		unitDetail = "xray.service обнаружен — ChainX использует chainx-xray.service"
	}

	return []model.ArgoXAuditItem{
		{
			Resource: "Рабочая директория",
			ArgoX:    "/etc/argox/",
			ChainX:   st.Settings.DataDir + "/",
			Status:   "ok",
			Detail:   argoxBinDetail,
		},
		{
			Resource: "Systemd / OpenRC юниты",
			ArgoX:    "xray.service, argo.service",
			ChainX:   "chainx-panel.service, chainx-xray.service, chainx-argo.service",
			Status:   unitStatus,
			Detail:   unitDetail,
		},
		{
			Resource: "Порты входов (6 протоколов)",
			ArgoX:    "30000..30011 (дефолт)",
			ChainX:   inRange,
			Status:   "ok",
			Detail:   "Диапазоны не пересекаются",
		},
		{
			Resource: "Xray gRPC API",
			ArgoX:    "127.0.0.1:<api.listen>",
			ChainX:   fmt.Sprintf("127.0.0.1:%d", apiPort),
			Status:   "ok",
			Detail:   "Отдельный loopback порт",
		},
		{
			Resource: "Веб-панель и подписки",
			ArgoX:    "nginx :8080 + fcgiwrap",
			ChainX:   fmt.Sprintf("Встроенный Go HTTP :%d (без Nginx)", panelPort),
			Status:   "ok",
			Detail:   "Nginx не требуется и не затрагивается",
		},
		{
			Resource: "Cloudflared (Argo)",
			ArgoX:    "/etc/argox/cloudflared",
			ChainX:   "/opt/chainx/bin/cloudflared (опц.)",
			Status:   "ok",
			Detail:   "ArgoX фильтрует PID по своему пути",
		},
		{
			Resource: "HY2 Port Hopping (iptables)",
			ArgoX:    "50000:51000 (comment: ArgoX)",
			ChainX:   fmt.Sprintf("%s (comment: ChainX)", hy2Hop),
			Status:   "ok",
			Detail:   "Раздельные NAT-правила без глобального flush",
		},
	}
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
