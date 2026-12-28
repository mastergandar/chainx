package cert

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"chainx/internal/crypto"
	"chainx/internal/model"
)

const maxJobLogs = 400

var (
	domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	emailRe  = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
)

// ValidateDomain checks that domain is a valid FQDN (not an IP address or shell string).
func ValidateDomain(domain string) error {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		return fmt.Errorf("укажите домен")
	}
	if len(d) > 253 {
		return fmt.Errorf("домен слишком длинный")
	}
	if net.ParseIP(d) != nil {
		return fmt.Errorf("для Let's Encrypt нужен домен (FQDN), а не IP-адрес")
	}
	if !domainRe.MatchString(d) {
		return fmt.Errorf("некорректный домен: %q", domain)
	}
	return nil
}

// CheckPort80 checks whether TCP port 80 is free for standalone HTTP-01 validation.
func CheckPort80() (bool, string) {
	ln, err := net.Listen("tcp", ":80")
	if err == nil {
		_ = ln.Close()
		return true, "Порт 80 свободен для HTTP-01 проверки"
	}
	return false, "Порт 80 занят (например nginx) — освободите его перед выпуском HTTP-01"
}

// Manager runs acme.sh Let's Encrypt certificate issuance in the background with live log capture.
type Manager struct {
	mu         sync.Mutex
	dryRun     bool
	jobState   string
	jobDomain  string
	startedAt  string
	finishedAt string
	lastError  string
	logs       []string
}

// NewManager constructs a certificate manager.
func NewManager(dryRun bool) *Manager {
	return &Manager{
		dryRun:   dryRun,
		jobState: "idle",
		logs:     []string{},
	}
}

// Status returns current certificate metadata, port 80 availability, and job logs.
func (m *Manager) Status(certPath string) model.CertStatus {
	free, note := CheckPort80()
	m.mu.Lock()
	logsCopy := make([]string, len(m.logs))
	copy(logsCopy, m.logs)
	st := model.CertStatus{
		Cert:       crypto.InspectCert(certPath),
		Port80Free: free,
		Port80Note: note,
		JobState:   m.jobState,
		JobDomain:  m.jobDomain,
		StartedAt:  m.startedAt,
		FinishedAt: m.finishedAt,
		LastError:  m.lastError,
		Logs:       logsCopy,
	}
	m.mu.Unlock()
	return st
}

// StartIssue validates inputs and starts Let's Encrypt issuance asynchronously.
func (m *Manager) StartIssue(
	domain, email, certPath, keyPath, serverHost string,
	applyAsHost bool,
	onSuccess func(domain, sha256 string, applyAsHost bool) error,
) error {
	d := strings.ToLower(strings.TrimSpace(domain))
	if err := ValidateDomain(d); err != nil {
		return err
	}
	em := strings.TrimSpace(email)
	if em == "" {
		em = "admin@" + d
	}
	if !emailRe.MatchString(em) {
		return fmt.Errorf("некорректный email: %q", email)
	}

	m.mu.Lock()
	if m.jobState == "running" {
		m.mu.Unlock()
		return fmt.Errorf("выпуск сертификата уже выполняется")
	}
	m.logs = []string{}
	m.jobDomain = d
	m.startedAt = time.Now().Format("15:04:05")
	m.finishedAt = ""
	m.lastError = ""
	m.jobState = "running"
	m.mu.Unlock()

	if !m.dryRun {
		if free, note := CheckPort80(); !free {
			m.appendLog("[ERROR] " + note)
			m.finish("failed", note)
			return fmt.Errorf("%s", note)
		}
	}

	go m.runIssue(d, em, certPath, keyPath, serverHost, applyAsHost, onSuccess)
	return nil
}

func (m *Manager) runIssue(
	domain, email, certPath, keyPath, serverHost string,
	applyAsHost bool,
	onSuccess func(domain, sha256 string, applyAsHost bool) error,
) {
	m.appendLog(fmt.Sprintf("[ChainX TLS] Начинаю выпуск сертификата для %s (email=%s)", domain, email))

	// DNS preflight
	if ips, err := net.LookupIP(domain); err != nil {
		m.appendLog(fmt.Sprintf("[WARN] DNS-проверка %s не удалась: %v", domain, err))
	} else {
		strs := make([]string, 0, len(ips))
		for _, ip := range ips {
			strs = append(strs, ip.String())
		}
		m.appendLog(fmt.Sprintf("[DNS] %s -> %s (текущий сервер: %s)", domain, strings.Join(strs, ", "), serverHost))
	}

	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		m.fail("mkdir cert dir: " + err.Error())
		return
	}

	if m.dryRun {
		m.appendLog("[DRY-RUN] Генерирую тестовый сертификат вместо вызова Let's Encrypt...")
		_ = os.Remove(certPath)
		_ = os.Remove(keyPath)
		sha, err := crypto.EnsureSelfSignedCert(certPath, keyPath, domain)
		if err != nil {
			m.fail(err.Error())
			return
		}
		if onSuccess != nil {
			if err := onSuccess(domain, sha, applyAsHost); err != nil {
				m.fail(err.Error())
				return
			}
		}
		m.appendLog(fmt.Sprintf("✅ [DRY-RUN] Сертификат для %s готов (SHA-256: %s)", domain, sha))
		m.finish("succeeded", "")
		return
	}

	m.ensurePrereqs()

	acmeSh, err := m.ensureAcmeSh(email)
	if err != nil {
		m.fail(err.Error())
		return
	}

	m.appendLog("[acme.sh] Выбираю CA Let's Encrypt...")
	_ = m.runCmdStream(acmeSh, "--set-default-ca", "--server", "letsencrypt")

	m.appendLog(fmt.Sprintf("[acme.sh] Запрашиваю сертификат EC-256 (standalone HTTP-01) для %s...", domain))
	if err := m.runCmdStream(acmeSh, "--issue", "--standalone", "-d", domain, "--keylength", "ec-256", "--force"); err != nil {
		m.fail("Не удалось выпустить сертификат: " + err.Error())
		return
	}

	m.appendLog(fmt.Sprintf("[acme.sh] Устанавливаю сертификат в %s и %s...", certPath, keyPath))
	if err := m.runCmdStream(acmeSh, "--install-cert", "-d", domain, "--ecc",
		"--fullchain-file", certPath,
		"--key-file", keyPath,
		"--reloadcmd", "systemctl restart chainx-xray || true",
	); err != nil {
		m.fail("Не удалось установить сертификат: " + err.Error())
		return
	}

	info := crypto.InspectCert(certPath)
	if !info.Exists || info.SHA256 == "" {
		m.fail("Сертификат установлен, но не удалось прочитать его с диска")
		return
	}
	if onSuccess != nil {
		if err := onSuccess(domain, info.SHA256, applyAsHost); err != nil {
			m.fail("Ошибка применения в Xray: " + err.Error())
			return
		}
	}
	m.appendLog(fmt.Sprintf("✅ Сертификат успешно установлен и применён в Xray! (до %s, SHA-256: %s)", info.NotAfter, info.SHA256))
	m.finish("succeeded", "")
}

func (m *Manager) ensurePrereqs() {
	var missing []string
	for _, bin := range []string{"socat", "openssl", "curl", "crontab"} {
		if _, err := exec.LookPath(bin); err != nil {
			missing = append(missing, bin)
		}
	}
	if len(missing) == 0 {
		return
	}
	if _, err := exec.LookPath("apt-get"); err == nil {
		m.appendLog("[ChainX TLS] Устанавливаю зависимости (socat, openssl, curl, cron)...")
		_ = m.runCmdStream("apt-get", "update", "-qq")
		if err := m.runCmdStream("apt-get", "install", "-y", "-qq", "socat", "openssl", "curl", "cron"); err != nil {
			m.appendLog("[WARN] apt-get install завершился с ошибкой: " + err.Error())
		}
	} else if _, err := exec.LookPath("apk"); err == nil {
		m.appendLog("[ChainX TLS] Устанавливаю зависимости (socat, openssl, curl)...")
		if err := m.runCmdStream("apk", "add", "--no-cache", "socat", "openssl", "curl"); err != nil {
			m.appendLog("[WARN] apk add завершился с ошибкой: " + err.Error())
		}
	}
}

func (m *Manager) ensureAcmeSh(email string) (string, error) {
	home := os.Getenv("HOME")
	candidates := []string{}
	if home != "" {
		candidates = append(candidates, filepath.Join(home, ".acme.sh", "acme.sh"))
	}
	candidates = append(candidates, "/root/.acme.sh/acme.sh")
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			m.appendLog("[acme.sh] Найден: " + c)
			return c, nil
		}
	}

	m.appendLog("[acme.sh] Не найден — скачиваю https://get.acme.sh...")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get("https://get.acme.sh")
	if err != nil {
		return "", fmt.Errorf("download acme.sh: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download acme.sh: HTTP %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp("", "install-acme-*.sh")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := io.Copy(tmp, resp.Body); err != nil {
		_ = tmp.Close()
		return "", err
	}
	_ = tmp.Close()

	args := []string{tmpPath, "email=" + email}
	if _, err := exec.LookPath("crontab"); err != nil {
		args = append(args, "nocron")
	}
	if err := m.runCmdStream("sh", args...); err != nil {
		return "", fmt.Errorf("install acme.sh: %w", err)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("acme.sh установлен, но бинарник не найден")
}

func (m *Manager) runCmdStream(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	env := os.Environ()
	if os.Getenv("HOME") == "" {
		env = append(env, "HOME=/root")
	}
	env = append(env, "DEBIAN_FRONTEND=noninteractive")
	cmd.Env = env
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		m.appendLog(scanner.Text())
	}
	return cmd.Wait()
}

func (m *Manager) appendLog(line string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logs = append(m.logs, line)
	if len(m.logs) > maxJobLogs {
		m.logs = m.logs[len(m.logs)-maxJobLogs:]
	}
}

func (m *Manager) fail(msg string) {
	m.appendLog("[ERROR] " + msg)
	m.finish("failed", msg)
}

func (m *Manager) finish(state, errMsg string) {
	m.mu.Lock()
	m.jobState = state
	m.lastError = errMsg
	m.finishedAt = time.Now().Format("15:04:05")
	m.mu.Unlock()
}
