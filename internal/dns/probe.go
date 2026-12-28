package dns

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"chainx/internal/model"
)

// DetectProtocol infers the DNS transport protocol from a URL/address and normalizes it.
func DetectProtocol(rawAddr, explicit string) (proto string, normalized string, err error) {
	addr := strings.TrimSpace(rawAddr)
	if addr == "" {
		return "", "", fmt.Errorf("empty DNS address")
	}

	exp := strings.ToLower(strings.TrimSpace(explicit))
	lower := strings.ToLower(addr)

	switch {
	case strings.HasPrefix(lower, "https://"):
		u, err := url.Parse(addr)
		if err != nil || u.Host == "" {
			return "", "", fmt.Errorf("invalid DoH URL %q", addr)
		}
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		return "doh", u.String(), nil
	case strings.HasPrefix(lower, "tls://"):
		hp := normalizeHostPort(strings.TrimPrefix(addr, "tls://"), "853")
		return "dot", "tls://" + hp, nil
	case strings.HasPrefix(lower, "quic://"):
		hp := normalizeHostPort(strings.TrimPrefix(addr, "quic://"), "853")
		return "doq", "quic://" + hp, nil
	case strings.HasPrefix(lower, "tcp://"):
		hp := normalizeHostPort(strings.TrimPrefix(addr, "tcp://"), "53")
		return "tcp", "tcp://" + hp, nil
	case strings.HasPrefix(lower, "udp://"):
		hp := normalizeHostPort(strings.TrimPrefix(addr, "udp://"), "53")
		return "udp", hp, nil
	}

	switch exp {
	case "doh":
		u := "https://" + addr
		if !strings.Contains(addr, "/") {
			u += "/dns-query"
		}
		return "doh", u, nil
	case "dot":
		return "dot", "tls://" + normalizeHostPort(addr, "853"), nil
	case "doq":
		return "doq", "quic://" + normalizeHostPort(addr, "853"), nil
	case "tcp":
		return "tcp", "tcp://" + normalizeHostPort(addr, "53"), nil
	case "udp", "":
		return "udp", normalizeHostPort(addr, "53"), nil
	default:
		return "", "", fmt.Errorf("unsupported DNS protocol %q", exp)
	}
}

func normalizeHostPort(s, defaultPort string) string {
	s = strings.TrimSpace(s)
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	if strings.Contains(s, ":") && !strings.HasPrefix(s, "[") {
		return "[" + s + "]:" + defaultPort
	}
	return net.JoinHostPort(s, defaultPort)
}

func stripSchemeHostPort(addr, defaultPort string) (host, hostport string) {
	s := addr
	for _, p := range []string{"tls://", "quic://", "tcp://", "udp://"} {
		if strings.HasPrefix(strings.ToLower(s), p) {
			s = s[len(p):]
			break
		}
	}
	hp := normalizeHostPort(s, defaultPort)
	h, _, err := net.SplitHostPort(hp)
	if err != nil {
		return s, hp
	}
	return h, hp
}

// Probe tests a single DNS resolver against domain and returns latency, answers, TLS version, and bogon check.
func Probe(ctx context.Context, srv model.DNSServer, domain string) model.DNSProbeResult {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		domain = "cloudflare.com"
	}
	proto, norm, err := DetectProtocol(srv.Address, srv.Protocol)
	res := model.DNSProbeResult{
		ServerID: srv.ID,
		Name:     srv.Name,
		Protocol: proto,
		Address:  srv.Address,
		Domain:   domain,
	}
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if res.Protocol == "" {
		res.Protocol = srv.Protocol
	}

	query, txID, err := buildDNSQuery(domain)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	start := time.Now()
	var pkt []byte
	switch proto {
	case "doh":
		pkt, res.TLSInfo, err = probeDoH(ctx, norm, query, nil)
	case "dot":
		pkt, res.TLSInfo, err = probeDoT(ctx, norm, query, nil)
	case "udp":
		pkt, err = probeUDP(ctx, norm, query)
	case "tcp":
		pkt, err = probeTCP(ctx, norm, query)
	case "doq":
		err = probeDoQReachable(ctx, norm)
		res.LatencyMs = int(time.Since(start).Milliseconds())
		if res.LatencyMs < 1 {
			res.LatencyMs = 1
		}
		res.Note = "DoQ (QUIC/UDP:853) нативно поддерживается в Mihomo и Xray; панель проверяет сетевую доступность хоста."
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK = true
		return res
	default:
		err = fmt.Errorf("unsupported protocol %q", proto)
	}

	res.LatencyMs = int(time.Since(start).Milliseconds())
	if res.LatencyMs < 1 {
		res.LatencyMs = 1
	}
	if err != nil {
		res.Error = err.Error()
		return res
	}

	answers, err := parseDNSResponse(pkt, txID)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Answers = answers
	res.OK = len(answers) > 0
	if !res.OK {
		res.Error = "пустой ответ (no A records)"
		return res
	}
	for _, ipStr := range answers {
		if isBogonIP(ipStr) {
			res.Poisoned = true
			break
		}
	}
	return res
}

// ProbeAll runs Probe concurrently across all servers while preserving slice order.
func ProbeAll(ctx context.Context, servers []model.DNSServer, domain string) ([]model.DNSProbeResult, string) {
	pctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()

	results := make([]model.DNSProbeResult, len(servers))
	var wg sync.WaitGroup
	for i, srv := range servers {
		i, srv := i, srv
		wg.Add(1)
		go func() {
			defer wg.Done()
			sctx, scancel := context.WithTimeout(pctx, 3*time.Second)
			defer scancel()
			results[i] = Probe(sctx, srv, domain)
		}()
	}
	wg.Wait()

	// Pick fastest healthy encrypted DNS (fallback to any healthy if none encrypted)
	fastestID := ""
	fastestMs := int(1<<31 - 1)
	for _, r := range results {
		enc := r.Protocol == "doh" || r.Protocol == "dot"
		if r.OK && !r.Poisoned && enc && r.LatencyMs < fastestMs {
			fastestMs = r.LatencyMs
			fastestID = r.ServerID
		}
	}
	if fastestID == "" {
		for _, r := range results {
			if r.OK && !r.Poisoned && r.LatencyMs < fastestMs {
				fastestMs = r.LatencyMs
				fastestID = r.ServerID
			}
		}
	}
	return results, fastestID
}

func probeDoH(ctx context.Context, endpoint string, query []byte, tlsCfg *tls.Config) ([]byte, string, error) {
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
	}
	client := &http.Client{Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, "", err
	}
	tlsInfo := ""
	if resp.TLS != nil {
		tlsInfo = tlsVersionLabel(resp.TLS.Version)
	}
	return body, tlsInfo, nil
}

func probeDoT(ctx context.Context, addr string, query []byte, tlsCfg *tls.Config) ([]byte, string, error) {
	host, hostport := stripSchemeHostPort(addr, "853")
	cfg := &tls.Config{ServerName: host}
	if tlsCfg != nil {
		cfg = tlsCfg.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
	}
	dialer := &tls.Dialer{Config: cfg}
	conn, err := dialer.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	tlsInfo := ""
	if tc, ok := conn.(*tls.Conn); ok {
		tlsInfo = tlsVersionLabel(tc.ConnectionState().Version)
	}
	pkt, err := exchangeTCPWire(conn, query)
	return pkt, tlsInfo, err
}

func probeUDP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	_, hostport := stripSchemeHostPort(addr, "53")
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", hostport)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func probeTCP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	_, hostport := stripSchemeHostPort(addr, "53")
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	return exchangeTCPWire(conn, query)
}

func probeDoQReachable(ctx context.Context, addr string) error {
	host, hostport := stripSchemeHostPort(addr, "853")
	if _, err := net.DefaultResolver.LookupHost(ctx, host); err != nil {
		return fmt.Errorf("host lookup failed: %w", err)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", hostport)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func exchangeTCPWire(conn net.Conn, query []byte) ([]byte, error) {
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen <= 0 || msgLen > 65535 {
		return nil, fmt.Errorf("invalid DNS TCP response length %d", msgLen)
	}
	resp := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func tlsVersionLabel(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	default:
		return ""
	}
}

// buildDNSQuery encodes a standard RFC 1035 IN A query with RD=1.
func buildDNSQuery(domain string) ([]byte, uint16, error) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" {
		return nil, 0, fmt.Errorf("empty domain")
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	var buf bytes.Buffer
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], txID)
	binary.BigEndian.PutUint16(header[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(header[4:6], 1)      // QDCOUNT=1
	buf.Write(header)

	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, fmt.Errorf("invalid domain label %q", label)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	// QTYPE=A (1), QCLASS=IN (1)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01})
	return buf.Bytes(), txID, nil
}

// parseDNSResponse parses A records from an RFC 1035 DNS wire response, handling name compression.
func parseDNSResponse(pkt []byte, wantID uint16) ([]string, error) {
	if len(pkt) < 12 {
		return nil, fmt.Errorf("DNS response too short (%d bytes)", len(pkt))
	}
	gotID := binary.BigEndian.Uint16(pkt[0:2])
	if wantID != 0 && gotID != wantID {
		return nil, fmt.Errorf("DNS txID mismatch: got %d want %d", gotID, wantID)
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	rcode := flags & 0x000F
	if rcode != 0 {
		return nil, fmt.Errorf("DNS RCODE %d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))

	off := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(pkt, off)
		if err != nil {
			return nil, err
		}
		if next+4 > len(pkt) {
			return nil, fmt.Errorf("truncated DNS question")
		}
		off = next + 4
	}

	var ips []string
	for i := 0; i < anCount; i++ {
		next, err := skipDNSName(pkt, off)
		if err != nil {
			return nil, err
		}
		if next+10 > len(pkt) {
			return nil, fmt.Errorf("truncated DNS answer")
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(pkt) {
			return nil, fmt.Errorf("truncated DNS rdata")
		}
		if rrType == 1 && rdLen == 4 {
			ip := net.IPv4(pkt[rdataStart], pkt[rdataStart+1], pkt[rdataStart+2], pkt[rdataStart+3])
			ips = append(ips, ip.String())
		}
		off = rdataEnd
	}
	return ips, nil
}

func skipDNSName(pkt []byte, off int) (int, error) {
	for {
		if off >= len(pkt) {
			return 0, fmt.Errorf("DNS name out of bounds")
		}
		l := int(pkt[off])
		if l == 0 {
			return off + 1, nil
		}
		// Compression pointer (11xxxxxx xxxxxxxx)
		if l&0xC0 == 0xC0 {
			if off+1 >= len(pkt) {
				return 0, fmt.Errorf("truncated DNS pointer")
			}
			return off + 2, nil
		}
		off += 1 + l
	}
}

func isBogonIP(ipStr string) bool {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return false
	}
	// 0.0.0.0, 127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16, 100.64.0.0/10
	if ip[0] == 0 || ip[0] == 127 || ip[0] == 10 {
		return true
	}
	if ip[0] == 192 && ip[1] == 168 {
		return true
	}
	if ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127 {
		return true
	}
	return false
}
