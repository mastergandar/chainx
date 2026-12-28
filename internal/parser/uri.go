package parser

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"chainx/internal/crypto"
	"chainx/internal/model"
)

// ParseURI parses a proxy share URI (vless://, hy2://, hysteria2://, ss://, trojan://, socks5://)
// or a WireGuard INI config into a normalized model.ExitNode.
func ParseURI(raw string) (model.ExitNode, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return model.ExitNode{}, fmt.Errorf("empty URI or config")
	}

	// Detect WireGuard INI config block
	if strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]") {
		return parseWireGuard(text)
	}

	u, err := url.Parse(text)
	if err != nil {
		return model.ExitNode{}, fmt.Errorf("invalid URI: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "vless":
		return parseVLESS(u, text)
	case "hy2", "hysteria2":
		return parseHY2(u, text)
	case "ss":
		return parseShadowsocks(u, text)
	case "trojan":
		return parseTrojan(u, text)
	case "socks5", "socks":
		return parseSOCKS5(u, text)
	default:
		return model.ExitNode{}, fmt.Errorf("unsupported scheme %q (expected vless, hy2, ss, trojan, socks5, or WireGuard config)", scheme)
	}
}

func parseRemark(u *url.URL, fallback string) string {
	if u.Fragment != "" {
		if decoded, err := url.QueryUnescape(u.Fragment); err == nil && strings.TrimSpace(decoded) != "" {
			return strings.TrimSpace(decoded)
		}
		return strings.TrimSpace(u.Fragment)
	}
	return fallback
}

func splitHostPort(hostport string, defaultPort int) (string, int, error) {
	if hostport == "" {
		return "", 0, fmt.Errorf("missing host")
	}
	if strings.Contains(hostport, ":") {
		h, pStr, err := net.SplitHostPort(hostport)
		if err == nil {
			p, err := strconv.Atoi(pStr)
			if err != nil || p < 1 || p > 65535 {
				return "", 0, fmt.Errorf("invalid port %q", pStr)
			}
			return h, p, nil
		}
		// Could be bare IPv6 without brackets
		if strings.Count(hostport, ":") > 1 && !strings.HasPrefix(hostport, "[") {
			return hostport, defaultPort, nil
		}
		return "", 0, fmt.Errorf("invalid host:port %q", hostport)
	}
	return hostport, defaultPort, nil
}

func parseVLESS(u *url.URL, raw string) (model.ExitNode, error) {
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if uuid == "" {
		return model.ExitNode{}, fmt.Errorf("vless URI missing UUID")
	}
	host, port, err := splitHostPort(u.Host, 443)
	if err != nil {
		return model.ExitNode{}, fmt.Errorf("vless: %w", err)
	}
	q := u.Query()
	network := strings.ToLower(q.Get("type"))
	if network == "" {
		network = "tcp"
	}
	security := strings.ToLower(q.Get("security"))
	if security == "" {
		security = "none"
	}

	udp := model.UDPQualityXUDP
	tag := "vless / xudp"
	if network == "ws" || network == "httpupgrade" {
		udp = model.UDPQualityTCP
		tag = "vless / ws"
	} else if network == "xhttp" && (q.Get("alpn") == "h3" || strings.Contains(strings.ToLower(q.Get("mode")), "h3")) {
		udp = model.UDPQualityNative
		tag = "vless / h3"
	}

	params := map[string]string{
		"uuid":        uuid,
		"network":     network,
		"security":    security,
		"sni":         q.Get("sni"),
		"pbk":         q.Get("pbk"),
		"sid":         q.Get("sid"),
		"fp":          q.Get("fp"),
		"flow":        q.Get("flow"),
		"path":        q.Get("path"),
		"host":        q.Get("host"),
		"serviceName": q.Get("serviceName"),
		"alpn":        q.Get("alpn"),
		"mode":        q.Get("mode"),
		"pinSHA256":   q.Get("pinSHA256"),
		"pcs":         q.Get("pcs"),
		"insecure":    q.Get("insecure"),
		"encryption":  defaultStr(q.Get("encryption"), "none"),
	}

	name := parseRemark(u, "VLESS-"+host)
	return model.ExitNode{
		ID:         "ex-" + crypto.NewToken(""),
		Name:       name,
		Protocol:   "vless",
		Tag:        tag,
		Address:    host,
		Port:       port,
		Region:     guessRegion(name),
		UDPQuality: udp,
		RawURI:     raw,
		Params:     params,
	}, nil
}

func parseHY2(u *url.URL, raw string) (model.ExitNode, error) {
	auth := ""
	if u.User != nil {
		auth = u.User.Username()
		if pw, ok := u.User.Password(); ok && pw != "" {
			auth = auth + ":" + pw
		}
	}
	if auth == "" {
		return model.ExitNode{}, fmt.Errorf("hysteria2 URI missing auth password")
	}
	host, port, err := splitHostPort(u.Host, 443)
	if err != nil {
		return model.ExitNode{}, fmt.Errorf("hysteria2: %w", err)
	}
	q := u.Query()
	params := map[string]string{
		"auth":      auth,
		"sni":       defaultStr(q.Get("sni"), host),
		"pinSHA256": q.Get("pinSHA256"),
		"insecure":  q.Get("insecure"),
		"mport":     q.Get("mport"),
		"obfs":      q.Get("obfs"),
		"obfsPw":    q.Get("obfs-password"),
	}

	name := parseRemark(u, "HY2-"+host)
	return model.ExitNode{
		ID:         "ex-" + crypto.NewToken(""),
		Name:       name,
		Protocol:   "hy2",
		Tag:        "hy2 / udp",
		Address:    host,
		Port:       port,
		Region:     guessRegion(name),
		UDPQuality: model.UDPQualityNative,
		RawURI:     raw,
		Params:     params,
	}, nil
}

func parseShadowsocks(u *url.URL, raw string) (model.ExitNode, error) {
	// Formats supported:
	// 1. ss://BASE64(method:password)@host:port#remark (SIP002)
	// 2. ss://method:password@host:port#remark (SS-2022 plain or URL-encoded)
	// 3. ss://BASE64(method:password@host:port)#remark (legacy)
	var method, password, host string
	var port int

	if u.Host != "" && u.User != nil {
		userInfo := u.User.String()
		if pw, hasPw := u.User.Password(); hasPw {
			method = u.User.Username()
			password = pw
		} else if decoded, ok := tryDecodeBase64(userInfo); ok && strings.Contains(decoded, ":") {
			parts := strings.SplitN(decoded, ":", 2)
			method, password = parts[0], parts[1]
		} else {
			return model.ExitNode{}, fmt.Errorf("ss URI invalid userinfo encoding")
		}
		var err error
		host, port, err = splitHostPort(u.Host, 8388)
		if err != nil {
			return model.ExitNode{}, fmt.Errorf("ss: %w", err)
		}
	} else {
		// Legacy format: everything between ss:// and # is base64
		body := strings.TrimPrefix(raw, "ss://")
		if idx := strings.IndexByte(body, '#'); idx >= 0 {
			body = body[:idx]
		}
		decoded, ok := tryDecodeBase64(body)
		if !ok {
			return model.ExitNode{}, fmt.Errorf("ss legacy URI invalid base64")
		}
		at := strings.LastIndexByte(decoded, '@')
		if at < 0 {
			return model.ExitNode{}, fmt.Errorf("ss URI missing @")
		}
		cred := decoded[:at]
		hostport := decoded[at+1:]
		parts := strings.SplitN(cred, ":", 2)
		if len(parts) != 2 {
			return model.ExitNode{}, fmt.Errorf("ss URI missing method:password")
		}
		method, password = parts[0], parts[1]
		var err error
		host, port, err = splitHostPort(hostport, 8388)
		if err != nil {
			return model.ExitNode{}, fmt.Errorf("ss: %w", err)
		}
	}

	if method == "" || password == "" {
		return model.ExitNode{}, fmt.Errorf("ss URI missing method or password")
	}

	tag := "ss / udp"
	if strings.HasPrefix(method, "2022-") {
		tag = "ss22 / udp"
	}
	name := parseRemark(u, "SS-"+host)
	return model.ExitNode{
		ID:         "ex-" + crypto.NewToken(""),
		Name:       name,
		Protocol:   "ss",
		Tag:        tag,
		Address:    host,
		Port:       port,
		Region:     guessRegion(name),
		UDPQuality: model.UDPQualityNative,
		RawURI:     raw,
		Params: map[string]string{
			"method":   method,
			"password": password,
		},
	}, nil
}

func parseTrojan(u *url.URL, raw string) (model.ExitNode, error) {
	pw := ""
	if u.User != nil {
		pw = u.User.Username()
	}
	if pw == "" {
		return model.ExitNode{}, fmt.Errorf("trojan URI missing password")
	}
	host, port, err := splitHostPort(u.Host, 443)
	if err != nil {
		return model.ExitNode{}, fmt.Errorf("trojan: %w", err)
	}
	q := u.Query()
	network := defaultStr(strings.ToLower(q.Get("type")), "tcp")
	udp := model.UDPQualityXUDP
	tag := "trojan / xudp"
	if network == "ws" {
		udp = model.UDPQualityTCP
		tag = "trojan / ws"
	}

	name := parseRemark(u, "Trojan-"+host)
	return model.ExitNode{
		ID:         "ex-" + crypto.NewToken(""),
		Name:       name,
		Protocol:   "trojan",
		Tag:        tag,
		Address:    host,
		Port:       port,
		Region:     guessRegion(name),
		UDPQuality: udp,
		RawURI:     raw,
		Params: map[string]string{
			"password": pw,
			"network":  network,
			"sni":      defaultStr(q.Get("sni"), host),
			"path":     q.Get("path"),
			"host":     q.Get("host"),
			"fp":       q.Get("fp"),
		},
	}, nil
}

func parseSOCKS5(u *url.URL, raw string) (model.ExitNode, error) {
	host, port, err := splitHostPort(u.Host, 1080)
	if err != nil {
		return model.ExitNode{}, fmt.Errorf("socks5: %w", err)
	}
	params := map[string]string{}
	if u.User != nil {
		params["user"] = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			params["password"] = pw
		}
	}
	name := parseRemark(u, "SOCKS5-"+host)
	return model.ExitNode{
		ID:         "ex-" + crypto.NewToken(""),
		Name:       name,
		Protocol:   "socks5",
		Tag:        "socks / tcp",
		Address:    host,
		Port:       port,
		Region:     guessRegion(name),
		UDPQuality: model.UDPQualityTCP,
		RawURI:     raw,
		Params:     params,
	}, nil
}

func parseWireGuard(text string) (model.ExitNode, error) {
	params := map[string]string{}
	var section string
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := strings.TrimSpace(parts[1])
		switch section + "." + k {
		case "interface.privatekey":
			params["secretKey"] = v
		case "interface.address":
			params["localAddress"] = v
		case "interface.mtu":
			params["mtu"] = v
		case "peer.publickey":
			params["publicKey"] = v
		case "peer.presharedkey":
			params["preSharedKey"] = v
		case "peer.endpoint":
			params["endpoint"] = v
		}
	}
	if params["secretKey"] == "" || params["publicKey"] == "" || params["endpoint"] == "" {
		return model.ExitNode{}, fmt.Errorf("WireGuard config missing PrivateKey, PublicKey, or Endpoint")
	}
	host, port, err := splitHostPort(params["endpoint"], 51820)
	if err != nil {
		return model.ExitNode{}, fmt.Errorf("wireguard endpoint: %w", err)
	}
	return model.ExitNode{
		ID:         "ex-" + crypto.NewToken(""),
		Name:       "WG-" + host,
		Protocol:   "wireguard",
		Tag:        "wg / udp",
		Address:    host,
		Port:       port,
		Region:     "WG",
		UDPQuality: model.UDPQualityNative,
		RawURI:     text,
		Params:     params,
	}, nil
}

func tryDecodeBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), true
		}
	}
	return "", false
}

func defaultStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func guessRegion(name string) string {
	upper := strings.ToUpper(name)
	for _, code := range []string{"DE", "NL", "FI", "SE", "PL", "US", "UK", "GB", "FR", "RU", "KZ", "TR", "SG", "JP", "EE", "LV", "LT"} {
		if strings.Contains(upper, code+"-") || strings.Contains(upper, "-"+code) || strings.HasPrefix(upper, code+" ") || strings.Contains(upper, " "+code) {
			return code
		}
	}
	return "EXT"
}
