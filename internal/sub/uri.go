package sub

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"

	"chainx/internal/crypto"
	"chainx/internal/model"
)

// RenderURIList returns newline-separated share URIs (vless://, hysteria2://) for Android / v2rayNG / FlClash.
func RenderURIList(st model.State, u model.User) string {
	inboundMap := make(map[string]model.Inbound, len(st.Inbounds))
	for _, ib := range st.Inbounds {
		inboundMap[ib.ID] = ib
	}
	exitMap := make(map[string]model.ExitNode, len(st.Exits))
	for _, ex := range st.Exits {
		exitMap[ex.ID] = ex
	}

	var lines []string
	if shouldExportLocalInbounds(st) {
		for _, ib := range st.Inbounds {
			if !ib.Enabled {
				continue
			}
			lines = append(lines, formatShareURI(st, ib, ib.Name, u.UUID, u.HY2Auth))
		}
	} else {
		for _, ex := range externalExits(st) {
			if strings.TrimSpace(ex.RawURI) != "" {
				lines = append(lines, strings.TrimSpace(ex.RawURI))
			}
		}
	}

	for _, ch := range st.Chains {
		if !ch.Enabled || !hasChain(u, ch.ID) {
			continue
		}
		ib, ok := inboundMap[ch.InboundID]
		if !ok || !ib.Enabled {
			continue
		}
		label := ch.Name
		if len(ch.ExitIDs) > 0 {
			if ex, ok := exitMap[ch.ExitIDs[0]]; ok && ex.Region != "" {
				label = fmt.Sprintf("%s [%s]", ch.Name, ex.Region)
			}
		}
		uuid := u.UUID
		auth := u.HY2Auth
		if ch.Mode == "server" {
			uuid = crypto.DeriveCredential(u.UUID, ch.ID)
			auth = crypto.DeriveAuth(u.HY2Auth, ch.ID)
		}
		lines = append(lines, formatShareURI(st, ib, label, uuid, auth))
	}
	return strings.Join(lines, "\n")
}

// RenderURIBase64 returns base64-encoded subscription payload expected by most Android clients.
func RenderURIBase64(st model.State, u model.User) string {
	return base64.StdEncoding.EncodeToString([]byte(RenderURIList(st, u)))
}

func formatShareURI(st model.State, ib model.Inbound, name, uuid, hy2Auth string) string {
	sni := defaultS(ib.SNI, st.Settings.SNI)
	fp := defaultS(st.Settings.Fingerprint, "chrome")
	host := st.Settings.ServerHost
	port := ib.Port
	remark := url.QueryEscape(name)

	if ib.Protocol == "hysteria" {
		q := url.Values{}
		q.Set("sni", sni)
		if !hasValidCACert(st) {
			q.Set("insecure", "1")
			if st.Settings.TLSCertSHA256 != "" {
				q.Set("pinSHA256", st.Settings.TLSCertSHA256)
			}
		}
		if ib.PortHopping != "" {
			q.Set("mport", strings.ReplaceAll(ib.PortHopping, ":", "-"))
		}
		return fmt.Sprintf("hysteria2://%s@%s:%d?%s#%s", url.QueryEscape(hy2Auth), host, port, q.Encode(), remark)
	}

	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("type", ib.Network)
	q.Set("fp", fp)
	if ib.Flow != "" {
		q.Set("flow", ib.Flow)
	}
	if ib.Network == "ws" && st.Settings.ArgoDomain != "" {
		host = defaultS(st.Settings.PreferredCDN, st.Settings.ArgoDomain)
		port = 443
		sni = st.Settings.ArgoDomain
		q.Set("security", "tls")
		q.Set("host", sni)
		q.Set("sni", sni)
		q.Set("path", ib.Path)
	} else {
		q.Set("security", ib.Security)
		q.Set("sni", sni)
		if ib.Security == "reality" {
			q.Set("pbk", st.Settings.RealityPublicKey)
			q.Set("sid", st.Settings.RealityShortID)
		}
		if ib.Network == "grpc" {
			q.Set("serviceName", ib.ServiceName)
		} else if ib.Path != "" {
			q.Set("path", ib.Path)
		}
		if ib.ID == "xhttp-h3" {
			q.Set("alpn", "h3")
			if !hasValidCACert(st) && st.Settings.TLSCertSHA256 != "" {
				q.Set("pinSHA256", st.Settings.TLSCertSHA256)
			}
		}
	}
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s", uuid, host, port, q.Encode(), remark)
}
