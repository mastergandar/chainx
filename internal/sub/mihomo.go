package sub

import (
	"fmt"
	"net"
	"strings"

	"chainx/internal/crypto"
	"chainx/internal/model"
)

func externalExits(st model.State) []model.ExitNode {
	var out []model.ExitNode
	for _, ex := range st.Exits {
		if ex.Builtin || ex.Protocol == "direct" || ex.Protocol == "masque" {
			continue
		}
		out = append(out, ex)
	}
	return out
}

func shouldExportLocalInbounds(st model.State) bool {
	return st.Settings.IncludeLocalInbounds || len(externalExits(st)) == 0
}

func exitDisplayName(ex model.ExitNode) string {
	if ex.Region != "" && ex.Region != "EXT" {
		return fmt.Sprintf("Direct · %s [%s]", ex.Name, ex.Region)
	}
	return "Direct · " + ex.Name
}

// collectNodeNames returns (allNames, chainNames) matching RenderMihomoProvider order.
func collectNodeNames(st model.State, u model.User) ([]string, []string) {
	var allNames []string
	var chainNames []string
	if shouldExportLocalInbounds(st) {
		for _, ib := range st.Inbounds {
			if ib.Enabled {
				allNames = append(allNames, ib.Name)
			}
		}
	} else {
		for _, ex := range externalExits(st) {
			allNames = append(allNames, exitDisplayName(ex))
		}
	}
	exitMap := make(map[string]model.ExitNode, len(st.Exits))
	for _, ex := range st.Exits {
		exitMap[ex.ID] = ex
	}
	for _, ch := range st.Chains {
		if !ch.Enabled || !hasChain(u, ch.ID) {
			continue
		}
		label := ch.Name
		if ch.Mode == "server" && len(ch.ExitIDs) > 0 {
			if ex, ok := exitMap[ch.ExitIDs[0]]; ok && ex.Region != "" {
				label = fmt.Sprintf("%s [%s]", ch.Name, ex.Region)
			}
		}
		chainNames = append(chainNames, label)
		allNames = append(allNames, label)
	}
	return allNames, chainNames
}

// RenderMihomoProvider generates a Mihomo/Clash.Meta proxy-provider YAML for the given user.
// When external Exit nodes exist (and IncludeLocalInbounds is false), direct Exit nodes are exported
// instead of local Entry-VPS inbounds so traffic without a chain never accidentally exits via Entry.
func RenderMihomoProvider(st model.State, u model.User) string {
	var b strings.Builder
	b.WriteString("# ChainX proxy-provider (Mihomo / XKeen-Mihomo)\n")
	b.WriteString("proxies:\n")

	exitMap := make(map[string]model.ExitNode, len(st.Exits))
	for _, ex := range st.Exits {
		exitMap[ex.ID] = ex
	}
	inboundMap := make(map[string]model.Inbound, len(st.Inbounds))
	for _, ib := range st.Inbounds {
		inboundMap[ib.ID] = ib
	}

	emittedExitNames := make(map[string]string) // exitID -> YAML proxy name
	if shouldExportLocalInbounds(st) {
		for _, ib := range st.Inbounds {
			if !ib.Enabled {
				continue
			}
			writeMihomoProxy(&b, st, ib, ib.Name, u.UUID, u.HY2Auth, "")
		}
	} else {
		for _, ex := range externalExits(st) {
			name := exitDisplayName(ex)
			writeMihomoExit(&b, ex, name, "")
			emittedExitNames[ex.ID] = name
		}
	}

	// Chain entries assigned to this user
	for _, ch := range st.Chains {
		if !ch.Enabled || !hasChain(u, ch.ID) {
			continue
		}
		ib, ok := inboundMap[ch.InboundID]
		if !ok || !ib.Enabled {
			continue
		}
		label := ch.Name
		if ch.Mode == "e2e" && len(ch.ExitIDs) > 0 {
			ex, ok := exitMap[ch.ExitIDs[0]]
			if !ok {
				continue
			}
			exitName, already := emittedExitNames[ex.ID]
			if !already {
				exitName = "Exit: " + ex.Name
				writeMihomoExit(&b, ex, exitName, "")
				emittedExitNames[ex.ID] = exitName
			}
			dialer := exitName
			if len(ch.ExitIDs) >= 2 {
				if ex2, ok := exitMap[ch.ExitIDs[1]]; ok {
					exit2Name := "Exit2: " + ex2.Name
					writeMihomoExit(&b, ex2, exit2Name, exitName)
					dialer = exit2Name
				}
			}
			writeMihomoProxy(&b, st, ib, label, u.UUID, u.HY2Auth, dialer)
		} else {
			if len(ch.ExitIDs) > 0 {
				if ex, ok := exitMap[ch.ExitIDs[0]]; ok && ex.Region != "" {
					label = fmt.Sprintf("%s [%s]", ch.Name, ex.Region)
				}
			}
			writeMihomoProxy(&b, st, ib, label,
				crypto.DeriveCredential(u.UUID, ch.ID),
				crypto.DeriveAuth(u.HY2Auth, ch.ID),
				"")
		}
	}

	return b.String()
}

// RenderMihomoFull generates a complete Mihomo config.yaml with DNS, Auto-Best, and Chains groups.
func RenderMihomoFull(st model.State, u model.User) string {
	var b strings.Builder
	writeMihomoDNS(&b, st.DNS)
	b.WriteString(RenderMihomoProvider(st, u))

	allNames, chainNames := collectNodeNames(st, u)

	b.WriteString("\nproxy-groups:\n")
	b.WriteString("  - name: \"🚀 Auto-Best\"\n")
	b.WriteString("    type: url-test\n")
	b.WriteString("    url: https://www.gstatic.com/generate_204\n")
	b.WriteString("    interval: 180\n")
	b.WriteString("    tolerance: 40\n")
	b.WriteString("    proxies:\n")
	for _, n := range allNames {
		fmt.Fprintf(&b, "      - %q\n", n)
	}

	if len(chainNames) > 0 {
		b.WriteString("\n  - name: \"⛓ Chains\"\n")
		b.WriteString("    type: select\n")
		b.WriteString("    proxies:\n")
		for _, n := range chainNames {
			fmt.Fprintf(&b, "      - %q\n", n)
		}
	}

	b.WriteString("\n  - name: \"Proxy\"\n")
	b.WriteString("    type: select\n")
	b.WriteString("    proxies:\n")
	b.WriteString("      - \"🚀 Auto-Best\"\n")
	if len(chainNames) > 0 {
		b.WriteString("      - \"⛓ Chains\"\n")
	}
	for _, n := range allNames {
		fmt.Fprintf(&b, "      - %q\n", n)
	}
	b.WriteString("      - DIRECT\n")

	b.WriteString("\nrules:\n")
	b.WriteString("  - GEOIP,LAN,DIRECT,no-resolve\n")
	b.WriteString("  - MATCH,Proxy\n")
	return b.String()
}

// RenderXKeenMihomo generates a complete Keenetic XKeen-Mihomo config.yaml with Zashboard UI,
// DNS block, ChainX proxies/chains, EU gaming groups (Delta Force & Path of Exile), and .mrs rule-providers.
func RenderXKeenMihomo(st model.State, u model.User) string {
	var b strings.Builder

	b.WriteString("# --- ChainX · XKeen-Mihomo + Zashboard ---\n")
	b.WriteString("port: 7890\n")
	b.WriteString("socks-port: 7891\n")
	b.WriteString("mixed-port: 1080\n")
	b.WriteString("redir-port: 1182\n")
	b.WriteString("tproxy-port: 1181\n")
	b.WriteString("allow-lan: true\n")
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: silent\n")
	b.WriteString("ipv6: false\n")
	b.WriteString("tcp-concurrent: true\n")
	b.WriteString("unified-delay: true\n")
	b.WriteString("geo-auto-update: true\n")
	b.WriteString("geo-update-interval: 168\n")
	b.WriteString("external-controller: 0.0.0.0:9090\n")
	b.WriteString("external-ui: ./zash\n")
	b.WriteString("external-ui-url: \"https://github.com/Zephyruso/zashboard/releases/latest/download/dist-cdn-fonts.zip\"\n")
	b.WriteString("profile: { store-selected: true }\n")
	b.WriteString("sniffer: { enable: true, sniff: { HTTP: { ports: [80, 8080] }, TLS: { ports: [443, 8443] } }, skip-dst-address: [rule-set:telegram@ipcidr] }\n\n")

	b.WriteString("anchors:\n")
	b.WriteString("  a1: &domain { type: http, format: mrs, behavior: domain, interval: 86400 }\n")
	b.WriteString("  a2: &ipcidr { type: http, format: mrs, behavior: ipcidr, interval: 86400 }\n")
	b.WriteString("  a3: &classical { type: http, format: text, behavior: classical, interval: 86400 }\n")
	b.WriteString("  a4: &inline { type: inline, behavior: classical }\n\n")

	writeMihomoDNS(&b, st.DNS)
	b.WriteString(RenderMihomoProvider(st, u))

	allNames, chainNames := collectNodeNames(st, u)

	b.WriteString("\nproxy-groups:\n")
	b.WriteString("  - name: '🚀Auto-Best'\n")
	b.WriteString("    type: url-test\n")
	b.WriteString("    url: https://cp.cloudflare.com/generate_204\n")
	b.WriteString("    interval: 600\n")
	b.WriteString("    tolerance: 50\n")
	b.WriteString("    lazy: false\n")
	b.WriteString("    proxies:\n")
	for _, n := range allNames {
		fmt.Fprintf(&b, "      - %q\n", n)
	}

	if len(chainNames) > 0 {
		b.WriteString("\n  - name: '⛓Chains'\n")
		b.WriteString("    type: select\n")
		b.WriteString("    proxies:\n")
		for _, n := range chainNames {
			fmt.Fprintf(&b, "      - %q\n", n)
		}
	}

	b.WriteString("\n  - name: '🛡️Fallback-Stable'\n")
	b.WriteString("    type: fallback\n")
	b.WriteString("    url: https://cp.cloudflare.com/generate_204\n")
	b.WriteString("    interval: 300\n")
	b.WriteString("    proxies:\n")
	for _, n := range allNames {
		fmt.Fprintf(&b, "      - %q\n", n)
	}

	b.WriteString("\n  - name: '⚙️Manual'\n")
	b.WriteString("    type: select\n")
	b.WriteString("    proxies:\n")
	for _, n := range allNames {
		fmt.Fprintf(&b, "      - %q\n", n)
	}
	b.WriteString("      - DIRECT\n")

	// Gaming EU groups (Chains prioritized first when available)
	gamingChoices := []string{"'🚀Auto-Best'", "'🛡️Fallback-Stable'", "'⚙️Manual'", "DIRECT"}
	if len(chainNames) > 0 {
		gamingChoices = []string{"'⛓Chains'", "'🚀Auto-Best'", "'🛡️Fallback-Stable'", "'⚙️Manual'", "DIRECT"}
	}
	gamingList := "[" + strings.Join(gamingChoices, ", ") + "]"
	fmt.Fprintf(&b, "\n  - name: '🎯Delta Force (EU)'\n    type: select\n    proxies: %s\n", gamingList)
	fmt.Fprintf(&b, "\n  - name: '⚔️Path of Exile (EU)'\n    type: select\n    proxies: %s\n", gamingList)

	svcChoices := "['🚀Auto-Best', '🛡️Fallback-Stable', '⚙️Manual', DIRECT]"
	if len(chainNames) > 0 {
		svcChoices = "['🚀Auto-Best', '⛓Chains', '🛡️Fallback-Stable', '⚙️Manual', DIRECT]"
	}
	services := []struct {
		name string
		icon string
	}{
		{"YouTube", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/YouTube.png"},
		{"Discord", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Discord.png"},
		{"Twitch", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Twitch.png"},
		{"Reddit", "https://www.redditstatic.com/shreddit/assets/favicon/192x192.png"},
		{"Meta", "https://github.com/zxc-rv/assets/raw/main/group-icons/meta.png"},
		{"Spotify", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Spotify.png"},
		{"Speedtest", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Speedtest.png"},
		{"Telegram", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Telegram.png"},
		{"Viber", "https://www.svgrepo.com/show/382714/viber-chat-app.svg"},
		{"Steam", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Steam.png"},
		{"CDN", "https://www.svgrepo.com/show/396567/globe-with-meridians.svg"},
		{"Google", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Google_Search.png"},
		{"GitHub", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/GitHub.png"},
		{"AI", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Bot.png"},
		{"Roblox", "https://www.svgrepo.com/show/443377/brand-roblox.svg"},
		{"Twitter", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Twitter.png"},
	}
	for _, svc := range services {
		fmt.Fprintf(&b, "\n  - name: %s\n    type: select\n    icon: %s\n    proxies: %s\n", svc.name, svc.icon, svcChoices)
	}

	b.WriteString(`
# --- НАСТРОЙКИ GEO-ДАННЫХ ---
geox-url:
  geosite: "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
  geoip: "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.dat"

# --- Провайдеры правил ---
rule-providers:
  adlist@domain: { <<: *domain, url: https://github.com/zxc-rv/ad-filter/releases/latest/download/adlist.mrs }
  akamai@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/akamai.mrs }
  akamai@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/akamai@ipcidr.mrs }
  amazon@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/amazon.mrs }
  amazon@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/amazon@ipcidr.mrs }
  category-ai@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.mrs }
  cdn77@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/cdn77@ipcidr.mrs }
  category-ru@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ru.mrs }
  cloudflare@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cloudflare.mrs }
  cloudflare@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/cloudflare@ipcidr.mrs }
  digitalocean@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/digitalocean.mrs }
  digitalocean@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/digitalocean@ipcidr.mrs }
  discord@classical: { <<: *classical, url: https://github.com/zxc-rv/assets/raw/main/rules/discord.list }
  fastly@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/fastly.mrs }
  fastly@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/fastly@ipcidr.mrs }
  gcore@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/gcore@ipcidr.mrs }
  github@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/github.mrs }
  google@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google.mrs }
  google@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/google@ipcidr.mrs }
  hetzner@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/hetzner.mrs }
  hetzner@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/hetzner@ipcidr.mrs }
  meta@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/meta.mrs }
  meta@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/meta@ipcidr.mrs }
  oracle@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/oracle.mrs }
  oracle@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/oracle@ipcidr.mrs }
  ovh@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/ovh@ipcidr.mrs }
  reddit@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/reddit.mrs }
  refilter@domain: { <<: *domain, url: https://github.com/legiz-ru/mihomo-rule-sets/raw/main/re-filter/domain-rule.mrs }
  scaleway@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/scaleway@ipcidr.mrs }
  spotify@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/spotify.mrs }
  steam@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/steam.mrs }
  speedtest@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/speedtest.mrs }
  telegram@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/telegram.mrs }
  telegram@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/telegram@ipcidr.mrs }
  twitch@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/twitch.mrs }
  twitter@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/twitter.mrs }
  vodafone@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/vodafone@ipcidr.mrs }
  vultr@ipcidr: { <<: *ipcidr, url: https://github.com/zxc-rv/zkeenip-rulesets/releases/latest/download/vultr@ipcidr.mrs }
  youtube@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/youtube.mrs }
  viber@domain: { <<: *domain, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/viber.mrs }
  viber@classical: { <<: *classical, url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/classical/viber.list }
  deltaforce@classical:
    <<: *inline
    payload:
      - DOMAIN-SUFFIX,playdeltaforce.com
      - DOMAIN-SUFFIX,deltaforcegame.com
      - DOMAIN-KEYWORD,deltaforce
      - DOMAIN-SUFFIX,intlgame.com
      - DOMAIN-SUFFIX,levelinfinite.com
      - DOMAIN-SUFFIX,gcloudcs.com
      - DOMAIN-SUFFIX,proximabeta.com
      - DOMAIN-SUFFIX,anticheatexpert.com
  poe@classical:
    <<: *inline
    payload:
      - DOMAIN-SUFFIX,pathofexile.com
      - DOMAIN-SUFFIX,pathofexile2.com
      - DOMAIN-SUFFIX,poecdn.com
      - DOMAIN-SUFFIX,grindinggear.com
      - DOMAIN-SUFFIX,poedb.tw
      - DOMAIN-SUFFIX,poe.ninja
      - DOMAIN-KEYWORD,pathofexile
      - DST-PORT,6112
      - DST-PORT,20481
  user@classical:
    <<: *inline
    payload:
      - DOMAIN-SUFFIX,2ip.io

# --- Правила ---
rules:
`)
	// Auto-bypass own VPS domain/IP & Exit IPs so XKeen-Mihomo never loops or steals SSH traffic
	seenHosts := make(map[string]bool)
	addDirectHost := func(addr string) {
		h := strings.TrimSpace(addr)
		if h == "" || h == "localhost" {
			return
		}
		if ip := net.ParseIP(h); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				s := ip4.String()
				if s != "127.0.0.1" && !seenHosts["ip:"+s] {
					seenHosts["ip:"+s] = true
					fmt.Fprintf(&b, "  - IP-CIDR,%s/32,DIRECT,no-resolve\n", s)
				}
			}
			return
		}
		low := strings.ToLower(h)
		if strings.Contains(low, ".") && !seenHosts["dom:"+low] {
			seenHosts["dom:"+low] = true
			fmt.Fprintf(&b, "  - DOMAIN,%s,DIRECT\n", low)
		}
	}
	addDirectHost(st.Settings.ServerHost)
	addDirectHost(st.Settings.ArgoDomain)
	for _, ex := range st.Exits {
		if ex.ID == "direct" || !ex.Builtin {
			addDirectHost(ex.Address)
		}
	}
	b.WriteString(`  - RULE-SET,adlist@domain,REJECT
  # --- Игровые EU-серверы (выше блокировки QUIC/UDP 443) ---
  - RULE-SET,deltaforce@classical,🎯Delta Force (EU)
  - RULE-SET,poe@classical,⚔️Path of Exile (EU)
  - AND,((DST-PORT,443),(NETWORK,UDP)),REJECT
  # --- Roblox ---
  - IP-ASN,22697,Roblox
  - GEOSITE,roblox,Roblox
  - DOMAIN-SUFFIX,roblox.com,Roblox
  - DOMAIN-SUFFIX,rbxcdn.com,Roblox
  - DOMAIN-SUFFIX,rbxinfra.net,Roblox
  - OR,((DOMAIN-SUFFIX,gql.twitch.tv),(DOMAIN-SUFFIX,usher.ttvnw.net)),⚙️Manual
  - RULE-SET,category-ai@domain,AI
  - RULE-SET,steam@domain,Steam
  - RULE-SET,spotify@domain,Spotify
  - RULE-SET,reddit@domain,Reddit
  - RULE-SET,youtube@domain,YouTube
  - RULE-SET,twitch@domain,Twitch
  - RULE-SET,twitter@domain,Twitter
  - OR,((RULE-SET,viber@domain),(RULE-SET,viber@classical)),Viber
  - RULE-SET,discord@classical,Discord
  - RULE-SET,speedtest@domain,Speedtest
  - OR,((RULE-SET,meta@domain),(RULE-SET,meta@ipcidr,no-resolve)),Meta
  - OR,((RULE-SET,telegram@domain),(RULE-SET,telegram@ipcidr,no-resolve)),Telegram
  - OR,((RULE-SET,refilter@domain),(RULE-SET,user@classical)),⚙️Manual
  - RULE-SET,github@domain,GitHub
  - OR,((RULE-SET,google@domain),(RULE-SET,google@ipcidr)),Google
  - RULE-SET,category-ru@domain,DIRECT
  - OR,((RULE-SET,amazon@domain),(RULE-SET,amazon@ipcidr)),CDN
  - OR,((RULE-SET,akamai@domain),(RULE-SET,akamai@ipcidr)),CDN
  - OR,((RULE-SET,cloudflare@domain),(RULE-SET,cloudflare@ipcidr)),CDN
  - OR,((RULE-SET,digitalocean@domain),(RULE-SET,digitalocean@ipcidr)),CDN
  - OR,((RULE-SET,fastly@domain),(RULE-SET,fastly@ipcidr)),CDN
  - OR,((RULE-SET,oracle@domain),(RULE-SET,oracle@ipcidr)),CDN
  - OR,((RULE-SET,hetzner@domain),(RULE-SET,hetzner@ipcidr)),CDN
  - RULE-SET,scaleway@ipcidr,CDN
  - RULE-SET,ovh@ipcidr,CDN
  - RULE-SET,vultr@ipcidr,CDN
  - RULE-SET,vodafone@ipcidr,CDN
  - RULE-SET,gcore@ipcidr,CDN
  - RULE-SET,cdn77@ipcidr,CDN
  - MATCH,DIRECT
`)
	return b.String()
}

func formatColonFingerprint(hexStr string) string {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(hexStr), ":", ""))
	if len(clean) < 2 {
		return clean
	}
	parts := make([]string, 0, len(clean)/2)
	for i := 0; i+1 < len(clean); i += 2 {
		parts = append(parts, clean[i:i+2])
	}
	if len(clean)%2 == 1 {
		parts = append(parts, clean[len(clean)-1:])
	}
	return strings.Join(parts, ":")
}

func writeMihomoDNS(b *strings.Builder, cfg model.DNSConfig) {
	if !cfg.Enabled || len(cfg.Servers) == 0 {
		return
	}
	var bootstrap, primary, fallback []string
	type policyEntry struct {
		domains []string
		addr    string
	}
	var policies []policyEntry

	for _, s := range cfg.Servers {
		if !s.Enabled {
			continue
		}
		addr := strings.TrimSpace(s.Address)
		if addr == "" {
			continue
		}
		if s.Protocol == "udp" && strings.HasSuffix(addr, ":53") {
			addr = strings.TrimSuffix(addr, ":53")
		}
		if len(s.Domains) > 0 {
			policies = append(policies, policyEntry{domains: s.Domains, addr: addr})
			continue
		}
		switch s.Role {
		case "bootstrap":
			bootstrap = append(bootstrap, addr)
		case "fallback":
			fallback = append(fallback, addr)
		default:
			primary = append(primary, addr)
		}
	}
	if len(bootstrap) == 0 && len(primary) == 0 && len(fallback) == 0 && len(policies) == 0 {
		return
	}

	ipv6 := cfg.QueryStrategy != "UseIPv4"
	mode := cfg.MihomoMode
	if mode == "" {
		mode = "fake-ip"
	}
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	fmt.Fprintf(b, "  ipv6: %v\n", ipv6)
	fmt.Fprintf(b, "  enhanced-mode: %s\n", mode)
	if len(bootstrap) > 0 {
		b.WriteString("  default-nameserver:\n")
		for _, a := range bootstrap {
			fmt.Fprintf(b, "    - %q\n", a)
		}
		b.WriteString("  proxy-server-nameserver:\n")
		for _, a := range bootstrap {
			fmt.Fprintf(b, "    - %q\n", a)
		}
	}
	if len(primary) > 0 {
		b.WriteString("  nameserver:\n")
		for _, a := range primary {
			fmt.Fprintf(b, "    - %q\n", a)
		}
	}
	if len(fallback) > 0 {
		b.WriteString("  fallback:\n")
		for _, a := range fallback {
			fmt.Fprintf(b, "    - %q\n", a)
		}
	}
	if len(policies) > 0 {
		b.WriteString("  nameserver-policy:\n")
		for _, pe := range policies {
			for _, d := range pe.domains {
				fmt.Fprintf(b, "    %q: %q\n", d, pe.addr)
			}
		}
	}
	b.WriteString("\n")
}

func writeMihomoProxy(b *strings.Builder, st model.State, ib model.Inbound, name, uuid, hy2Auth, dialerProxy string) {
	server := st.Settings.ServerHost
	port := ib.Port
	sni := ib.SNI
	if sni == "" {
		sni = st.Settings.SNI
	}
	fp := st.Settings.Fingerprint
	if fp == "" {
		fp = "chrome"
	}

	fmt.Fprintf(b, "  - name: %q\n", name)
	if ib.Protocol == "hysteria" {
		b.WriteString("    type: hysteria2\n")
		fmt.Fprintf(b, "    server: %s\n", server)
		fmt.Fprintf(b, "    port: %d\n", port)
		if ib.PortHopping != "" {
			fmt.Fprintf(b, "    ports: %s\n", strings.ReplaceAll(ib.PortHopping, ":", "-"))
			b.WriteString("    hop-interval: 30\n")
		}
		b.WriteString("    up: \"200 Mbps\"\n")
		b.WriteString("    down: \"1000 Mbps\"\n")
		fmt.Fprintf(b, "    password: %q\n", hy2Auth)
		fmt.Fprintf(b, "    sni: %s\n", sni)
		if hasValidCACert(st) {
			b.WriteString("    skip-cert-verify: false\n")
		} else if st.Settings.TLSCertSHA256 != "" {
			b.WriteString("    skip-cert-verify: false\n")
			fmt.Fprintf(b, "    fingerprint: %s\n", formatColonFingerprint(st.Settings.TLSCertSHA256))
		} else {
			b.WriteString("    skip-cert-verify: true\n")
		}
		b.WriteString("    udp: true\n")
	} else {
		b.WriteString("    type: vless\n")
		if ib.Network == "ws" && st.Settings.ArgoDomain != "" {
			fmt.Fprintf(b, "    server: %s\n", defaultS(st.Settings.PreferredCDN, st.Settings.ArgoDomain))
			b.WriteString("    port: 443\n")
			sni = st.Settings.ArgoDomain
		} else {
			fmt.Fprintf(b, "    server: %s\n", server)
			fmt.Fprintf(b, "    port: %d\n", port)
		}
		fmt.Fprintf(b, "    uuid: %s\n", uuid)
		b.WriteString("    udp: true\n")
		if ib.Flow != "" {
			fmt.Fprintf(b, "    flow: %s\n", ib.Flow)
		}
		b.WriteString("    tls: true\n")
		fmt.Fprintf(b, "    servername: %s\n", sni)
		fmt.Fprintf(b, "    client-fingerprint: %s\n", fp)
		if ib.Security == "reality" {
			b.WriteString("    reality-opts:\n")
			fmt.Fprintf(b, "      public-key: %s\n", st.Settings.RealityPublicKey)
			fmt.Fprintf(b, "      short-id: %q\n", st.Settings.RealityShortID)
			b.WriteString("      support-x25519mlkem768: true\n")
		}
		if ib.ID == "xhttp-h2" {
			b.WriteString("    alpn: [h2]\n")
		}
		if ib.ID == "xhttp-h3" {
			if hasValidCACert(st) {
				b.WriteString("    skip-cert-verify: false\n")
			} else if st.Settings.TLSCertSHA256 != "" {
				b.WriteString("    skip-cert-verify: false\n")
				fmt.Fprintf(b, "    fingerprint: %s\n", formatColonFingerprint(st.Settings.TLSCertSHA256))
			} else {
				b.WriteString("    skip-cert-verify: true\n")
			}
			b.WriteString("    alpn: [h3]\n")
		}
		switch ib.Network {
		case "ws":
			b.WriteString("    skip-cert-verify: false\n")
			b.WriteString("    network: ws\n")
			b.WriteString("    ws-opts:\n")
			fmt.Fprintf(b, "      path: %q\n", ib.Path)
			fmt.Fprintf(b, "      headers:\n        Host: %s\n", sni)
			b.WriteString("      max-early-data: 2560\n")
			b.WriteString("      early-data-header-name: Sec-WebSocket-Protocol\n")
		case "grpc":
			b.WriteString("    network: grpc\n")
			b.WriteString("    grpc-opts:\n")
			fmt.Fprintf(b, "      grpc-service-name: %q\n", ib.ServiceName)
		case "xhttp":
			b.WriteString("    network: xhttp\n")
			b.WriteString("    xhttp-opts:\n")
			fmt.Fprintf(b, "      path: %q\n", ib.Path)
			if ib.ID == "xhttp-h3" {
				b.WriteString("      mode: stream-up\n")
			} else {
				b.WriteString("      mode: auto\n")
			}
		}
	}
	if dialerProxy != "" {
		fmt.Fprintf(b, "    dialer-proxy: %q\n", dialerProxy)
	}
}

func writeMihomoExit(b *strings.Builder, ex model.ExitNode, name, dialerProxy string) {
	if ex.Protocol == "direct" || ex.Protocol == "masque" {
		return
	}
	fmt.Fprintf(b, "  - name: %q\n", name)
	switch ex.Protocol {
	case "ss":
		b.WriteString("    type: ss\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		fmt.Fprintf(b, "    cipher: %s\n", defaultS(ex.Params["method"], "aes-256-gcm"))
		fmt.Fprintf(b, "    password: %q\n", ex.Params["password"])
		b.WriteString("    udp: true\n")
	case "hy2":
		b.WriteString("    type: hysteria2\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		if mp := strings.TrimSpace(ex.Params["mport"]); mp != "" {
			fmt.Fprintf(b, "    ports: %s\n", strings.ReplaceAll(mp, ":", "-"))
			b.WriteString("    hop-interval: 30\n")
		}
		b.WriteString("    up: \"200 Mbps\"\n")
		b.WriteString("    down: \"1000 Mbps\"\n")
		fmt.Fprintf(b, "    password: %q\n", ex.Params["auth"])
		fmt.Fprintf(b, "    sni: %s\n", defaultS(ex.Params["sni"], ex.Address))
		if pin := ex.Params["pinSHA256"]; pin != "" {
			b.WriteString("    skip-cert-verify: false\n")
			fmt.Fprintf(b, "    fingerprint: %s\n", formatColonFingerprint(pin))
		} else {
			b.WriteString("    skip-cert-verify: true\n")
		}
		b.WriteString("    udp: true\n")
	case "vless":
		netType := defaultS(strings.ToLower(ex.Params["network"]), "tcp")
		sec := strings.ToLower(ex.Params["security"])
		fp := defaultS(ex.Params["fp"], "chrome")
		sni := defaultS(ex.Params["sni"], ex.Address)
		b.WriteString("    type: vless\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		fmt.Fprintf(b, "    uuid: %s\n", ex.Params["uuid"])
		fmt.Fprintf(b, "    network: %s\n", netType)
		b.WriteString("    udp: true\n")
		if f := ex.Params["flow"]; f != "" {
			fmt.Fprintf(b, "    flow: %s\n", f)
		}
		if sec == "reality" || sec == "tls" {
			b.WriteString("    tls: true\n")
			fmt.Fprintf(b, "    servername: %s\n", sni)
			fmt.Fprintf(b, "    client-fingerprint: %s\n", fp)
		}
		if sec == "reality" {
			b.WriteString("    reality-opts:\n")
			fmt.Fprintf(b, "      public-key: %s\n", ex.Params["pbk"])
			fmt.Fprintf(b, "      short-id: %q\n", ex.Params["sid"])
			b.WriteString("      support-x25519mlkem768: true\n")
		} else if sec == "tls" {
			if pin := ex.Params["pinSHA256"]; pin != "" {
				b.WriteString("    skip-cert-verify: false\n")
				fmt.Fprintf(b, "    fingerprint: %s\n", formatColonFingerprint(pin))
			} else if ex.Params["insecure"] == "1" || ex.Params["insecure"] == "true" || net.ParseIP(ex.Address) != nil {
				b.WriteString("    skip-cert-verify: true\n")
			}
			if alpn := strings.TrimSpace(ex.Params["alpn"]); alpn != "" {
				fmt.Fprintf(b, "    alpn: [%s]\n", alpn)
			}
		}
		switch netType {
		case "grpc":
			b.WriteString("    grpc-opts:\n")
			fmt.Fprintf(b, "      grpc-service-name: %q\n", defaultS(ex.Params["serviceName"], "cx-grpc"))
		case "ws":
			b.WriteString("    ws-opts:\n")
			fmt.Fprintf(b, "      path: %q\n", defaultS(ex.Params["path"], "/cx-ws"))
			if h := ex.Params["host"]; h != "" {
				fmt.Fprintf(b, "      headers:\n        Host: %s\n", h)
			}
			b.WriteString("      max-early-data: 2560\n")
			b.WriteString("      early-data-header-name: Sec-WebSocket-Protocol\n")
		case "xhttp":
			mode := defaultS(ex.Params["mode"], "auto")
			if strings.Contains(strings.ToLower(ex.Params["alpn"]), "h3") {
				mode = "stream-up"
			} else if ex.Params["alpn"] == "" && sec == "reality" {
				b.WriteString("    alpn: [h2]\n")
			}
			b.WriteString("    xhttp-opts:\n")
			fmt.Fprintf(b, "      path: %q\n", defaultS(ex.Params["path"], "/cx-xh2"))
			fmt.Fprintf(b, "      mode: %s\n", mode)
		}
	case "trojan":
		b.WriteString("    type: trojan\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		fmt.Fprintf(b, "    password: %q\n", ex.Params["password"])
		fmt.Fprintf(b, "    sni: %s\n", defaultS(ex.Params["sni"], ex.Address))
		b.WriteString("    udp: true\n")
	case "socks5":
		b.WriteString("    type: socks5\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		if u := ex.Params["user"]; u != "" {
			fmt.Fprintf(b, "    username: %q\n", u)
			fmt.Fprintf(b, "    password: %q\n", ex.Params["password"])
		}
	case "wireguard":
		b.WriteString("    type: wireguard\n")
		fmt.Fprintf(b, "    server: %s\n", ex.Address)
		fmt.Fprintf(b, "    port: %d\n", ex.Port)
		fmt.Fprintf(b, "    private-key: %s\n", ex.Params["secretKey"])
		fmt.Fprintf(b, "    public-key: %s\n", ex.Params["publicKey"])
		b.WriteString("    udp: true\n")
	}
	if dialerProxy != "" {
		fmt.Fprintf(b, "    dialer-proxy: %q\n", dialerProxy)
	}
}

func hasChain(u model.User, chainID string) bool {
	for _, cid := range u.ChainIDs {
		if cid == chainID {
			return true
		}
	}
	return false
}

func hasValidCACert(st model.State) bool {
	if st.Settings.TLSCertPath == "" {
		return false
	}
	info := crypto.InspectCert(st.Settings.TLSCertPath)
	return info.Exists && !info.SelfSigned
}

func defaultS(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
