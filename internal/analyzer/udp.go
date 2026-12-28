package analyzer

import "chainx/internal/model"

// Assess evaluates UDP / gaming suitability and estimates total RTT for an inbound + exit chain.
func Assess(inbound model.Inbound, exits []model.ExitNode) model.UDPAssessment {
	hasTCP := inbound.UDPQuality == model.UDPQualityTCP
	hasXUDP := inbound.UDPQuality == model.UDPQualityXUDP

	basePing := estimateInboundPing(inbound)
	exitPing := 0
	for _, ex := range exits {
		if ex.UDPQuality == model.UDPQualityTCP {
			hasTCP = true
		} else if ex.UDPQuality == model.UDPQualityXUDP {
			hasXUDP = true
		}
		if ex.Protocol != "direct" {
			if ex.PingMs > 0 {
				exitPing += ex.PingMs
			} else {
				exitPing += defaultExitPing(ex)
			}
		}
	}

	totalPing := basePing + exitPing
	if totalPing <= 0 {
		totalPing = 30
	}

	if hasTCP {
		return model.UDPAssessment{
			Level:           "err",
			Label:           "UDP-over-TCP (Web Only)",
			Short:           "HoL-blocking",
			Description:     "В цепочке есть TCP/CDN/MASQUE-звено: подходит для браузера и YouTube, но в онлайн-играх будут потери и скачки пинга.",
			EstimatedPingMs: totalPing,
		}
	}

	if hasXUDP {
		return model.UDPAssessment{
			Level:           "warn",
			Label:           "TCP / XUDP (Умеренно)",
			Short:           "TCP / XUDP",
			Description:     "Стабильно для веба, Discord и загрузок; при потерях пакетов возможны микро-фризы в шутерах.",
			EstimatedPingMs: totalPing,
		}
	}

	return model.UDPAssessment{
		Level:           "ok",
		Label:           "Gaming UDP OK",
		Short:           "Gaming UDP",
		Description:     "Нативный UDP на каждом звене (QUIC / SS-2022 / WireGuard). Оптимально для игр с минимальным джиттером.",
		EstimatedPingMs: totalPing,
	}
}

func estimateInboundPing(ib model.Inbound) int {
	switch ib.ID {
	case "ws":
		return 38
	case "hy2", "xhttp-h3":
		return 16
	default:
		return 20
	}
}

func defaultExitPing(ex model.ExitNode) int {
	switch ex.Protocol {
	case "masque":
		return 26
	case "ss", "hy2", "wireguard":
		return 18
	default:
		return 28
	}
}
