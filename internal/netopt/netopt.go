package netopt

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"chainx/internal/model"
	"chainx/internal/xray"
)

const sysctlConfPath = "/etc/sysctl.d/99-chainx-quic.conf"

const lowLatencySysctlConf = `# ChainX Low-Latency & QUIC / Hysteria2 / HTTP3 tuning
net.ipv4.tcp_congestion_control = bbr
net.core.default_qdisc = fq
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.core.somaxconn = 8192
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_keepalive_time = 60
net.ipv4.tcp_keepalive_intvl = 15
`

// Audit inspects Linux kernel network sysctls, load average, and memory usage.
func Audit() model.NetAudit {
	items := []model.SysctlItem{
		checkSysctl("net.ipv4.tcp_congestion_control", "TCP BBR (анти-буферблоат)", "bbr", func(v string) bool {
			return v == "bbr"
		}),
		checkSysctl("net.core.default_qdisc", "Планировщик пакетов FQ", "fq", func(v string) bool {
			return v == "fq" || v == "fq_codel" || v == "cake"
		}),
		checkSysctl("net.core.rmem_max", "UDP/QUIC буфер приёма (16 МБ)", "16777216", func(v string) bool {
			return atoiOr(v, 0) >= 16777216
		}),
		checkSysctl("net.core.wmem_max", "UDP/QUIC буфер отправки (16 МБ)", "16777216", func(v string) bool {
			return atoiOr(v, 0) >= 16777216
		}),
		checkSysctl("net.ipv4.tcp_fastopen", "TCP Fast Open (клиент + сервер)", "3", func(v string) bool {
			return atoiOr(v, 0) >= 3
		}),
		checkSysctl("net.ipv4.tcp_notsent_lowat", "Минимум очереди отправки TCP (16 КБ)", "16384", func(v string) bool {
			n := atoiOr(v, 0)
			return n > 0 && n <= 65536
		}),
		checkSysctl("net.ipv4.tcp_slow_start_after_idle", "Без просадки скорости после пауз", "0", func(v string) bool {
			return v == "0"
		}),
		checkSysctl("net.ipv4.tcp_mtu_probing", "Автоподбор MTU на туннелях", "1", func(v string) bool {
			return v == "1" || v == "2"
		}),
	}

	allOK := true
	for _, it := range items {
		if !it.OK {
			allOK = false
			break
		}
	}

	return model.NetAudit{
		LoadAvg:    readLoadAvg(),
		MemSummary: readMemSummary(),
		AllOK:      allOK,
		Items:      items,
	}
}

// Optimize writes and applies the ChainX low-latency sysctl profile (no-op in dry-run).
func Optimize(dryRun bool) (model.NetAudit, error) {
	if dryRun {
		return Audit(), nil
	}
	_ = exec.Command("modprobe", "tcp_bbr").Run()
	if err := os.MkdirAll("/etc/sysctl.d", 0o755); err != nil {
		return Audit(), err
	}
	if err := os.WriteFile(sysctlConfPath, []byte(lowLatencySysctlConf), 0o644); err != nil {
		return Audit(), err
	}
	out, err := exec.Command("sysctl", "-p", sysctlConfPath).CombinedOutput()
	if err != nil {
		return Audit(), fmt.Errorf("sysctl -p failed: %s", strings.TrimSpace(string(out)))
	}
	return Audit(), nil
}

// BenchmarkExits runs multi-sample latency, jitter, and packet-loss probes against all exits in parallel.
func BenchmarkExits(exits []model.ExitNode, samples int) []model.ExitBenchResult {
	if samples <= 0 {
		samples = 8
	}
	if samples < 4 {
		samples = 4
	}
	if samples > 15 {
		samples = 15
	}

	results := make([]model.ExitBenchResult, len(exits))
	var wg sync.WaitGroup
	for i, ex := range exits {
		i, ex := i, ex
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ex.Protocol == "direct" {
				results[i] = model.ExitBenchResult{
					ExitID:   ex.ID,
					Name:     ex.Name,
					Protocol: ex.Protocol,
					Address:  ex.Address,
					Samples:  samples,
					MinMs:    1,
					AvgMs:    1,
					MaxMs:    1,
					JitterMs: 0,
					LossPct:  0,
					Verdict:  "excellent",
				}
				return
			}
			var rtts []int
			failed := 0
			for s := 0; s < samples; s++ {
				ms := xray.ProbeExit(ex, 1200*time.Millisecond)
				if ms > 0 {
					rtts = append(rtts, ms)
				} else {
					failed++
				}
				if s < samples-1 {
					time.Sleep(60 * time.Millisecond)
				}
			}
			res := model.ExitBenchResult{
				ExitID:   ex.ID,
				Name:     ex.Name,
				Protocol: ex.Protocol,
				Address:  ex.Address,
				Samples:  samples,
				LossPct:  (failed * 100) / samples,
			}
			if len(rtts) == 0 {
				res.Verdict = "down"
				results[i] = res
				return
			}
			minMs, maxMs, sum := rtts[0], rtts[0], 0
			for _, v := range rtts {
				if v < minMs {
					minMs = v
				}
				if v > maxMs {
					maxMs = v
				}
				sum += v
			}
			avgMs := int(math.Round(float64(sum) / float64(len(rtts))))
			jitterMs := 0
			if len(rtts) >= 2 {
				diffSum := 0
				for k := 1; k < len(rtts); k++ {
					d := rtts[k] - rtts[k-1]
					if d < 0 {
						d = -d
					}
					diffSum += d
				}
				jitterMs = int(math.Round(float64(diffSum) / float64(len(rtts)-1)))
			}
			res.MinMs = minMs
			res.AvgMs = avgMs
			res.MaxMs = maxMs
			res.JitterMs = jitterMs
			switch {
			case res.LossPct == 0 && res.JitterMs <= 5:
				res.Verdict = "excellent"
			case res.LossPct <= 15 && res.JitterMs <= 15:
				res.Verdict = "good"
			default:
				res.Verdict = "unstable"
			}
			results[i] = res
		}()
	}
	wg.Wait()
	return results
}

func checkSysctl(key, label, recommended string, okFn func(string) bool) model.SysctlItem {
	p := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	data, err := os.ReadFile(p)
	if err != nil {
		return model.SysctlItem{
			Key:         key,
			Label:       label,
			Current:     "n/a",
			Recommended: recommended,
			OK:          false,
		}
	}
	cur := strings.TrimSpace(string(data))
	return model.SysctlItem{
		Key:         key,
		Label:       label,
		Current:     cur,
		Recommended: recommended,
		OK:          okFn(cur),
	}
}

func readLoadAvg() string {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "n/a"
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 3 {
		return strings.Join(fields[:3], " ")
	}
	return strings.TrimSpace(string(data))
}

func readMemSummary() string {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return "n/a"
	}
	var totalKB, availKB int64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "MemTotal:" {
			totalKB, _ = strconv.ParseInt(fields[1], 10, 64)
		} else if fields[0] == "MemAvailable:" {
			availKB, _ = strconv.ParseInt(fields[1], 10, 64)
		}
	}
	if totalKB <= 0 {
		return "n/a"
	}
	usedMB := (totalKB - availKB) / 1024
	totalMB := totalKB / 1024
	return fmt.Sprintf("%d / %d MB", usedMB, totalMB)
}

func atoiOr(s string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return fallback
	}
	return n
}
