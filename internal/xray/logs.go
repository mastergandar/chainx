package xray

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const maxLogTailBytes = 256 * 1024

// ReadXrayLogs returns the tail of Xray's error.log or access.log.
// For error.log, if the file is missing or empty, it falls back to journalctl for chainx-xray.
func ReadXrayLogs(dataDir string, access bool, maxLines int) string {
	maxLines = clampLines(maxLines)
	name := "error.log"
	if access {
		name = "access.log"
	}
	if dataDir != "" {
		p := filepath.Join(dataDir, "xray", name)
		if text, ok := tailFile(p, maxLines); ok && strings.TrimSpace(text) != "" {
			return text
		}
	}
	if access {
		return "Файл access.log пока пуст. Переключите уровень логов Xray на \"info\" или \"debug\", чтобы записывать подключения."
	}
	return ReadJournalUnit("chainx-xray", maxLines)
}

// ReadJournalUnit reads recent logs for an allowlisted ChainX systemd unit.
func ReadJournalUnit(unit string, maxLines int) string {
	if unit != "chainx-xray" && unit != "chainx-panel" {
		return "Недопустимое имя юнита"
	}
	maxLines = clampLines(maxLines)
	if _, err := exec.LookPath("journalctl"); err != nil {
		return fmt.Sprintf("journalctl недоступен на этом хосте (логи %s недоступны).", unit)
	}
	out, err := exec.Command("journalctl", "-u", unit, "-n", strconv.Itoa(maxLines), "--no-pager").CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return text
		}
		return fmt.Sprintf("Не удалось прочитать журнал %s: %v", unit, err)
	}
	if text == "" {
		return fmt.Sprintf("Журнал %s пуст.", unit)
	}
	return text
}

// ClearXrayLogs truncates error.log and access.log if they exist.
func ClearXrayLogs(dataDir string) error {
	if dataDir == "" {
		return nil
	}
	for _, name := range []string{"error.log", "access.log"} {
		p := filepath.Join(dataDir, "xray", name)
		if _, err := os.Stat(p); err == nil {
			if err := os.Truncate(p, 0); err != nil {
				return err
			}
		}
	}
	return nil
}

func clampLines(n int) int {
	if n <= 0 {
		return 150
	}
	if n < 20 {
		return 20
	}
	if n > 500 {
		return 500
	}
	return n
}

func tailFile(path string, maxLines int) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", false
	}
	size := info.Size()
	if size == 0 {
		return "", true
	}
	start := int64(0)
	if size > maxLogTailBytes {
		start = size - maxLogTailBytes
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return "", false
	}
	buf, err := io.ReadAll(f)
	if err != nil {
		return "", false
	}
	lines := strings.Split(strings.ReplaceAll(string(buf), "\r\n", "\n"), "\n")
	if start > 0 && len(lines) > 1 {
		lines = lines[1:]
	}
	// Drop trailing empty line from final newline
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n"), true
}
