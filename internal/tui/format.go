package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// tildify shortens a path inside the home directory to ~/...
func tildify(path string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" || path == "" {
		return path
	}
	home = filepath.Clean(home)
	if path == home {
		return "~"
	}
	if strings.HasPrefix(path, home+string(filepath.Separator)) {
		return "~" + path[len(home):]
	}
	return path
}

// humanTime renders an RFC 3339 timestamp relative to now: "just now",
// "4 min ago (20:58)", "yesterday 20:58", "3 Dec 20:58".
func humanTime(timestamp string, now time.Time) string {
	when, err := time.Parse(time.RFC3339, timestamp)
	if err != nil {
		return timestamp
	}
	when = when.In(now.Location())
	clock := when.Format("15:04")
	ago := now.Sub(when)
	nowYear, nowMonth, nowDay := now.Date()
	year, month, day := when.Date()
	sameDay := nowYear == year && nowMonth == month && nowDay == day
	switch {
	case ago < 0:
		return when.Format("2 Jan 15:04")
	case ago < 30*time.Second:
		return "just now"
	case ago < time.Minute:
		return fmt.Sprintf("%d s ago", int(ago.Seconds()))
	case ago < time.Hour:
		return fmt.Sprintf("%d min ago (%s)", int(ago.Minutes()), clock)
	case sameDay:
		return fmt.Sprintf("%d h ago (%s)", int(ago.Hours()), clock)
	case now.AddDate(0, 0, -1).Format("2006-01-02") == when.Format("2006-01-02"):
		return "yesterday " + clock
	case nowYear == year:
		return when.Format("2 Jan 15:04")
	}
	return when.Format("2 Jan 2006 15:04")
}

func humanSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
}

// sshConfigIncluded reports whether ~/.ssh/config has an Include line that
// matches the generated file (patterns, ~ and paths relative to ~/.ssh).
func sshConfigIncluded(generated string) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		words := strings.Fields(line)
		if len(words) < 2 || !strings.EqualFold(words[0], "include") {
			continue
		}
		for _, pattern := range words[1:] {
			pattern = strings.Trim(pattern, `"`)
			if strings.HasPrefix(pattern, "~/") {
				pattern = filepath.Join(home, pattern[2:])
			} else if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(home, ".ssh", pattern)
			}
			if ok, _ := filepath.Match(pattern, generated); ok {
				return true
			}
		}
	}
	return false
}

// hang wraps text to width with prefix on the first line and the following
// lines indented below it (by extra more columns, for text that sits after a
// label printed by the caller).
func hang(prefix, text string, width int, style lipgloss.Style, extra ...int) string {
	prefixWidth := lipgloss.Width(prefix)
	lead := 0
	if len(extra) > 0 {
		lead = extra[0]
	}
	wrapWidth := max(20, width-prefixWidth-lead-1)
	lines := strings.Split(lipgloss.NewStyle().Width(wrapWidth).Render(text), "\n")
	for i, line := range lines {
		line = strings.TrimRight(line, " ")
		if i == 0 {
			lines[i] = style.Render(prefix + line)
		} else {
			lines[i] = strings.Repeat(" ", prefixWidth+lead) + style.Render(line)
		}
	}
	return strings.Join(lines, "\n")
}
