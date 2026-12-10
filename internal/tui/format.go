package tui

import (
	"fmt"

	"github.com/charmbracelet/lipgloss"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// tildify shortens a path inside the home directory to ~/...
func tildify(p string) string {
	h, err := os.UserHomeDir()
	if err != nil || h == "" || p == "" {
		return p
	}
	h = filepath.Clean(h)
	if p == h {
		return "~"
	}
	if strings.HasPrefix(p, h+string(filepath.Separator)) {
		return "~" + p[len(h):]
	}
	return p
}

// humanTime renders an RFC 3339 timestamp relative to now: "just now",
// "4 min ago (20:58)", "yesterday 20:58", "3 Dec 20:58".
func humanTime(s string, now time.Time) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	t = t.In(now.Location())
	clock := t.Format("15:04")
	d := now.Sub(t)
	y1, m1, d1 := now.Date()
	y2, m2, d2 := t.Date()
	sameDay := y1 == y2 && m1 == m2 && d1 == d2
	switch {
	case d < 0:
		return t.Format("2 Jan 15:04")
	case d < 30*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min ago (%s)", int(d.Minutes()), clock)
	case sameDay:
		return fmt.Sprintf("%d h ago (%s)", int(d.Hours()), clock)
	case now.AddDate(0, 0, -1).Format("2006-01-02") == t.Format("2006-01-02"):
		return "yesterday " + clock
	case y1 == y2:
		return t.Format("2 Jan 15:04")
	}
	return t.Format("2 Jan 2006 15:04")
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
	h, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(filepath.Join(h, ".ssh", "config"))
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(string(data), "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 || !strings.EqualFold(f[0], "include") {
			continue
		}
		for _, pat := range f[1:] {
			pat = strings.Trim(pat, `"`)
			if strings.HasPrefix(pat, "~/") {
				pat = filepath.Join(h, pat[2:])
			} else if !filepath.IsAbs(pat) {
				pat = filepath.Join(h, ".ssh", pat)
			}
			if ok, _ := filepath.Match(pat, generated); ok {
				return true
			}
		}
	}
	return false
}

// hang wraps text to width with prefix on the first line and the following
// lines indented below it (by extra more columns, for text that sits after a
// label printed by the caller).
func hang(prefix, text string, width int, st lipgloss.Style, extra ...int) string {
	ind := lipgloss.Width(prefix)
	lead := 0
	if len(extra) > 0 {
		lead = extra[0]
	}
	w := max(20, width-ind-lead-1)
	lines := strings.Split(lipgloss.NewStyle().Width(w).Render(text), "\n")
	for i, ln := range lines {
		ln = strings.TrimRight(ln, " ")
		if i == 0 {
			lines[i] = st.Render(prefix + ln)
		} else {
			lines[i] = strings.Repeat(" ", ind+lead) + st.Render(ln)
		}
	}
	return strings.Join(lines, "\n")
}
