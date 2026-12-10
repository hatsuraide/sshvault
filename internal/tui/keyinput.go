package tui

import (
	"os"
	"strings"
)

// loadKeyInput accepts either a path to a private key file or the key itself
// pasted into the field. The text input flattens line breaks into spaces, so a
// pasted PEM block is rebuilt here into its canonical multi-line form.
func loadKeyInput(in string) ([]byte, error) {
	in = strings.TrimSpace(in)
	if strings.Contains(in, "-----BEGIN") {
		return []byte(normalizePEM(in)), nil
	}
	return os.ReadFile(expand(in))
}

func normalizePEM(s string) string {
	s = strings.ReplaceAll(s, `\n`, "\n")
	i := strings.Index(s, "-----BEGIN ")
	if i < 0 {
		return s
	}
	s = s[i:]
	hEnd := strings.Index(s[11:], "-----")
	if hEnd < 0 {
		return s
	}
	hEnd += 11 + 5
	header := s[:hEnd]
	rest := s[hEnd:]
	fi := strings.Index(rest, "-----END ")
	if fi < 0 {
		return s
	}
	body := strings.Join(strings.Fields(rest[:fi]), "")
	footer := strings.TrimSpace(rest[fi:])
	if j := strings.Index(footer[9:], "-----"); j >= 0 {
		footer = footer[:9+j+5]
	}
	var b strings.Builder
	b.WriteString(header + "\n")
	for len(body) > 70 {
		b.WriteString(body[:70] + "\n")
		body = body[70:]
	}
	if body != "" {
		b.WriteString(body + "\n")
	}
	b.WriteString(footer + "\n")
	return b.String()
}
