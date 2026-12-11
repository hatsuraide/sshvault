package tui

import (
	"os"
	"strings"
)

// loadKeyInput accepts either a path to a private key file or the key itself
// pasted into the field. The text input flattens line breaks into spaces, so a
// pasted PEM block is rebuilt here into its canonical multi-line form.
func loadKeyInput(input string) ([]byte, error) {
	input = strings.TrimSpace(input)
	if strings.Contains(input, "-----BEGIN") {
		return []byte(normalizePEM(input)), nil
	}
	return os.ReadFile(expand(input))
}

// normalizePEM rebuilds a PEM block whose line breaks were lost: header line,
// base64 body in 70-column lines, footer line. Text it cannot parse is
// returned as it is (after turning literal \n into newlines).
func normalizePEM(text string) string {
	const beginMarker, endMarker, dashes = "-----BEGIN ", "-----END ", "-----"
	text = strings.ReplaceAll(text, `\n`, "\n")
	start := strings.Index(text, beginMarker)
	if start < 0 {
		return text
	}
	text = text[start:]
	headerEnd := strings.Index(text[len(beginMarker):], dashes)
	if headerEnd < 0 {
		return text
	}
	headerEnd += len(beginMarker) + len(dashes)
	header := text[:headerEnd]
	rest := text[headerEnd:]
	footerStart := strings.Index(rest, endMarker)
	if footerStart < 0 {
		return text
	}
	body := strings.Join(strings.Fields(rest[:footerStart]), "")
	footer := strings.TrimSpace(rest[footerStart:])
	if labelEnd := strings.Index(footer[len(endMarker):], dashes); labelEnd >= 0 {
		footer = footer[:len(endMarker)+labelEnd+len(dashes)]
	}
	var out strings.Builder
	out.WriteString(header + "\n")
	for len(body) > 70 {
		out.WriteString(body[:70] + "\n")
		body = body[70:]
	}
	if body != "" {
		out.WriteString(body + "\n")
	}
	out.WriteString(footer + "\n")
	return out.String()
}
