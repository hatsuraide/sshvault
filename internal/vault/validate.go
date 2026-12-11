package vault

import (
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// Values from imports and from a Termix server end up in the generated ssh
// config, where whitespace, quotes, '%' (token expansion) or a newline can
// inject directives such as ProxyCommand. These validators are deliberately
// strict; entries that fail them are skipped, never "cleaned up".

func badRune(r rune) bool {
	return r <= ' ' || r == 0x7f || unicode.IsControl(r) || unicode.IsSpace(r) || strings.ContainsRune("\"'`%#\\;|&<>$", r)
}

func clean(value string, maxLen int) bool {
	if value == "" || len(value) > maxLen {
		return false
	}
	for _, r := range value {
		if badRune(r) {
			return false
		}
	}
	return !strings.HasPrefix(value, "-")
}

// ValidHostname accepts DNS names, IPv4 and IPv6 literals (no whitespace/quotes/%).
func ValidHostname(s string) bool { return clean(s, 253) }

// ValidUser accepts typical login names, including user@domain.
func ValidUser(s string) bool { return clean(s, 128) }

// ValidPattern accepts an ssh Host pattern (wildcards allowed).
func ValidPattern(s string) bool { return clean(strings.TrimPrefix(s, "!"), 253) }

// CanonicalPublicKey parses an authorized_keys line and returns its canonical
// form without the comment; ok is false if it is not a valid public key.
func CanonicalPublicKey(s string) (string, bool) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), true
}
