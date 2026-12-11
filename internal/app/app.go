// Package app holds actions shared by the CLI and the TUI.
package app

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/keyring"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/sshconfig"
	"github.com/hatsuraide/sshvault/internal/termix"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// WriteSSHConfig regenerates the ssh config and public key files.
func WriteSSHConfig(s *vault.Store, cfg settings.Settings) error {
	return sshconfig.Write(s.Doc, cfg.SSHConfigPath, settings.PubDir())
}

// Commit saves the vault and regenerates the ssh config.
func Commit(s *vault.Store, cfg settings.Settings) error {
	if err := s.Save(); err != nil {
		return err
	}
	return WriteSSHConfig(s, cfg)
}

// StoredPassphrase returns the vault passphrase from env or the keyring ("" if none).
func StoredPassphrase(cfg settings.Settings) string {
	if v, ok := os.LookupEnv("SSHVAULT_PASSPHRASE"); ok {
		return v
	}
	if cfg.KeyringUnlock {
		if v, err := keyring.Get(cfg.VaultPath); err == nil {
			return v
		}
	}
	return ""
}

// Unlock caches the passphrase in the keyring (if enabled) and unlocks a
// running daemon. It returns warnings, never an error: the vault is already open.
func Unlock(cfg settings.Settings, pass string) (warnings []string, keys int, daemon bool) {
	if cfg.KeyringUnlock {
		if err := keyring.Set(cfg.VaultPath, pass); err != nil {
			warnings = append(warnings, "could not cache passphrase in keyring: "+err.Error())
		}
	}
	if r, err := agent.Ctl(cfg.Agent.Socket, "unlock", pass); err == nil {
		return warnings, r.Keys, true
	}
	return warnings, 0, false
}

func TermixAccount(t settings.Termix) string {
	return strings.TrimRight(t.URL, "/") + "|" + t.Username
}

// TermixSecret returns (password, apiKey) from env or the keyring.
func TermixSecret(t settings.Termix) (string, string) {
	if v := os.Getenv("SSHVAULT_TERMIX_APIKEY"); v != "" {
		return "", v
	}
	if v, ok := os.LookupEnv("SSHVAULT_TERMIX_PASSWORD"); ok {
		return v, ""
	}
	v, err := keyring.TermixGet(TermixAccount(t))
	if err != nil {
		return "", ""
	}
	if strings.HasPrefix(v, "tmx_") {
		return "", v
	}
	return v, ""
}

// TermixConnect logs in with the stored secret. totp may be nil (unattended).
func TermixConnect(t settings.Termix, totp func() (string, error)) (*termix.Client, error) {
	if t.URL == "" {
		return nil, fmt.Errorf("termix is not configured (run: sshvault termix setup --url URL --user NAME)")
	}
	if err := CheckURL(t); err != nil {
		return nil, err
	}
	pw, key := TermixSecret(t)
	if pw == "" && key == "" {
		return nil, fmt.Errorf("no Termix password in keyring (run: sshvault termix setup)")
	}
	return termix.Connect(t.URL, t.Username, pw, key, totp)
}

// SaveTermixSecret verifies the login and stores the secret in the keyring.
func SaveTermixSecret(t settings.Termix, secret string, totp func() (string, error)) error {
	if err := CheckURL(t); err != nil {
		return err
	}
	pw, key := secret, ""
	if strings.HasPrefix(secret, "tmx_") {
		pw, key = "", secret
	}
	if _, err := termix.Connect(t.URL, t.Username, pw, key, totp); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	if err := keyring.TermixSet(TermixAccount(t), secret); err != nil {
		return fmt.Errorf("could not store the secret in the keyring: %w", err)
	}
	return nil
}

// RunSync performs one Termix sync. It works on a deep copy of st (so callers
// that share st with other goroutines never race with it), merges in whatever
// is on disk, and saves the result if anything changed. The returned store is
// the one to use afterwards (nil on error).
// o.Direction "" means the configured one; o.Account is filled in here.
func RunSync(st *vault.Store, cfg settings.Settings, o termix.Options, totp func() (string, error)) (*termix.Result, *vault.Store, error) {
	if !cfg.Termix.Enabled {
		return nil, nil, fmt.Errorf("termix sync is disabled")
	}
	c, err := TermixConnect(cfg.Termix, totp)
	if err != nil {
		return nil, nil, err
	}
	if o.Direction == "" {
		o.Direction = cfg.Termix.Direction
	}
	o.Account = TermixAccount(cfg.Termix)
	work := &vault.Store{Path: st.Path, Passphrase: st.Passphrase, Doc: st.Doc.Clone()}
	if err := work.Refresh(); err != nil { // start from the newest on-disk state
		return nil, nil, err
	}
	res, err := termix.Sync(work.Doc, c, o)
	if err != nil {
		return nil, nil, err
	}
	if o.DryRun {
		return res, st, nil // nothing was applied
	}
	if res.Changed {
		if err := work.Save(); err != nil {
			return res, nil, err
		}
		if err := WriteSSHConfig(work, cfg); err != nil {
			return res, work, err
		}
	}
	return res, work, nil
}

// CheckURL refuses a plain http Termix URL to another machine unless the
// setting allows it: the login secret and every synced key would travel
// unencrypted.
func CheckURL(t settings.Termix) error {
	if InsecureURL(t.URL) && !t.AllowHTTP {
		return fmt.Errorf("the Termix URL uses plain http, which sends your login and keys unencrypted; use https (or set termix.allowHttp in the settings)")
	}
	return nil
}

// InsecureURL reports whether the Termix URL sends the password over plain
// http to a non-local host.
func InsecureURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	return h != "localhost" && h != "::1" && !strings.HasPrefix(h, "127.")
}
