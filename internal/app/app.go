// Package app holds actions shared by the CLI and the TUI.
package app

import (
	"fmt"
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

func TermixAccount(t settings.Termix) string { return t.URL + "|" + t.Username }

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
	pw, key := TermixSecret(t)
	if pw == "" && key == "" {
		return nil, fmt.Errorf("no Termix password in keyring (run: sshvault termix setup)")
	}
	return termix.Connect(t.URL, t.Username, pw, key, totp)
}

// SaveTermixSecret verifies the login and stores the secret in the keyring.
func SaveTermixSecret(t settings.Termix, secret string, totp func() (string, error)) error {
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

// RunSync performs one Termix sync, saving the vault (merged) if it changed.
func RunSync(st *vault.Store, cfg settings.Settings, dryRun, prune bool, direction string, totp func() (string, error)) (*termix.Result, error) {
	if !cfg.Termix.Enabled {
		return nil, fmt.Errorf("termix sync is disabled")
	}
	c, err := TermixConnect(cfg.Termix, totp)
	if err != nil {
		return nil, err
	}
	if direction == "" {
		direction = cfg.Termix.Direction
	}
	if !dryRun {
		if err := st.Refresh(); err != nil {
			return nil, err
		}
	}
	res, err := termix.Sync(st.Doc, c, termix.Options{DryRun: dryRun, Prune: prune, Direction: direction})
	if err != nil {
		return nil, err
	}
	if res.Changed && !dryRun {
		if err := st.SaveMerged(); err != nil {
			return res, err
		}
		if err := WriteSSHConfig(st, cfg); err != nil {
			return res, err
		}
	}
	return res, nil
}
