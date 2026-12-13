// Package app holds actions shared by the CLI and the TUI.
package app

import (
	"fmt"
	"github.com/hatsuraide/sshvault/internal/install"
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
func WriteSSHConfig(store *vault.Store, cfg settings.Settings) error {
	return sshconfig.Write(store.Doc, cfg.SSHConfigPath, settings.PubDir(), SSHConfigOptions(cfg))
}

// SSHConfigOptions are the settings that shape the generated ssh config.
func SSHConfigOptions(cfg settings.Settings) sshconfig.Options {
	return sshconfig.Options{AgentKeysForAllHosts: cfg.AgentKeysForAllHosts, ProxyBinary: ProxyBinary()}
}

// ProxyBinary is the sshvault binary ssh runs for SOCKS5 proxies: the
// installed one if there is one (it stays put across updates), else this one.
func ProxyBinary() string {
	if _, err := os.Stat(install.BinPath()); err == nil {
		return install.BinPath()
	}
	if exe, err := os.Executable(); err == nil {
		return exe
	}
	return "sshvault"
}

// Commit saves the vault and regenerates the ssh config.
func Commit(store *vault.Store, cfg settings.Settings) error {
	if err := store.Save(); err != nil {
		return err
	}
	return WriteSSHConfig(store, cfg)
}

// StoredPassphrase returns the vault passphrase from env or the keyring ("" if none).
func StoredPassphrase(cfg settings.Settings) string {
	if passphrase, ok := os.LookupEnv("SSHVAULT_PASSPHRASE"); ok {
		return passphrase
	}
	if cfg.KeyringUnlock {
		if passphrase, err := keyring.Get(cfg.VaultPath); err == nil {
			return passphrase
		}
	}
	return ""
}

// Unlock caches the passphrase in the keyring (if enabled) and unlocks a
// running daemon. It returns warnings, never an error: the vault is already open.
func Unlock(cfg settings.Settings, passphrase string) (warnings []string, keys int, daemon bool) {
	if cfg.KeyringUnlock {
		if err := keyring.Set(cfg.VaultPath, passphrase); err != nil {
			warnings = append(warnings, "could not cache passphrase in keyring: "+err.Error())
		}
	}
	if resp, err := agent.Ctl(cfg.Agent.Socket, "unlock", passphrase); err == nil {
		return warnings, resp.Keys, true
	}
	return warnings, 0, false
}

func TermixAccount(termixCfg settings.Termix) string {
	return strings.TrimRight(termixCfg.URL, "/") + "|" + termixCfg.Username
}

// TermixSecret returns (password, apiKey) from env or the keyring.
func TermixSecret(termixCfg settings.Termix) (string, string) {
	if apiKey := os.Getenv("SSHVAULT_TERMIX_APIKEY"); apiKey != "" {
		return "", apiKey
	}
	if password, ok := os.LookupEnv("SSHVAULT_TERMIX_PASSWORD"); ok {
		return password, ""
	}
	secret, err := keyring.TermixGet(TermixAccount(termixCfg))
	if err != nil {
		return "", ""
	}
	if strings.HasPrefix(secret, "tmx_") {
		return "", secret
	}
	return secret, ""
}

// TermixConnect logs in with the stored secret. totp may be nil (unattended).
func TermixConnect(termixCfg settings.Termix, totp func() (string, error)) (*termix.Client, error) {
	if termixCfg.URL == "" {
		return nil, fmt.Errorf("termix is not configured (run: sshvault termix setup --url URL --user NAME)")
	}
	if err := CheckURL(termixCfg); err != nil {
		return nil, err
	}
	password, apiKey := TermixSecret(termixCfg)
	if password == "" && apiKey == "" {
		return nil, fmt.Errorf("no Termix password in keyring (run: sshvault termix setup)")
	}
	return termix.Connect(termixCfg.URL, termixCfg.Username, password, apiKey, totp)
}

// SaveTermixSecret verifies the login and stores the secret in the keyring.
func SaveTermixSecret(termixCfg settings.Termix, secret string, totp func() (string, error)) error {
	if err := CheckURL(termixCfg); err != nil {
		return err
	}
	password, apiKey := secret, ""
	if strings.HasPrefix(secret, "tmx_") {
		password, apiKey = "", secret
	}
	if _, err := termix.Connect(termixCfg.URL, termixCfg.Username, password, apiKey, totp); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	if err := keyring.TermixSet(TermixAccount(termixCfg), secret); err != nil {
		return fmt.Errorf("could not store the secret in the keyring: %w", err)
	}
	return nil
}

// RunSync performs one Termix sync. It works on a deep copy of store (so
// callers that share store with other goroutines never race with it), merges
// in whatever is on disk, and saves the result if anything changed. The
// returned store is the one to use afterwards (nil on error).
// opts.Direction "" means the configured one; opts.Account is filled in here.
func RunSync(store *vault.Store, cfg settings.Settings, opts termix.Options, totp func() (string, error)) (*termix.Result, *vault.Store, error) {
	if !cfg.Termix.Enabled {
		return nil, nil, fmt.Errorf("termix sync is disabled")
	}
	client, err := TermixConnect(cfg.Termix, totp)
	if err != nil {
		return nil, nil, err
	}
	if opts.Direction == "" {
		opts.Direction = cfg.Termix.Direction
	}
	opts.Account = TermixAccount(cfg.Termix)
	work := &vault.Store{Path: store.Path, Passphrase: store.Passphrase, Doc: store.Doc.Clone()}
	if err := work.Refresh(); err != nil { // start from the newest on-disk state
		return nil, nil, err
	}
	res, err := termix.Sync(work.Doc, client, opts)
	if err != nil {
		return nil, nil, err
	}
	if opts.DryRun {
		return res, store, nil // nothing was applied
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
func CheckURL(termixCfg settings.Termix) error {
	if InsecureURL(termixCfg.URL) && !termixCfg.AllowHTTP {
		return fmt.Errorf("the Termix URL uses plain http, which sends your login and keys unencrypted; use https (or set termix.allowHttp in the settings)")
	}
	return nil
}

// InsecureURL reports whether the Termix URL sends the password over plain
// http to a non-local host.
func InsecureURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "http" {
		return false
	}
	host := parsed.Hostname()
	return host != "localhost" && host != "::1" && !strings.HasPrefix(host, "127.")
}
