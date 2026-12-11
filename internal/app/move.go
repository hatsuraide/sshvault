package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/keyring"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// ExpandHome turns a leading ~/ into the home directory.
func ExpandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, strings.TrimPrefix(path, "~"))
	}
	return path
}

// MoveVault moves the vault file to dest while everything keeps running: it
// writes the vault (with all on-disk changes merged in) to dest, re-keys the
// keyring entry, saves vaultPath in settings.json, switches a running daemon
// over and finally removes the old file. If dest is a directory the file keeps
// its name. If a vault already exists at dest it must open with the same
// passphrase, and both are merged (newest entry wins).
//
// It returns the store to continue with and warnings for steps that failed
// after the move itself succeeded.
func MoveVault(store *vault.Store, cfg *settings.Settings, dest string) (*vault.Store, []string, error) {
	if os.Getenv("SSHVAULT_VAULT") != "" {
		return nil, nil, fmt.Errorf("SSHVAULT_VAULT is set and overrides the vault path; unset it first")
	}
	dest = strings.TrimSpace(dest)
	asDir := strings.HasSuffix(dest, string(filepath.Separator)) // "~/Sync/" is a folder, even a new one
	if dest = ExpandHome(dest); dest == "" {
		return nil, nil, fmt.Errorf("no destination given")
	}
	dest, err := filepath.Abs(dest)
	if err != nil {
		return nil, nil, err
	}
	if info, err := os.Stat(dest); asDir || err == nil && info.IsDir() {
		dest = filepath.Join(dest, filepath.Base(cfg.VaultPath))
	}
	old := cfg.VaultPath
	if oldAbs, err := filepath.Abs(old); err == nil && oldAbs == dest {
		return nil, nil, fmt.Errorf("the vault is already at %s", dest)
	}

	// Start from the newest state of the old file (merging conflicted copies).
	current, err := vault.Open(old, store.Passphrase)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the current vault: %w", err)
	}
	current.Doc.Merge(store.Doc)

	_, statErr := os.Stat(dest)
	destExisted := statErr == nil
	if destExisted {
		if _, err := vault.Open(dest, store.Passphrase); err != nil {
			return nil, nil, fmt.Errorf("%s already exists and does not open with this vault's passphrase: %w", dest, err)
		}
	}
	next := &vault.Store{Path: dest, Passphrase: store.Passphrase, Doc: current.Doc}
	if err := next.Save(); err != nil { // merges an existing dest file
		if !destExisted {
			os.Remove(dest)
		}
		os.Remove(dest + ".lock")
		return nil, nil, fmt.Errorf("writing %s: %w", dest, err)
	}
	if _, err := vault.Open(dest, store.Passphrase); err != nil {
		if !destExisted {
			os.Remove(dest)
		}
		return nil, nil, fmt.Errorf("verifying %s: %w", dest, err)
	}

	// From here on the new file is complete: switch everything over to it.
	onDisk, err := settings.LoadFile() // keep env overrides out of settings.json
	if err != nil {
		return nil, nil, err
	}
	onDisk.VaultPath = dest
	if err := onDisk.Save(); err != nil {
		return nil, nil, fmt.Errorf("saving settings: %w (the vault was copied to %s, the old file is untouched)", err, dest)
	}
	cfg.VaultPath = dest

	var warnings []string
	if cfg.KeyringUnlock {
		if err := keyring.Set(dest, store.Passphrase); err != nil {
			warnings = append(warnings, "could not cache the passphrase for the new path in the keyring: "+err.Error())
		} else {
			_ = keyring.Delete(old)
		}
	}
	if _, err := agent.CtlMove(cfg.Agent.Socket, dest); err != nil && !strings.HasPrefix(err.Error(), "daemon not running") {
		warnings = append(warnings, "the daemon did not switch: "+err.Error()+" (restart it: systemctl --user restart sshvault)")
	}
	if err := os.Remove(old); err != nil && !os.IsNotExist(err) {
		warnings = append(warnings, "could not remove the old file: "+err.Error())
	}
	os.Remove(old + ".lock")
	return next, warnings, nil
}
