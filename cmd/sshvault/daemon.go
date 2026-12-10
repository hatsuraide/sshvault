package main

import (
	"fmt"
	"log"
	"time"

	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/keyring"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/sshconfig"
	"github.com/hatsuraide/sshvault/internal/termix"
	"github.com/hatsuraide/sshvault/internal/vault"
)

func runDaemon() error {
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	log.SetFlags(0) // journald adds timestamps
	d := agent.New(cfg)
	d.OnReload = func(st *vault.Store) {
		if err := sshconfig.Write(st.Doc, cfg.SSHConfigPath, settings.PubDir()); err != nil {
			log.Printf("ssh config: %v", err)
		}
	}
	if cfg.Termix.Enabled && cfg.Termix.URL != "" && cfg.Termix.Direction != "" {
		d.SyncInterval = time.Duration(cfg.Termix.IntervalSeconds) * time.Second
		d.SyncFunc = func(st *vault.Store) (string, error) { return daemonSync(cfg, st) }
	}
	return d.Run()
}

// runUnlock verifies the passphrase, caches it in the keyring and tells the
// running daemon (if any) to unlock.
func runUnlock() error {
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	pw, err := readPassphrase("Vault passphrase: ")
	if err != nil {
		return err
	}
	if _, err := vault.Open(cfg.VaultPath, pw); err != nil {
		return err
	}
	if cfg.KeyringUnlock {
		if err := keyring.Set(cfg.VaultPath, pw); err != nil {
			fmt.Println("warning: could not cache passphrase in keyring:", err)
		} else {
			fmt.Println("passphrase cached in keyring (auto-unlock at login)")
		}
	}
	r, err := agent.Ctl(cfg.Agent.Socket, "unlock", pw)
	if err != nil {
		fmt.Println("daemon not unlocked:", err)
		return nil
	}
	fmt.Printf("unlocked, %d keys loaded\n", r.Keys)
	return nil
}

// daemonSync is one unattended Termix sync on the daemon's store.
func daemonSync(cfg settings.Settings, st *vault.Store) (string, error) {
	c, err := termixConnect(cfg.Termix, false)
	if err != nil {
		return "", err
	}
	if err := st.Refresh(); err != nil { // start from the newest on-disk state
		return "", err
	}
	res, err := termix.Sync(st.Doc, c, termix.Options{Direction: cfg.Termix.Direction})
	if err != nil {
		return "", err
	}
	if res.Changed {
		if err := st.SaveMerged(); err != nil {
			return "", err
		}
	}
	if len(res.Errors) > 0 {
		return "", fmt.Errorf("%d operations failed, first: %v", len(res.Errors), res.Errors[0])
	}
	if len(res.Actions) == 0 {
		return "", nil
	}
	return fmt.Sprintf("%d changes", len(res.Actions)), nil
}
