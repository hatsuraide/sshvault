package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/app"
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
		d.SyncFunc = func(st *vault.Store) (string, *vault.Store, error) { return daemonSync(cfg, st) }
	}
	d.Version = version
	go autoUpdateLoop(d)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		d.Shutdown() // remove pushed keys, close and delete the sockets
	}()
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

// daemonSync is one unattended Termix sync (no prompts: a 2FA account must use an API key).
func daemonSync(cfg settings.Settings, st *vault.Store) (string, *vault.Store, error) {
	res, next, err := app.RunSync(st, cfg, termix.Options{Prune: cfg.Termix.SyncDeletions}, nil)
	if err != nil {
		return "", nil, err
	}
	if len(res.Errors) > 0 {
		return "", next, res.Failed()
	}
	switch n := res.Changes(); n {
	case 0:
		return "", next, nil // only notes like "keep remote": nothing to log
	case 1:
		return "1 change", next, nil
	default:
		return fmt.Sprintf("%d changes", n), next, nil
	}
}
