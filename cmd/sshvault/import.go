package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hatsuraide/sshvault/internal/app"
	"github.com/hatsuraide/sshvault/internal/importer"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// writeSSHConfig regenerates the ssh config and public key files.
func writeSSHConfig(s *vault.Store, cfg settings.Settings) error {
	if err := app.WriteSSHConfig(s, cfg); err != nil {
		return err
	}
	fmt.Println("ssh config:", cfg.SSHConfigPath)
	if h, _ := os.UserHomeDir(); h != "" {
		if b, _ := os.ReadFile(filepath.Join(h, ".ssh", "config")); !strings.Contains(string(b), "config.d") && !strings.Contains(string(b), cfg.SSHConfigPath) {
			fmt.Printf("note: add this line to ~/.ssh/config:  Include %s\n", cfg.SSHConfigPath)
		}
	}
	return nil
}

// commit saves the vault and regenerates the ssh config.
func commit(s *vault.Store, cfg settings.Settings) error {
	if err := s.Save(); err != nil {
		return err
	}
	return writeSSHConfig(s, cfg)
}

func printReport(r *importer.Report) {
	for _, a := range r.Added {
		fmt.Println("  +", a)
	}
	for _, a := range r.Skipped {
		fmt.Println("  skipped:", a)
	}
}

const importUsage = `usage: import keys <file|dir>... [--passphrase P]
       import ssh-config [file...]          (default: ~/.ssh/config and ~/.ssh/config.d/*.conf)
       import envs [--env-dir D] [--key-dir D]   (legacy ~/.config/ssh-envs + ~/.ssh/agentkeys)`

func runImport(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf(importUsage)
	}
	f := parseFlags(args[1:])
	s, cfg, err := openVault()
	if err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	var rep *importer.Report
	switch args[0] {
	case "keys":
		if len(f.pos) == 0 {
			return fmt.Errorf(importUsage)
		}
		pass := f.get("passphrase")
		if pass == "" {
			pass = os.Getenv("SSHVAULT_KEY_PASSPHRASE")
		}
		rep = importer.Keys(s.Doc, f.pos, pass)
	case "ssh-config":
		paths := f.pos
		if len(paths) == 0 {
			paths = []string{filepath.Join(home, ".ssh", "config")}
			more, _ := filepath.Glob(filepath.Join(home, ".ssh", "config.d", "*.conf"))
			paths = append(paths, more...)
		}
		rep = importer.SSHConfig(s.Doc, paths)
	case "envs":
		ed, kd := f.get("env-dir"), f.get("key-dir")
		if ed == "" {
			ed = filepath.Join(home, ".config", "ssh-envs")
		}
		if kd == "" {
			kd = filepath.Join(home, ".ssh", "agentkeys")
		}
		rep = importer.Envs(s.Doc, ed, kd)
	default:
		return fmt.Errorf(importUsage)
	}
	printReport(rep)
	return commit(s, cfg)
}
