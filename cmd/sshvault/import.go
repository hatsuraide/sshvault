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
func writeSSHConfig(store *vault.Store, cfg settings.Settings) error {
	if err := app.WriteSSHConfig(store, cfg); err != nil {
		return err
	}
	fmt.Println("ssh config:", cfg.SSHConfigPath)
	if home, _ := os.UserHomeDir(); home != "" {
		userConfig, _ := os.ReadFile(filepath.Join(home, ".ssh", "config"))
		if !strings.Contains(string(userConfig), "config.d") && !strings.Contains(string(userConfig), cfg.SSHConfigPath) {
			fmt.Printf("note: add this line to ~/.ssh/config:  Include %s\n", cfg.SSHConfigPath)
		}
	}
	return nil
}

// commit saves the vault and regenerates the ssh config.
func commit(store *vault.Store, cfg settings.Settings) error {
	if err := store.Save(); err != nil {
		return err
	}
	return writeSSHConfig(store, cfg)
}

func printReport(report *importer.Report) {
	for _, added := range report.Added {
		fmt.Println("  +", added)
	}
	for _, skipped := range report.Skipped {
		fmt.Println("  skipped:", skipped)
	}
}

func runImport(args []string) error {
	if len(args) == 0 {
		return usageErr("import")
	}
	opts := parseFlags(args[1:])
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	var report *importer.Report
	switch args[0] {
	case "keys":
		if len(opts.args) == 0 {
			return usageErr("import")
		}
		report = importer.Keys(store.Doc, opts.args, keyPassphrase(opts))
	case "ssh-config":
		paths := opts.args
		if len(paths) == 0 {
			paths = []string{filepath.Join(home, ".ssh", "config")}
			more, _ := filepath.Glob(filepath.Join(home, ".ssh", "config.d", "*.conf"))
			paths = append(paths, more...)
		}
		report = importer.SSHConfig(store.Doc, paths)
	case "envs":
		envDir, keyDir := opts.get("env-dir"), opts.get("key-dir")
		if envDir == "" {
			envDir = filepath.Join(home, ".config", "ssh-envs")
		}
		if keyDir == "" {
			keyDir = filepath.Join(home, ".ssh", "agentkeys")
		}
		report = importer.Envs(store.Doc, envDir, keyDir)
	default:
		return usageErr("import")
	}
	printReport(report)
	return commit(store, cfg)
}
