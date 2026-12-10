package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/hatsuraide/sshvault/internal/app"
	"github.com/hatsuraide/sshvault/internal/keyring"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/termix"
)

func termixConnect(t settings.Termix, interactive bool) (*termix.Client, error) {
	var totp func() (string, error)
	if interactive {
		totp = func() (string, error) {
			code, err := readSecret("Termix 2FA code: ")
			code = strings.TrimSpace(code)
			if code == "" {
				if err != nil { // no terminal and no stdin: an unattended run
					return "", fmt.Errorf("Termix requires a 2FA code but none was provided (stdin is not a terminal); use an API key (sshvault termix setup --api-key) for unattended sync")
				}
				return "", fmt.Errorf("empty 2FA code")
			}
			return code, nil
		}
	}
	return app.TermixConnect(t, totp)
}

func runTermix(args []string) error {
	if len(args) == 0 || args[0] != "setup" {
		return fmt.Errorf("usage: termix setup --url URL --user NAME [--api-key] [--direction two-way|push|pull] [--interval SECONDS]")
	}
	f := parseFlags(args[1:], "api-key")
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	t := cfg.Termix
	if v := f.get("url"); v != "" {
		t.URL = strings.TrimRight(v, "/")
	}
	if v := f.get("user"); v != "" {
		t.Username = v
	}
	if v := f.get("direction"); v != "" {
		if v != "two-way" && v != "push" && v != "pull" {
			return fmt.Errorf("direction must be two-way, push or pull")
		}
		t.Direction = v
	}
	if v := f.get("interval"); v != "" {
		fmt.Sscan(v, &t.IntervalSeconds)
	}
	if t.URL == "" || t.Username == "" {
		return fmt.Errorf("--url and --user are required")
	}
	prompt, isKey := "Termix password: ", false
	if f.on["api-key"] {
		prompt, isKey = "Termix API key (tmx_...): ", true
	}
	secret, err := readSecretEnv(prompt)
	if err != nil {
		return err
	}
	if isKey && !strings.HasPrefix(secret, "tmx_") {
		return fmt.Errorf("that does not look like a Termix API key (expected tmx_...)")
	}
	pw, key := secret, ""
	if isKey {
		pw, key = "", secret
	}
	if _, err := termix.Connect(t.URL, t.Username, pw, key, func() (string, error) { return readSecret("Termix 2FA code: ") }); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	if err := keyring.TermixSet(app.TermixAccount(t), secret); err != nil {
		return fmt.Errorf("could not store the secret in the keyring: %w", err)
	}
	t.Enabled = true
	cfg.Termix = t
	if err := cfg.Save(); err != nil {
		return err
	}
	fmt.Println("termix login ok; settings saved, secret stored in keyring")
	return nil
}

// readSecretEnv lets tests feed the secret via SSHVAULT_TERMIX_SETUP_SECRET.
func readSecretEnv(prompt string) (string, error) {
	if v, ok := os.LookupEnv("SSHVAULT_TERMIX_SETUP_SECRET"); ok {
		return v, nil
	}
	return readSecret(prompt)
}

func runSync(args []string) error {
	f := parseFlags(args, "dry-run", "prune")
	s, cfg, err := openVault()
	if err != nil {
		return err
	}
	t := cfg.Termix
	if !t.Enabled {
		return fmt.Errorf("termix sync is disabled (run: sshvault termix setup ...)")
	}
	dir := t.Direction
	if v := f.get("direction"); v != "" {
		dir = v
	}
	c, err := termixConnect(t, true)
	if err != nil {
		return err
	}
	res, err := termix.Sync(s.Doc, c, termix.Options{DryRun: f.on["dry-run"], Prune: f.on["prune"], Direction: dir})
	if err != nil {
		return err
	}
	for _, a := range res.Actions {
		fmt.Println(" ", a)
	}
	if len(res.Actions) == 0 {
		fmt.Println("  already in sync")
	}
	for _, e := range res.Errors {
		fmt.Fprintln(os.Stderr, "  error:", e)
	}
	if f.on["dry-run"] {
		fmt.Println("dry run: nothing was changed")
	} else if res.Changed {
		if err := commit(s, cfg); err != nil {
			return err
		}
	}
	if len(res.Errors) > 0 {
		return fmt.Errorf("%d operations failed", len(res.Errors))
	}
	return nil
}
