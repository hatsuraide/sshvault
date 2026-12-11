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

func runTermix(args []string) error {
	if len(args) == 0 || args[0] != "setup" {
		return usageErr("termix")
	}
	f := parseFlags(args[1:], "api-key", "allow-http")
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
	if f.on["allow-http"] {
		t.AllowHTTP = true
	}
	if err := app.CheckURL(t); err != nil {
		return err
	}
	if app.InsecureURL(t.URL) {
		fmt.Fprintln(os.Stderr, "warning: this URL uses plain http; your password/API key and all synced keys travel unencrypted. Use https.")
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
	dir := cfg.Termix.Direction
	if v := f.get("direction"); v != "" {
		if v != "two-way" && v != "push" && v != "pull" {
			return fmt.Errorf("direction must be two-way, push or pull")
		}
		dir = v
	}
	totp := func() (string, error) {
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
	o := termix.Options{DryRun: f.on["dry-run"], Prune: f.on["prune"] || cfg.Termix.SyncDeletions, Force: f.on["prune"], Direction: dir}
	res, _, err := app.RunSync(s, cfg, o, totp)
	if res != nil {
		for _, a := range res.Actions {
			fmt.Println(" ", a)
		}
		if res.Changes() == 0 {
			fmt.Println("  already in sync")
		}
		for _, e := range res.Errors {
			fmt.Fprintln(os.Stderr, "  error:", e)
		}
		if f.on["dry-run"] {
			fmt.Println("dry run: nothing was changed")
		}
	}
	if err != nil {
		return err
	}
	if res != nil && len(res.Errors) > 0 {
		return fmt.Errorf("%d of %d changes failed", len(res.Errors), res.Changes())
	}
	return nil
}
