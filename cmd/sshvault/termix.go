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
	opts := parseFlags(args[1:], "api-key", "allow-http")
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	termixCfg := cfg.Termix
	if url := opts.get("url"); url != "" {
		termixCfg.URL = strings.TrimRight(url, "/")
	}
	if user := opts.get("user"); user != "" {
		termixCfg.Username = user
	}
	if direction := opts.get("direction"); direction != "" {
		if !validDirection(direction) {
			return fmt.Errorf("direction must be two-way, push or pull")
		}
		termixCfg.Direction = direction
	}
	if interval := opts.get("interval"); interval != "" {
		fmt.Sscan(interval, &termixCfg.IntervalSeconds)
	}
	if termixCfg.URL == "" || termixCfg.Username == "" {
		return fmt.Errorf("--url and --user are required")
	}
	if opts.set["allow-http"] {
		termixCfg.AllowHTTP = true
	}
	if err := app.CheckURL(termixCfg); err != nil {
		return err
	}
	if app.InsecureURL(termixCfg.URL) {
		fmt.Fprintln(os.Stderr, "warning: this URL uses plain http; your password/API key and all synced keys travel unencrypted. Use https.")
	}
	prompt, isKey := "Termix password: ", false
	if opts.set["api-key"] {
		prompt, isKey = "Termix API key (tmx_...): ", true
	}
	secret, err := readSecretEnv(prompt)
	if err != nil {
		return err
	}
	if isKey && !strings.HasPrefix(secret, "tmx_") {
		return fmt.Errorf("that does not look like a Termix API key (expected tmx_...)")
	}
	password, apiKey := secret, ""
	if isKey {
		password, apiKey = "", secret
	}
	totp := func() (string, error) { return readSecret("Termix 2FA code: ") }
	if _, err := termix.Connect(termixCfg.URL, termixCfg.Username, password, apiKey, totp); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	if err := keyring.TermixSet(app.TermixAccount(termixCfg), secret); err != nil {
		return fmt.Errorf("could not store the secret in the keyring: %w", err)
	}
	termixCfg.Enabled = true
	cfg.Termix = termixCfg
	if err := cfg.Save(); err != nil {
		return err
	}
	fmt.Println("termix login ok; settings saved, secret stored in keyring")
	return nil
}

// readSecretEnv lets tests feed the secret via SSHVAULT_TERMIX_SETUP_SECRET.
func readSecretEnv(prompt string) (string, error) {
	if secret, ok := os.LookupEnv("SSHVAULT_TERMIX_SETUP_SECRET"); ok {
		return secret, nil
	}
	return readSecret(prompt)
}

func validDirection(direction string) bool {
	return direction == "two-way" || direction == "push" || direction == "pull"
}

func runSync(args []string) error {
	opts := parseFlags(args, "dry-run", "prune")
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	direction := cfg.Termix.Direction
	if given := opts.get("direction"); given != "" {
		if !validDirection(given) {
			return fmt.Errorf("direction must be two-way, push or pull")
		}
		direction = given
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
	syncOpts := termix.Options{
		DryRun:    opts.set["dry-run"],
		Prune:     opts.set["prune"] || cfg.Termix.SyncDeletions,
		Force:     opts.set["prune"],
		Direction: direction,
	}
	res, _, err := app.RunSync(store, cfg, syncOpts, totp)
	if res != nil {
		for _, action := range res.Actions {
			fmt.Println(" ", action)
		}
		if res.Changes() == 0 {
			fmt.Println("  already in sync")
		}
		for _, syncErr := range res.Errors {
			fmt.Fprintln(os.Stderr, "  error:", syncErr)
		}
		if opts.set["dry-run"] {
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
