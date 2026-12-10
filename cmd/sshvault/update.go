package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"time"

	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/install"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/update"
)

const (
	updateFirstCheck = time.Minute
	updateInterval   = 6 * time.Hour
	updateRetry      = 30 * time.Second // while a restart is pending
)

// updateTarget is the binary to replace: the installed one if there is one.
func updateTarget() (string, error) {
	if _, err := os.Stat(install.BinPath()); err == nil {
		return install.BinPath(), nil
	}
	return os.Executable()
}

// runUpdate is `sshvault update [--check]`.
func runUpdate(args []string) error {
	f := parseFlags(args, "check")
	if len(f.pos) != 0 {
		return usageErr("update")
	}
	if !update.Released(version) {
		return fmt.Errorf("this is a development build (%s); install a release to get updates", version)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	r, newer, err := update.Check(ctx, version)
	if err != nil {
		return err
	}
	if !newer {
		fmt.Printf("sshvault %s is up to date\n", version)
		return nil
	}
	if f.on["check"] {
		fmt.Printf("sshvault %s is available (you have %s). Install it with: sshvault update\n", r.Version, version)
		return nil
	}
	exe, err := updateTarget()
	if err != nil {
		return err
	}
	if err := update.Apply(ctx, r, exe, version); err != nil {
		return err
	}
	fmt.Printf("updated %s to %s\n", exe, r.Version)
	if exe == install.BinPath() && exec.Command("systemctl", "--user", "is-active", "--quiet", "sshvault").Run() == nil {
		if err := exec.Command("systemctl", "--user", "restart", "sshvault").Run(); err != nil {
			return fmt.Errorf("restarting the daemon: %w", err)
		}
		fmt.Println("restarted the daemon")
		if cfg, _ := settings.Load(); !canAutoUnlock(cfg) {
			fmt.Println("it is locked now: sshvault unlock")
		}
	}
	return nil
}

func canAutoUnlock(cfg settings.Settings) bool {
	_, env := os.LookupEnv("SSHVAULT_PASSPHRASE")
	return env || cfg.KeyringUnlock
}

// restartAllowed: restarting must never leave a working agent locked, so an
// unlocked daemon that cannot unlock itself again waits until it is locked.
func restartAllowed(locked, autoUnlock bool) bool { return locked || autoUnlock }

// autoUpdateLoop runs in the daemon: it checks for a new release shortly
// after start and then every few hours, installs it when autoUpdate is on and
// restarts the service onto the new binary.
func autoUpdateLoop(d *agent.Daemon) {
	if !update.Released(version) {
		return // development build
	}
	time.Sleep(updateFirstCheck)
	pending, lastErr := "", ""
	for {
		cfg, _ := settings.LoadFile() // re-read: the setting can change while running
		if pending == "" {
			pending, lastErr = autoUpdateOnce(d, cfg, lastErr)
		}
		wait := updateInterval
		if pending != "" {
			wait = updateRetry
			switch {
			case os.Getenv("INVOCATION_ID") == "": // not started by systemd
				d.SetUpdateNote(pending + " installed, restart the daemon to use it")
				wait = updateInterval
			case !restartAllowed(d.Locked(), canAutoUnlock(cfg)):
				d.SetUpdateNote(pending + " installed, restarts once the daemon is locked")
			default:
				log.Printf("update: restarting onto %s", pending)
				if err := exec.Command("systemctl", "--user", "--no-block", "restart", "sshvault.service").Run(); err != nil {
					d.SetUpdateNote(pending + " installed, restart failed: " + err.Error())
				}
			}
		}
		time.Sleep(wait)
	}
}

// autoUpdateOnce checks and installs; it returns the installed version ("" if
// nothing was installed) and the error text, logged only when it changes.
func autoUpdateOnce(d *agent.Daemon, cfg settings.Settings, lastErr string) (string, string) {
	if !cfg.AutoUpdate {
		d.SetUpdateNote("")
		return "", ""
	}
	fail := func(err error) (string, string) {
		if err.Error() != lastErr {
			log.Printf("update: %v", err)
		}
		d.SetUpdateNote("update failed: " + err.Error())
		return "", err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, newer, err := update.Check(ctx, version)
	if err != nil {
		return fail(err)
	}
	if !newer {
		d.SetUpdateNote("")
		return "", ""
	}
	exe, err := updateTarget()
	if err != nil {
		return fail(err)
	}
	if err := update.Apply(ctx, r, exe, version); err != nil {
		return fail(err)
	}
	log.Printf("update: installed %s", r.Version)
	d.SetUpdateNote(r.Version + " installed, restarting")
	return r.Version, ""
}
