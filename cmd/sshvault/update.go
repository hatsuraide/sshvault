package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"time"

	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/app"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/update"
)

const (
	updateFirstCheck = time.Minute
	updateInterval   = 6 * time.Hour
	updateRetry      = 30 * time.Second // while a restart is pending
)

// runUpdate is `sshvault update [--check]`.
func runUpdate(args []string) error {
	opts := parseFlags(args, "check")
	if len(opts.args) != 0 {
		return usageErr("update")
	}
	if !update.Released(version) {
		return fmt.Errorf("this is a development build (%s); install a release to get updates", version)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	release, newer, err := update.Check(ctx, version)
	if err != nil {
		return err
	}
	if !newer {
		fmt.Printf("sshvault %s is up to date\n", version)
		return nil
	}
	if opts.set["check"] {
		fmt.Printf("sshvault %s is available (you have %s). Install it with: sshvault update\n", release.Version, version)
		return nil
	}
	result, err := app.InstallUpdate(ctx, release, version)
	if err != nil {
		return err
	}
	fmt.Printf("updated %s to %s\n", result.Exe, release.Version)
	if result.Restarted {
		fmt.Println("restarted the daemon")
		if cfg, _ := settings.Load(); !app.CanAutoUnlock(cfg) {
			fmt.Println("it is locked now: sshvault unlock")
		}
	}
	return nil
}

// restartAllowed: restarting must never leave a working agent locked, so an
// unlocked daemon that cannot unlock itself again waits until it is locked.
func restartAllowed(locked, autoUnlock bool) bool { return locked || autoUnlock }

// autoUpdateLoop runs in the daemon: it checks for a new release shortly
// after start and then every few hours. With autoUpdate on it installs it and
// restarts the service onto the new binary; otherwise it only reports it (in
// status, shown by the TUI, which can install it).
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
			case !restartAllowed(d.Locked(), app.CanAutoUnlock(cfg)):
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
	fail := func(err error) (string, string) {
		if err.Error() != lastErr {
			log.Printf("update: %v", err)
		}
		d.SetUpdateNote("update check failed: " + err.Error())
		return "", err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	release, newer, err := update.Check(ctx, version)
	if err != nil {
		return fail(err)
	}
	if !newer {
		d.SetUpdateNote("")
		d.SetUpdateAvailable("")
		return "", ""
	}
	if !cfg.AutoUpdate {
		if d.UpdateAvailable() != release.Version {
			log.Printf("update: %s is available (sshvault update)", release.Version)
		}
		d.SetUpdateAvailable(release.Version)
		d.SetUpdateNote(release.Version + " available")
		return "", ""
	}
	d.SetUpdateAvailable("")
	exe, err := app.UpdateTarget()
	if err != nil {
		return fail(err)
	}
	if err := update.Apply(ctx, release, exe, version); err != nil {
		return fail(err)
	}
	log.Printf("update: installed %s", release.Version)
	d.SetUpdateNote(release.Version + " installed, restarting")
	return release.Version, ""
}
