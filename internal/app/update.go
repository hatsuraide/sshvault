package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"

	"github.com/hatsuraide/sshvault/internal/install"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/update"
)

// UpdateTarget is the binary an update replaces: the installed one if there
// is one, else the running one.
func UpdateTarget() (string, error) {
	if _, err := os.Stat(install.BinPath()); err == nil {
		return install.BinPath(), nil
	}
	return os.Executable()
}

// CanAutoUnlock reports whether a restarted daemon unlocks by itself.
func CanAutoUnlock(cfg settings.Settings) bool {
	_, env := os.LookupEnv("SSHVAULT_PASSPHRASE")
	return env || cfg.KeyringUnlock
}

// UpdateResult is what InstallUpdate did.
type UpdateResult struct {
	Exe       string // the replaced binary
	Restarted bool   // the systemd service was restarted onto it
}

// InstallUpdate installs release and restarts the daemon service when it
// runs the replaced binary. Used by `sshvault update` and the TUI.
func InstallUpdate(ctx context.Context, release update.Release, current string) (UpdateResult, error) {
	exe, err := UpdateTarget()
	if err != nil {
		return UpdateResult{}, err
	}
	if err := update.Apply(ctx, release, exe, current); err != nil {
		return UpdateResult{}, err
	}
	res := UpdateResult{Exe: exe}
	if exe == install.BinPath() && exec.Command("systemctl", "--user", "is-active", "--quiet", "sshvault").Run() == nil {
		if err := exec.Command("systemctl", "--user", "restart", "sshvault").Run(); err != nil {
			return res, fmt.Errorf("installed %s, but restarting the daemon failed: %w", release.Version, err)
		}
		res.Restarted = true
	}
	return res, nil
}
