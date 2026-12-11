package app

import (
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/settings"
)

// RestartDaemon restarts the systemd service so it picks up changed
// settings, waits until it answers and unlocks it with passphrase if it came
// back locked (so a restart never leaves the agent locked). restarted is false
// when the service is not running under systemd; then nothing is done.
func RestartDaemon(cfg settings.Settings, passphrase string) (restarted bool, err error) {
	if exec.Command("systemctl", "--user", "is-active", "--quiet", "sshvault").Run() != nil {
		return false, nil
	}
	if out, err := exec.Command("systemctl", "--user", "restart", "sshvault").CombinedOutput(); err != nil {
		return true, fmt.Errorf("restarting the daemon: %v %s", err, strings.TrimSpace(string(out)))
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		status, err := agent.Ctl(cfg.Agent.Socket, "status", "")
		if err == nil {
			if status.Locked && passphrase != "" {
				if _, err := agent.Ctl(cfg.Agent.Socket, "unlock", passphrase); err != nil {
					return true, fmt.Errorf("the daemon restarted but did not unlock: %w", err)
				}
			}
			return true, nil
		}
		if time.Now().After(deadline) {
			return true, fmt.Errorf("the daemon did not come back after the restart: %w", err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}
