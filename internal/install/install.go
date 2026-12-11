// Package install implements `sshvault install|uninstall` (hiermic-style:
// the binary copies itself to ~/.local/bin and registers a systemd user unit).
package install

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

const unitName = "sshvault.service"

const unitText = `[Unit]
Description=sshvault SSH agent and vault daemon
Documentation=https://github.com/hatsuraide/sshvault

[Service]
ExecStart=%%h/.local/bin/sshvault daemon
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
`

func home() string { dir, _ := os.UserHomeDir(); return dir }

func BinPath() string  { return filepath.Join(home(), ".local", "bin", "sshvault") }
func unitPath() string { return filepath.Join(home(), ".config", "systemd", "user", unitName) }
func envPath() string {
	return filepath.Join(home(), ".config", "environment.d", "sshvault.conf")
}

func systemctl(args ...string) error {
	cmd := exec.Command("systemctl", append([]string{"--user"}, args...)...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func copySelf(dst string) error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if abs, _ := filepath.Abs(src); abs == dst {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst) // atomic; safe while the old binary is running
}

// Install copies the binary, writes the unit and env file, and starts the
// service. socket is the agent socket exported as SSH_AUTH_SOCK. When
// replaceAgent is set the stock ssh-agent user units are disabled first.
func Install(socket string, replaceAgent bool) error {
	if err := copySelf(BinPath()); err != nil {
		return fmt.Errorf("copy binary: %w", err)
	}
	fmt.Println("binary:  ", BinPath())

	if err := os.MkdirAll(filepath.Dir(unitPath()), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(unitPath(), []byte(fmt.Sprintf(unitText)), 0o644); err != nil {
		return err
	}
	fmt.Println("unit:    ", unitPath())

	if err := os.MkdirAll(filepath.Dir(envPath()), 0o755); err != nil {
		return err
	}
	env := fmt.Sprintf("SSH_AUTH_SOCK=%s\n", socket)
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" && filepath.Dir(socket) == runtimeDir {
		env = "SSH_AUTH_SOCK=${XDG_RUNTIME_DIR}/" + filepath.Base(socket) + "\n"
	}
	if err := os.WriteFile(envPath(), []byte(env), 0o644); err != nil {
		return err
	}
	fmt.Println("env:     ", envPath())

	if replaceAgent {
		// Free the socket path: the stock units are socket-activated.
		_ = systemctl("disable", "--now", "ssh-agent.socket", "ssh-agent.service")
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if err := systemctl("enable", "--now", unitName); err != nil {
		return err
	}
	_ = systemctl("restart", unitName) // pick up a freshly copied binary
	fmt.Println("started:  systemctl --user status sshvault")
	return nil
}

// Uninstall stops and removes the unit, env file and binary (not the vault).
func Uninstall(restoreAgent bool) error {
	_ = systemctl("disable", "--now", unitName)
	for _, path := range []string{unitPath(), envPath(), BinPath()} {
		if err := os.Remove(path); err == nil {
			fmt.Println("removed:", path)
		}
	}
	_ = systemctl("daemon-reload")
	if restoreAgent {
		_ = systemctl("enable", "--now", "ssh-agent.socket")
	} else {
		fmt.Println("note: the stock ssh-agent was not re-enabled, so you have no ssh-agent now.")
		fmt.Println("      run `systemctl --user enable --now ssh-agent.socket` (or use: sshvault uninstall --restore-agent)")
	}
	return nil
}
