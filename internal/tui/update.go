package tui

import (
	"context"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/hatsuraide/sshvault/internal/app"
	"github.com/hatsuraide/sshvault/internal/update"
)

type updateDoneMsg struct {
	version   string // installed version ("" if nothing to install)
	restarted bool
	err       error
}

// installUpdate checks for the newest release and installs it (replaced in
// tests). It returns the installed version, "" when already up to date.
var installUpdate = func(current string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	release, newer, err := update.Check(ctx, current)
	if err != nil || !newer {
		return "", false, err
	}
	result, err := app.InstallUpdate(ctx, release, current)
	return release.Version, result.Restarted, err
}

// updateAvailable is the newer release the daemon reported, if any.
func (m model) updateAvailable() string {
	if m.status != nil && update.Newer(m.status.Available, Version) {
		return m.status.Available
	}
	return ""
}

func (m model) startUpdate() (tea.Model, tea.Cmd) {
	available := m.updateAvailable()
	if available == "" || m.updating {
		return m, nil
	}
	m.updating = true
	m.notice = "installing " + available + "..."
	return m, func() tea.Msg {
		installed, restarted, err := installUpdate(Version)
		return updateDoneMsg{installed, restarted, err}
	}
}

func (m model) updateDone(msg updateDoneMsg) (tea.Model, tea.Cmd) {
	m.updating = false
	switch {
	case msg.err != nil:
		m.notice, m.err = "", "update: "+msg.err.Error()
	case msg.version == "":
		m.notice = "already up to date"
	case msg.restarted:
		m.notice = "updated to " + msg.version + ", daemon restarted; reopen the TUI to use the new version"
	default:
		m.notice = "updated to " + msg.version + "; restart the daemon and reopen the TUI to use it"
	}
	return m, fetchStatus(m.cfg)
}
