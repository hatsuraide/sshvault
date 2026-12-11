package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/hatsuraide/sshvault/internal/settings"
)

// Tests must never restart the real daemon: every test in this package gets fakes.
var restarts []restartCall

type restartCall struct {
	cfg  settings.Settings
	pass string
}

func init() {
	restartDaemon = func(cfg settings.Settings, pass string) (bool, error) {
		restarts = append(restarts, restartCall{cfg, pass})
		return true, nil
	}
	daemonSyncNow = func(settings.Settings) error { return nil }
}

// sendRun is send, but also runs the command the update returned and feeds
// its message back (one level, enough for the restart).
func sendRun(m model, msg tea.Msg) model {
	nm, cmd := m.Update(msg)
	m = nm.(model)
	if cmd != nil {
		if out := cmd(); out != nil {
			if _, isTick := out.(tickMsg); !isTick {
				nm, _ = m.Update(out)
				m = nm.(model)
			}
		}
	}
	return m
}

func TestSavingSettingsRestartsDaemon(t *testing.T) {
	restarts = nil
	m, _ := unlocked(t)
	m.tab = tabSettings
	m = send(m, key(tea.KeyEnter))
	m = sendRun(m, key(tea.KeyCtrlS)) // nothing changed
	if len(restarts) != 0 || !strings.Contains(m.notice, "settings saved") {
		t.Fatalf("unchanged settings restarted the daemon: %d, %q", len(restarts), m.notice)
	}
	m = send(m, key(tea.KeyEnter))
	m = setField(m, "autoUpdate", "yes")
	m = sendRun(m, key(tea.KeyCtrlS))
	if len(restarts) != 1 || !restarts[0].cfg.AutoUpdate || restarts[0].pass != "pw" {
		t.Fatalf("restart: %+v", restarts)
	}
	if m.notice != "settings saved, daemon restarted" {
		t.Fatalf("notice %q", m.notice)
	}
}

func TestSavingTermixConnectionRestartsDaemon(t *testing.T) {
	restarts = nil
	m, _ := unlocked(t)
	m.tab = tabSync
	m = send(m, typ("e"))
	m = setField(m, "tInterval", "120")
	m = sendRun(m, key(tea.KeyCtrlS))
	if len(restarts) != 1 || restarts[0].cfg.Termix.IntervalSeconds != 120 || m.notice != "Termix connection saved, daemon restarted" {
		t.Fatalf("restarts %+v, notice %q, err %q", restarts, m.notice, m.err)
	}
}
