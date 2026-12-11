package tui

import (
	"errors"
	"strings"
	"testing"

	"github.com/hatsuraide/sshvault/internal/agent"
)

// A release the daemon found is offered on the Status tab; U installs it.
func TestUpdateFromStatusTab(t *testing.T) {
	oldV, oldI := Version, installUpdate
	t.Cleanup(func() { Version, installUpdate = oldV, oldI })
	Version = "0.1.15"
	calls := 0
	installUpdate = func(cur string) (string, bool, error) {
		calls++
		if cur != "0.1.15" {
			t.Errorf("current %q", cur)
		}
		return "0.1.16", true, nil
	}
	m, _ := unlocked(t)
	m.tab = tabStatus
	m = send(m, statusMsg{resp: &agent.CtlResp{OK: true, Version: "0.1.15"}})
	if strings.Contains(m.footer(), "U update") {
		t.Fatal("update offered without a newer release")
	}
	m = send(m, typ("U"))
	if calls != 0 {
		t.Fatal("U installed without an available release")
	}
	m = send(m, statusMsg{resp: &agent.CtlResp{OK: true, Version: "0.1.15", Available: "0.1.16"}})
	if !strings.Contains(m.footer(), "U update to 0.1.16") || !strings.Contains(m.viewStatus(), "0.1.16 available") {
		t.Fatalf("not offered: %q", m.footer())
	}
	m = sendRun(m, typ("U"))
	if calls != 1 || !strings.Contains(m.notice, "updated to 0.1.16, daemon restarted") || m.updating {
		t.Fatalf("after U: calls %d notice %q", calls, m.notice)
	}
	installUpdate = func(string) (string, bool, error) { return "", false, errors.New("boom") }
	m = sendRun(m, typ("U"))
	if !strings.Contains(m.err, "update: boom") {
		t.Fatalf("error not shown: %q", m.err)
	}
}
