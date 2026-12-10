package tui

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/vault"
)

func TestPickerFiltersAndSelects(t *testing.T) {
	m, _ := unlocked(t)
	for _, n := range []string{"alpha", "beta", "gamma"} {
		m.st.Doc.Put(&vault.Entry{ID: n, Kind: vault.KindCredential, Name: n, CredType: vault.CredPassword, Password: "x"})
	}
	m.tab = tabHosts
	m = send(m, typ("a"))
	m.form.idx = 4 // Credential
	m = send(m, key(tea.KeyRight))
	if m.form.get("cred") != none {
		t.Fatal("arrow keys must not change a choice any more")
	}
	m = send(m, key(tea.KeyEnter))
	if !m.form.picking {
		t.Fatal("enter must open the list")
	}
	m = send(m, typ("am"))
	if v := m.form.view(m.w); !strings.Contains(v, "gamma") || strings.Contains(v, "beta") {
		t.Fatalf("filter not applied:\n%s", v)
	}
	m = send(m, key(tea.KeyEnter))
	if m.form.picking || m.form.get("cred") != "gamma" {
		t.Fatalf("picked %q (picking %v)", m.form.get("cred"), m.form.picking)
	}
	// esc closes the list without changing the value or leaving the form
	m = send(m, key(tea.KeyEnter), key(tea.KeyDown), key(tea.KeyEsc))
	if m.form == nil || m.form.picking || m.form.get("cred") != "gamma" {
		t.Fatal("esc in the list must only close it")
	}
}

func TestEnterDoesNotSaveAndEscAsks(t *testing.T) {
	m, _ := unlocked(t)
	m.tab = tabHosts
	m = send(m, typ("a"))
	// untouched form: esc leaves right away
	m = send(m, key(tea.KeyEsc))
	if m.form != nil {
		t.Fatal("esc on an unchanged form must close it")
	}
	m = send(m, typ("a"), typ("web"), key(tea.KeyTab), typ("10.0.0.1"))
	for range 12 {
		m = send(m, key(tea.KeyEnter))
	}
	if m.form == nil || m.st.Doc.FindKind(vault.KindHost, "web") != nil {
		t.Fatal("enter must never save an edit form")
	}
	if m.form.picking {
		m = send(m, key(tea.KeyEsc)) // enter on a choice opened its list
	}
	m = send(m, key(tea.KeyEsc))
	if m.form == nil || !m.form.asking || !strings.Contains(m.form.view(m.w), "Discard") {
		t.Fatal("esc with changes must ask first")
	}
	m = send(m, typ("n"))
	if m.form == nil || m.form.asking {
		t.Fatal("any other key keeps editing")
	}
	m = send(m, key(tea.KeyEsc), typ("y"))
	if m.form != nil || m.st.Doc.FindKind(vault.KindHost, "web") != nil {
		t.Fatal("y must discard")
	}
}

func TestPassphraseResetButton(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	m, _ := unlocked(t)
	dir := t.TempDir()
	gen := func(name, pass string) []byte {
		p := filepath.Join(dir, name)
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", pass, "-f", p).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		b, _ := os.ReadFile(p)
		return b
	}
	plain, enc := gen("plain", ""), gen("enc", "pp")
	if _, err := m.st.Doc.UpsertKey("plain", plain, "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.st.Doc.UpsertKey("enc", enc, "pp", false); err != nil {
		t.Fatal(err)
	}
	m.st.Doc.FindKind(vault.KindCredential, "plain").Passphrase = "stale"
	m.tab = tabCreds
	edit := func(name string) model {
		for i, e := range m.items() {
			if e.Name == name {
				m.cursor[1] = i
			}
		}
		m = send(m, typ("e"))
		m.form.idx = 4 // Key passphrase
		m.form.step(0)
		return m
	}
	m = edit("plain")
	if !strings.Contains(m.form.view(m.w), "ctrl+r remove") {
		t.Fatalf("no reset button:\n%s", m.form.view(m.w))
	}
	m = send(m, key(tea.KeyCtrlR))
	if !strings.Contains(m.form.view(m.w), "removed on save") {
		t.Fatal("removal not shown")
	}
	m = send(m, key(tea.KeyCtrlS))
	if m.err != "" || m.st.Doc.FindKind(vault.KindCredential, "plain").Passphrase != "" {
		t.Fatalf("passphrase not removed: %q", m.err)
	}
	// an encrypted key keeps its passphrase: removing it would make it unusable
	m = edit("enc")
	m = send(m, key(tea.KeyCtrlR), key(tea.KeyCtrlS))
	if m.err == "" || m.st.Doc.FindKind(vault.KindCredential, "enc").Passphrase != "pp" {
		t.Fatal("removing the passphrase of an encrypted key must be refused")
	}
	// a wrong passphrase is refused, typing the right one is accepted
	m.form, m.err = nil, ""
	m = edit("enc")
	m = send(m, typ("nope"), key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "does not open") {
		t.Fatalf("wrong passphrase accepted: %q", m.err)
	}
	// no button on a credential without stored passphrase
	m.form, m.err = nil, ""
	m = edit("plain")
	if strings.Contains(m.form.view(m.w), "ctrl+r") {
		t.Fatal("button shown without a stored passphrase")
	}
}

func TestHintsWrapToWidth(t *testing.T) {
	m, _ := unlocked(t)
	m.w = 80
	m.tab = tabCreds
	m = send(m, typ("a"))
	m.form.idx = 4 // Private key
	m.form.step(0)
	for _, ln := range strings.Split(m.View(), "\n") {
		if w := len([]rune(stripANSI(ln))); w > 80 {
			t.Fatalf("line wider than the terminal (%d): %q", w, stripANSI(ln))
		}
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	esc := false
	for _, r := range s {
		switch {
		case r == 0x1b:
			esc = true
		case esc && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'):
			esc = false
		case !esc:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestMoveVaultFromSettings(t *testing.T) {
	m, cfg := unlocked(t)
	m.st.Doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "10.0.0.1"})
	if err := m.st.Save(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	m.tab = tabSettings
	m = send(m, typ("m"))
	if m.formKind != "move" {
		t.Fatal("m must open the move form")
	}
	dest := filepath.Join(t.TempDir(), "synced")
	os.MkdirAll(dest, 0o700)
	m = setField(m, "dest", dest)
	m = send(m, key(tea.KeyEnter))
	if m.form != nil || m.err != "" {
		t.Fatalf("move failed: %q", m.err)
	}
	want := filepath.Join(dest, "vault.svlt")
	if m.cfg.VaultPath != want || m.st.Path != want {
		t.Fatalf("paths not switched: %s %s", m.cfg.VaultPath, m.st.Path)
	}
	if _, err := os.Stat(cfg.VaultPath); !os.IsNotExist(err) {
		t.Fatal("old file still there")
	}
	st, err := vault.Open(want, "pw")
	if err != nil || st.Doc.FindKind(vault.KindHost, "web") == nil {
		t.Fatalf("moved vault: %v", err)
	}
	disk, _ := settings.LoadFile()
	if disk.VaultPath != want {
		t.Fatalf("settings.json not updated: %s", disk.VaultPath)
	}
	// further edits go to the new file
	m.tab = tabHosts
	m = send(m, typ("a"))
	m = fill(m, "db", "10.0.0.2")
	if st, _ := vault.Open(want, "pw"); st.Doc.FindKind(vault.KindHost, "db") == nil {
		t.Fatal("edit after the move did not land in the new file")
	}
}

func TestHumanTimeAndTildify(t *testing.T) {
	now := time.Date(2026, 12, 10, 21, 0, 0, 0, time.Local)
	f := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	for in, want := range map[string]string{
		f(5 * time.Second): "just now",
		f(4 * time.Minute): "4 min ago (20:56)",
		f(3 * time.Hour):   "3 h ago (18:00)",
		f(24 * time.Hour):  "yesterday 21:00",
		f(240 * time.Hour): "30 Nov 21:00",
		"not a time":       "not a time",
	} {
		if got := humanTime(in, now); got != want {
			t.Errorf("humanTime(%s) = %q, want %q", in, got, want)
		}
	}
	h, _ := os.UserHomeDir()
	if got := tildify(filepath.Join(h, ".local", "x")); got != "~/.local/x" {
		t.Errorf("tildify: %s", got)
	}
	if got := tildify(h + "other/x"); got == "~other/x" || strings.HasPrefix(got, "~") {
		t.Errorf("tildify must not cut a sibling directory: %s", got)
	}
	if got := tildify("/etc/x"); got != "/etc/x" {
		t.Errorf("tildify: %s", got)
	}
}

func TestMoveVaultIntoNewFolderWithSlash(t *testing.T) {
	m, cfg := unlocked(t)
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	m.tab = tabSettings
	m = send(m, typ("m"))
	m = setField(m, "dest", "~/Sync/new/")
	m = send(m, key(tea.KeyEnter))
	h, _ := os.UserHomeDir()
	if want := filepath.Join(h, "Sync", "new", "vault.svlt"); m.err != "" || m.cfg.VaultPath != want {
		t.Fatalf("got %s (err %q), want %s", m.cfg.VaultPath, m.err, want)
	}
	// moving onto a vault with another passphrase is refused and changes nothing
	other := filepath.Join(h, "other.svlt")
	if _, err := vault.Create(other, "different"); err != nil {
		t.Fatal(err)
	}
	cur := m.cfg.VaultPath
	m = send(m, typ("m"))
	m = setField(m, "dest", other)
	m = send(m, key(tea.KeyEnter))
	if !strings.Contains(m.err, "passphrase") || m.cfg.VaultPath != cur {
		t.Fatalf("move onto a foreign vault: err %q, path %s", m.err, m.cfg.VaultPath)
	}
	if _, err := os.Stat(cur); err != nil {
		t.Fatal("the current vault must stay after a refused move")
	}
}

func TestGenerateKeyInCredentialForm(t *testing.T) {
	m, _ := unlocked(t)
	m.tab = tabCreds
	m = send(m, typ("a"), typ("gen"))
	m.form.idx = 4 // Private key
	m.form.step(0)
	if v := m.form.view(m.w); !strings.Contains(v, "ctrl+g generate") || strings.Contains(v, "Comment") {
		t.Fatalf("generate button / hidden fields:\n%s", v)
	}
	m = send(m, key(tea.KeyCtrlG))
	v := m.form.view(m.w)
	if !strings.Contains(v, "generated on save") || !strings.Contains(v, "Key type") || !strings.Contains(v, "Comment") {
		t.Fatalf("generate mode:\n%s", v)
	}
	// pick ecdsa 256 from the list, set a comment and a passphrase
	m = send(m, key(tea.KeyTab), key(tea.KeyEnter), typ("ecdsa 256"), key(tea.KeyEnter))
	m = send(m, key(tea.KeyTab), typ("ci@runner"), key(tea.KeyTab), typ("pp"), key(tea.KeyCtrlS))
	if m.err != "" || m.form != nil {
		t.Fatalf("save: %q", m.err)
	}
	e := m.st.Doc.FindKind(vault.KindCredential, "gen")
	if e == nil || !strings.HasPrefix(e.PublicKey, "ecdsa-sha2-nistp256 ") || !strings.HasSuffix(e.PublicKey, " ci@runner") || e.Passphrase != "pp" {
		t.Fatalf("generated credential: %+v", e)
	}
	if _, err := vault.PublicFromPrivate([]byte(e.PrivateKey), "pp"); err != nil {
		t.Fatal("the private key must be encrypted with the passphrase field")
	}

	// editing: generate on top replaces the key; empty comment = user@host
	oldPub := e.PublicKey
	m = send(m, typ("e"))
	m.form.idx = 3 // Private key (no Type field when editing)
	m.form.step(0)
	m = send(m, key(tea.KeyCtrlG), key(tea.KeyCtrlS))
	e = m.st.Doc.FindKind(vault.KindCredential, "gen")
	if m.err != "" || e.PublicKey == oldPub || !strings.HasPrefix(e.PublicKey, "ssh-ed25519 ") ||
		!strings.HasSuffix(e.PublicKey, " "+vault.DefaultComment()) || e.Passphrase != "" {
		t.Fatalf("regenerated: err %q, %+v", m.err, e)
	}

	// ctrl+g again undoes, and pasting a key ends generate mode
	m = send(m, typ("e"))
	m.form.idx = 3
	m.form.step(0)
	m = send(m, key(tea.KeyCtrlG), key(tea.KeyCtrlG))
	if m.form.generating || m.form.dirty() {
		t.Fatal("ctrl+g twice must undo")
	}
	m = send(m, key(tea.KeyCtrlG), typ("/some/path"))
	if m.form.generating {
		t.Fatal("typing a key must end generate mode")
	}
}
