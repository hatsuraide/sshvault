package tui

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/termix"
	"github.com/hatsuraide/sshvault/internal/vault"
)

func TestPickerFiltersAndSelects(t *testing.T) {
	m, _ := unlocked(t)
	for _, name := range []string{"alpha", "beta", "gamma"} {
		m.store.Doc.Put(&vault.Entry{ID: name, Kind: vault.KindCredential, Name: name, CredType: vault.CredPassword, Password: "x"})
	}
	m.tab = tabHosts
	m = send(m, typ("a"))
	m.form.focusIdx = 4 // Credential
	m = send(m, key(tea.KeyRight))
	if m.form.get("cred") != none {
		t.Fatal("arrow keys must not change a choice any more")
	}
	m = send(m, key(tea.KeyEnter))
	if !m.form.picking {
		t.Fatal("enter must open the list")
	}
	m = send(m, typ("am"))
	if view := m.form.view(m.width); !strings.Contains(view, "gamma") || strings.Contains(view, "beta") {
		t.Fatalf("filter not applied:\n%s", view)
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
	if m.form == nil || m.store.Doc.FindKind(vault.KindHost, "web") != nil {
		t.Fatal("enter must never save an edit form")
	}
	if m.form.picking {
		m = send(m, key(tea.KeyEsc)) // enter on a choice opened its list
	}
	m = send(m, key(tea.KeyEsc))
	if m.form == nil || !m.form.asking || !strings.Contains(m.form.view(m.width), "Discard") {
		t.Fatal("esc with changes must ask first")
	}
	m = send(m, typ("n"))
	if m.form == nil || m.form.asking {
		t.Fatal("any other key keeps editing")
	}
	m = send(m, key(tea.KeyEsc), typ("y"))
	if m.form != nil || m.store.Doc.FindKind(vault.KindHost, "web") != nil {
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
		path := filepath.Join(dir, name)
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", pass, "-f", path).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		b, _ := os.ReadFile(path)
		return b
	}
	plain, enc := gen("plain", ""), gen("enc", "pp")
	if _, err := m.store.Doc.UpsertKey("plain", plain, "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.store.Doc.UpsertKey("enc", enc, "pp", false); err != nil {
		t.Fatal(err)
	}
	m.store.Doc.FindKind(vault.KindCredential, "plain").Passphrase = "stale"
	m.tab = tabCreds
	edit := func(name string) model {
		for i, cred := range m.items() {
			if cred.Name == name {
				m.cursor[1] = i
			}
		}
		m = send(m, typ("e"))
		focusField(m, "passphrase")
		return m
	}
	m = edit("plain")
	if !strings.Contains(m.form.view(m.width), "ctrl+r remove") {
		t.Fatalf("no reset button:\n%s", m.form.view(m.width))
	}
	m = send(m, key(tea.KeyCtrlR))
	if !strings.Contains(m.form.view(m.width), "removed on save") {
		t.Fatal("removal not shown")
	}
	m = send(m, key(tea.KeyCtrlS))
	if m.err != "" || m.store.Doc.FindKind(vault.KindCredential, "plain").Passphrase != "" {
		t.Fatalf("passphrase not removed: %q", m.err)
	}
	// an encrypted key keeps its passphrase: removing it would make it unusable
	m = edit("enc")
	m = send(m, key(tea.KeyCtrlR), key(tea.KeyCtrlS))
	if m.err == "" || m.store.Doc.FindKind(vault.KindCredential, "enc").Passphrase != "pp" {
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
	if strings.Contains(m.form.view(m.width), "ctrl+r") {
		t.Fatal("button shown without a stored passphrase")
	}
}

func TestHintsWrapToWidth(t *testing.T) {
	m, _ := unlocked(t)
	m.width = 80
	m.tab = tabCreds
	m = send(m, typ("a"))
	m.form.focusIdx = 4 // Private key
	m.form.step(0)
	for _, line := range strings.Split(m.View(), "\n") {
		if width := len([]rune(stripANSI(line))); width > 80 {
			t.Fatalf("line wider than the terminal (%d): %q", width, stripANSI(line))
		}
	}
}

func stripANSI(s string) string {
	var out strings.Builder
	esc := false
	for _, r := range s {
		switch {
		case r == 0x1b:
			esc = true
		case esc && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'):
			esc = false
		case !esc:
			out.WriteRune(r)
		}
	}
	return out.String()
}

func TestMoveVaultFromSettings(t *testing.T) {
	m, cfg := unlocked(t)
	m.store.Doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "10.0.0.1"})
	if err := m.store.Save(); err != nil {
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
	if m.cfg.VaultPath != want || m.store.Path != want {
		t.Fatalf("paths not switched: %s %s", m.cfg.VaultPath, m.store.Path)
	}
	if _, err := os.Stat(cfg.VaultPath); !os.IsNotExist(err) {
		t.Fatal("old file still there")
	}
	store, err := vault.Open(want, "pw")
	if err != nil || store.Doc.FindKind(vault.KindHost, "web") == nil {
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
	if store, _ := vault.Open(want, "pw"); store.Doc.FindKind(vault.KindHost, "db") == nil {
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
	m.form.focusIdx = 4 // Private key
	m.form.step(0)
	if view := m.form.view(m.width); !strings.Contains(view, "ctrl+g generate") || strings.Contains(view, "Comment") {
		t.Fatalf("generate button / hidden fields:\n%s", view)
	}
	m = send(m, key(tea.KeyCtrlG))
	view := m.form.view(m.width)
	if !strings.Contains(view, "generated on save") || !strings.Contains(view, "Key type") || !strings.Contains(view, "Comment") {
		t.Fatalf("generate mode:\n%s", view)
	}
	// pick ecdsa 256 from the list, set a comment and a passphrase
	m = send(m, key(tea.KeyTab), key(tea.KeyEnter), typ("ecdsa 256"), key(tea.KeyEnter))
	m = send(m, key(tea.KeyTab), typ("ci@runner"), key(tea.KeyTab), typ("pp"), key(tea.KeyCtrlS))
	if m.err != "" || m.form != nil {
		t.Fatalf("save: %q", m.err)
	}
	cred := m.store.Doc.FindKind(vault.KindCredential, "gen")
	if cred == nil || !strings.HasPrefix(cred.PublicKey, "ecdsa-sha2-nistp256 ") || !strings.HasSuffix(cred.PublicKey, " ci@runner") || cred.Passphrase != "pp" {
		t.Fatalf("generated credential: %+v", cred)
	}
	if _, err := vault.PublicFromPrivate([]byte(cred.PrivateKey), "pp"); err != nil {
		t.Fatal("the private key must be encrypted with the passphrase field")
	}

	// editing: generate on top replaces the key; empty comment = user@host
	oldPub := cred.PublicKey
	m = send(m, typ("e"))
	focusField(m, "keyfile")
	m = send(m, key(tea.KeyCtrlG), key(tea.KeyCtrlS))
	cred = m.store.Doc.FindKind(vault.KindCredential, "gen")
	if m.err != "" || cred.PublicKey == oldPub || !strings.HasPrefix(cred.PublicKey, "ssh-ed25519 ") ||
		!strings.HasSuffix(cred.PublicKey, " "+vault.DefaultComment()) || cred.Passphrase != "" {
		t.Fatalf("regenerated: err %q, %+v", m.err, cred)
	}

	// ctrl+g again undoes, and pasting a key ends generate mode
	m = send(m, typ("e"))
	focusField(m, "keyfile")
	m = send(m, key(tea.KeyCtrlG), key(tea.KeyCtrlG))
	if m.form.generating || m.form.dirty() {
		t.Fatal("ctrl+g twice must undo")
	}
	m = send(m, key(tea.KeyCtrlG), typ("/some/path"))
	if m.form.generating {
		t.Fatal("typing a key must end generate mode")
	}
}

// focusField puts the cursor on the field with the given key.
func focusField(m model, k string) {
	for i, fl := range m.form.fields {
		if fl.key == k {
			m.form.focusIdx = i
			m.form.focus()
			return
		}
	}
	panic("no field " + k)
}

// Changing a credential's type works like adding one, but keeps the entry:
// its ID, Termix link, user, folder and the hosts that use it.
func TestCredentialTypeChange(t *testing.T) {
	m, _ := unlocked(t)
	raw, _ := vault.GenerateKey("ed25519", "x@y", "")
	c, err := m.store.Doc.UpsertKey("deploy", raw, "", false)
	if err != nil {
		t.Fatal(err)
	}
	c.Username, c.Folder, c.TermixID = "root", "prod", 42
	m.store.Doc.Put(c)
	m.store.Doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "10.0.0.1", CredentialID: c.ID})
	m.tab = tabCreds
	m = send(m, typ("e"))
	focusField(m, "keyfile")
	if !strings.Contains(m.form.view(m.width), "Empty = keep") {
		t.Fatal("same type: stored values are kept")
	}
	// key -> password
	focusField(m, "type")
	m = send(m, key(tea.KeyEnter), typ("password"), key(tea.KeyEnter))
	focusField(m, "password")
	if strings.Contains(m.form.view(m.width), "Empty = keep") {
		t.Fatal("after a type change nothing can be kept")
	}
	m = send(m, key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "password is required") {
		t.Fatalf("switch without a password: %q", m.err)
	}
	m = send(m, typ("s3cret"), key(tea.KeyCtrlS))
	cred := m.store.Doc.Get(c.ID)
	if m.err != "" || cred.CredType != vault.CredPassword || cred.Password != "s3cret" || cred.PrivateKey != "" || cred.PublicKey != "" ||
		cred.TermixID != 42 || cred.Username != "root" || cred.Folder != "prod" || m.store.Doc.Get("h").CredentialID != c.ID {
		t.Fatalf("key -> password: err %q, %+v", m.err, cred)
	}
	// password -> key, generated
	m = send(m, typ("e"))
	focusField(m, "type")
	m = send(m, key(tea.KeyEnter), typ("key"), key(tea.KeyEnter), key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "private key") {
		t.Fatalf("switch without a key: %q", m.err)
	}
	focusField(m, "keyfile")
	m = send(m, key(tea.KeyCtrlG), key(tea.KeyCtrlS))
	cred = m.store.Doc.Get(c.ID)
	if m.err != "" || cred.CredType != vault.CredKey || cred.PrivateKey == "" || cred.Password != "" || cred.TermixID != 42 || cred.ID != c.ID {
		t.Fatalf("password -> key: err %q, %+v", m.err, cred)
	}
	if name := len(m.store.Doc.Live(vault.KindCredential)); name != 1 {
		t.Fatalf("type change must not create a second credential (%d)", name)
	}
}

// Long errors are wrapped, never cut: the whole text is on screen and no line
// is wider than the terminal.
func TestLongErrorsWrap(t *testing.T) {
	m, _ := unlocked(t)
	m.width = 90
	long := `update remote credential "AETI" (changed in the vault): termix: HTTP 403: This API key may not use this route (read-only API key: use a full-scope key, or set the sync direction to pull)`
	m.status = &agent.CtlResp{Keys: 1, SyncErr: long}
	m.err = long
	check := func(view string) {
		t.Helper()
		var joined []string
		for _, line := range strings.Split(stripANSI(view), "\n") {
			if width := len([]rune(line)); width > m.width {
				t.Fatalf("line wider than %d (%d): %q", m.width, width, line)
			}
			joined = append(joined, strings.Trim(line, " │"))
		}
		flat := strings.Join(strings.Fields(strings.Join(joined, " ")), " ")
		if strings.Count(flat, "set the sync direction to pull") < 1 {
			t.Fatalf("error cut off:\n%s", stripANSI(view))
		}
	}
	check(m.View())
	m.tab = tabSync
	m.err = ""
	m.cfg.Termix.Enabled = true
	m.syncRes = &termix.Result{Actions: []termix.Action{{Kind: "credential", Verb: "update remote", Name: "AETI"}}, Errors: []error{errors.New(long)}}
	check(m.View())
}
