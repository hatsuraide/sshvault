package tui

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/vault"
)

func init() { vault.WorkFactor = 10 }

// testCfg points every path into a temp dir and disables keyring/daemon use.
func testCfg(t *testing.T) settings.Settings {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "data"))
	t.Setenv("HOME", dir)
	t.Setenv("SSHVAULT_PASSPHRASE", "")
	os.Unsetenv("SSHVAULT_PASSPHRASE")
	cfg := settings.Default()
	cfg.VaultPath = filepath.Join(dir, "vault.svlt")
	cfg.KeyringUnlock = false
	cfg.Agent.Socket = filepath.Join(dir, "nope.sock")
	cfg.SSHConfigPath = filepath.Join(dir, "ssh", "sshvault.conf")
	return cfg
}

func send(m model, msgs ...tea.Msg) model {
	for _, msg := range msgs {
		nm, _ := m.Update(msg)
		m = nm.(model)
	}
	return m
}

func typ(s string) tea.Msg      { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }
func key(k tea.KeyType) tea.Msg { return tea.KeyMsg{Type: k} }

// fill types each value into consecutive fields (empty = skip) then saves.
func fill(m model, vals ...string) model {
	for _, view := range vals {
		if view != "" {
			m = send(m, typ(view))
		}
		m = send(m, key(tea.KeyTab))
	}
	return send(m, key(tea.KeyCtrlS))
}

func unlocked(t *testing.T) (model, settings.Settings) {
	t.Helper()
	cfg := testCfg(t)
	store, err := vault.Create(cfg.VaultPath, "pw")
	if err != nil {
		t.Fatal(err)
	}
	return newModel(cfg, store), cfg
}

func TestWizardCreatesVault(t *testing.T) {
	cfg := testCfg(t)
	m := newModel(cfg, nil)
	if m.form == nil || m.formKind != "create" {
		t.Fatal("first run must open the create form")
	}
	m = fill(m, "s3cret-phrase", "different")
	if m.err == "" || m.formKind != "create" {
		t.Fatal("mismatched passphrases must be rejected")
	}
	// retype correctly: clear by re-opening
	m.openForm("create", createForm())
	m = fill(m, "s3cret-phrase", "s3cret-phrase")
	if m.formKind != "wiz-termix" {
		t.Fatalf("want termix step, got %q (err %q)", m.formKind, m.err)
	}
	m = send(m, key(tea.KeyCtrlS)) // skip termix (empty URL)
	if m.mode != modeMain || m.form != nil {
		t.Fatalf("wizard should end in main (err %q)", m.err)
	}
	if _, err := vault.Open(cfg.VaultPath, "s3cret-phrase"); err != nil {
		t.Fatal(err)
	}
}

func TestUnlockWrongThenRight(t *testing.T) {
	cfg := testCfg(t)
	if _, err := vault.Create(cfg.VaultPath, "pw"); err != nil {
		t.Fatal(err)
	}
	m := newModel(cfg, nil)
	if m.formKind != "unlock" {
		t.Fatal("existing vault must ask for the passphrase")
	}
	m = fill(m, "nope")
	if m.mode == modeMain || !strings.Contains(m.err, "wrong passphrase") {
		t.Fatalf("err=%q", m.err)
	}
	m.openForm("unlock", unlockForm())
	m = fill(m, "pw")
	if m.mode != modeMain || m.store == nil {
		t.Fatalf("not unlocked: %q", m.err)
	}
}

func TestAddCredentialAndHostThenDelete(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	m, cfg := unlocked(t)
	keyfile := filepath.Join(t.TempDir(), "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", keyfile).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	m = send(m, key(tea.KeyTab), key(tea.KeyTab)) // Hosts -> Credentials
	if m.tab != tabCreds {
		t.Fatal("expected credentials tab")
	}
	m = send(m, typ("a"))
	m = fill(m, "deploy", "", "root", "prod", keyfile, "")
	if m.err != "" || m.form != nil {
		t.Fatalf("credential: %q", m.err)
	}
	c := m.store.Doc.FindKind(vault.KindCredential, "deploy")
	if c == nil || c.PrivateKey == "" || c.PublicKey == "" || c.Username != "root" || c.Folder != "prod" {
		t.Fatalf("credential not stored right: %+v", c)
	}

	m = send(m, typ("2"), typ("a"))
	m = fill(m, "web", "10.0.0.5", "2222", "")
	if m.err != "" {
		t.Fatalf("host: %q", m.err)
	}
	m = send(m, typ("e")) // pick the credential from the list instead of typing its name
	m.form.focusIdx = 4
	m = send(m, key(tea.KeyEnter), key(tea.KeyDown), key(tea.KeyEnter), key(tea.KeyCtrlS))
	if m.err != "" {
		t.Fatalf("host: %q", m.err)
	}
	host := m.store.Doc.FindKind(vault.KindHost, "web")
	if host == nil || host.Port != 2222 || host.CredentialID != c.ID {
		t.Fatalf("host: %+v", host)
	}
	cfgText, err := os.ReadFile(cfg.SSHConfigPath)
	if err != nil || !strings.Contains(string(cfgText), "Host web") || !strings.Contains(string(cfgText), "IdentitiesOnly yes") || !strings.Contains(string(cfgText), "User root") {
		t.Fatalf("ssh config not regenerated: %v\n%s", err, cfgText)
	}
	// validation errors keep the form open
	m = send(m, typ("a"))
	m = fill(m, "bad", "1.2.3.4", "99999")
	if m.form == nil || !strings.Contains(m.err, "port") {
		t.Fatalf("bad port accepted: %q", m.err)
	}
	m = send(m, key(tea.KeyEsc))
	m = fill(m) // no-op safety
	// delete needs confirmation
	m.form = nil
	m = send(m, typ("d"))
	if m.confirm == "" {
		t.Fatal("expected a confirmation prompt")
	}
	m = send(m, typ("n"))
	if m.store.Doc.FindKind(vault.KindHost, "web") == nil {
		t.Fatal("cancelled delete removed the host")
	}
	m = send(m, typ("d"), typ("y"))
	if m.store.Doc.FindKind(vault.KindHost, "web") != nil {
		t.Fatal("confirmed delete did not remove the host")
	}
	cfgText, _ = os.ReadFile(cfg.SSHConfigPath)
	if strings.Contains(string(cfgText), "Host web") {
		t.Fatal("ssh config still lists deleted host")
	}
}

func TestExportKeyModes(t *testing.T) {
	m, _ := unlocked(t)
	m.store.Doc.Put(&vault.Entry{ID: "c", Kind: vault.KindCredential, Name: "k", CredType: vault.CredKey, PrivateKey: "PRIVATE-DATA"})
	m.tab = tabCreds
	out := filepath.Join(t.TempDir(), "sub", "exported")
	m = send(m, typ("x"))
	if m.formKind != "export" {
		t.Fatalf("export form not opened: %q", m.err)
	}
	m.form.fields[0].input.SetValue(out)
	m = send(m, key(tea.KeyCtrlS))
	data, err := os.ReadFile(out)
	if err != nil || string(data) != "PRIVATE-DATA" {
		t.Fatalf("export: %v %q", err, data)
	}
	if store, _ := os.Stat(out); store.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", store.Mode())
	}
	// never overwrite
	m = send(m, typ("x"))
	m.form.fields[0].input.SetValue(out)
	m = send(m, key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "already exists") {
		t.Fatalf("overwrite allowed: %q", m.err)
	}
}

func setField(m model, k, view string) model {
	for i := range m.form.fields {
		if m.form.fields[i].key == k {
			if m.form.fields[i].choices != nil {
				for j, c := range m.form.fields[i].choices {
					if c == view {
						m.form.fields[i].choice = j
					}
				}
			} else {
				m.form.fields[i].input.SetValue(view)
			}
		}
	}
	return m
}

func TestSettingsSave(t *testing.T) {
	m, cfg := unlocked(t)
	m.tab = tabSettings
	m = send(m, key(tea.KeyEnter))
	if m.formKind != "settings" {
		t.Fatal("settings form not opened")
	}
	for _, item := range m.form.fields {
		if strings.HasPrefix(item.key, "t") && item.key != "" && strings.HasPrefix(item.label, "Termix") {
			t.Fatalf("termix field %q belongs on the Sync tab", item.key)
		}
	}
	if m.form.field("vaultPath") != nil {
		t.Fatal("the vault path is changed by moving the vault, not in the form")
	}
	m = setField(m, "socket", "")
	m = send(m, key(tea.KeyCtrlS))
	if m.err == "" || m.form == nil {
		t.Fatal("empty socket accepted")
	}
	m = setField(m, "socket", cfg.Agent.Socket)
	m = setField(m, "agentMode", "both")
	m = send(m, key(tea.KeyCtrlS))
	if m.err != "" || m.form != nil {
		t.Fatalf("save failed: %q", m.err)
	}
	data, err := os.ReadFile(settings.Path())
	if err != nil || !strings.Contains(string(data), `"mode": "both"`) {
		t.Fatalf("settings.json: %v\n%s", err, data)
	}
}

func TestTermixConnectionEditedOnSyncTab(t *testing.T) {
	m, _ := unlocked(t)
	m.tab = tabSync
	m = send(m, typ("e"))
	if m.formKind != "termix" {
		t.Fatal("e on the Sync tab must open the Termix form")
	}
	m = setField(m, "tInterval", "3")
	m = send(m, key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "interval") || m.form == nil {
		t.Fatalf("bad interval accepted: %q", m.err)
	}
	m = setField(m, "tInterval", "60")
	m = setField(m, "tEnabled", "yes")
	m = send(m, key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "URL") {
		t.Fatalf("enabled without url accepted: %q", m.err)
	}
	m = setField(m, "tEnabled", "no")
	m = setField(m, "tURL", "https://termix.example.com/")
	m = setField(m, "tUser", "alice")
	m = setField(m, "tDir", "pull")
	m = send(m, key(tea.KeyCtrlS))
	if m.err != "" || m.form != nil {
		t.Fatalf("save failed: %q", m.err)
	}
	data, _ := os.ReadFile(settings.Path())
	for _, want := range []string{`"url": "https://termix.example.com"`, `"username": "alice"`, `"direction": "pull"`, `"intervalSeconds": 60`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("missing %s in\n%s", want, data)
		}
	}
}

func TestCredentialFormShowsOnlyRelevantFields(t *testing.T) {
	m, _ := unlocked(t)
	m.tab = tabCreds
	m = send(m, typ("a"))
	view := m.form.view(m.width)
	if !strings.Contains(view, "Private key") || strings.Contains(view, "Password") || strings.Contains(view, "only for") {
		t.Fatalf("key type view wrong:\n%s", view)
	}
	m.form.focusIdx = 1 // Type
	m = send(m, key(tea.KeyEnter), key(tea.KeyDown), key(tea.KeyEnter))
	view = m.form.view(m.width)
	if !strings.Contains(view, "Password") || strings.Contains(view, "Private key") || strings.Contains(view, "passphrase") {
		t.Fatalf("password type view wrong:\n%s", view)
	}
	// editing shows the type (it can be changed) but only the fields of the current one
	m.store.Doc.Put(&vault.Entry{ID: "c", Kind: vault.KindCredential, Name: "k", CredType: vault.CredKey, PrivateKey: "x"})
	m.form = nil
	m = send(m, typ("e"))
	view = m.form.view(m.width)
	if !strings.Contains(view, "key ▾") || strings.Contains(view, "Password") {
		t.Fatalf("edit view wrong:\n%s", view)
	}
}

func TestPastedPrivateKey(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	kf := filepath.Join(t.TempDir(), "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", kf).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	raw, _ := os.ReadFile(kf)
	m, _ := unlocked(t)
	m.tab = tabCreds
	m = send(m, typ("a"))
	m = setField(m, "name", "pasted")
	// a terminal paste arrives as one chunk and the input flattens line breaks to spaces
	m = setField(m, "keyfile", strings.ReplaceAll(strings.TrimSpace(string(raw)), "\n", " "))
	if view := m.form.view(m.width); strings.Contains(view, "BEGIN") {
		t.Fatalf("pasted key must be summarized, not dumped:\n%s", view)
	}
	m = send(m, key(tea.KeyCtrlS))
	if m.err != "" {
		t.Fatalf("paste rejected: %q", m.err)
	}
	c := m.store.Doc.FindKind(vault.KindCredential, "pasted")
	if c == nil || c.PublicKey == "" || strings.TrimSpace(c.PrivateKey) != strings.TrimSpace(string(raw)) {
		t.Fatalf("pasted key not stored faithfully: %+v", c)
	}
}

func TestHostNeedsHostnameAndSelectsCredential(t *testing.T) {
	m, _ := unlocked(t)
	m.store.Doc.Put(&vault.Entry{ID: "c1", Kind: vault.KindCredential, Name: "alpha", CredType: vault.CredPassword, Password: "x"})
	m.store.Doc.Put(&vault.Entry{ID: "j1", Kind: vault.KindHost, Name: "bastion", Hostname: "b.example.com"})
	m.tab = tabHosts
	m = send(m, typ("a"))
	for _, item := range m.form.fields {
		if item.key == "cred" || item.key == "jump" {
			if item.choices == nil || item.choices[0] != none {
				t.Fatalf("%s must be a selector with %q first: %v", item.key, none, item.choices)
			}
		}
	}
	m = setField(m, "name", "web")
	m = send(m, key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "hostname") {
		t.Fatalf("empty hostname accepted: %q", m.err)
	}
	m = setField(m, "hostname", "web.example.com")
	m = setField(m, "cred", "alpha")
	m = setField(m, "jump", "bastion")
	m = send(m, key(tea.KeyCtrlS))
	host := m.store.Doc.FindKind(vault.KindHost, "web")
	if m.err != "" || host == nil || host.CredentialID != "c1" || host.JumpHost != "j1" {
		t.Fatalf("host: err=%q %+v", m.err, host)
	}
}

func TestRevealedKeyKeepsListVisible(t *testing.T) {
	m, _ := unlocked(t)
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Repeat(strings.Repeat("A", 70)+"\n", 40) + "-----END OPENSSH PRIVATE KEY-----\n"
	m.store.Doc.Put(&vault.Entry{ID: "c1", Kind: vault.KindCredential, Name: "first", CredType: vault.CredKey, PrivateKey: key})
	m.store.Doc.Put(&vault.Entry{ID: "c2", Kind: vault.KindCredential, Name: "second", CredType: vault.CredKey, PrivateKey: key})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 30})
	m.tab = tabCreds
	m = send(m, typ("v"))
	view := m.View()
	if !strings.Contains(view, "first") || !strings.Contains(view, "second") || !strings.Contains(view, "BEGIN OPENSSH") || !strings.Contains(view, "END OPENSSH") {
		t.Fatalf("list or key ends missing:\n%s", view)
	}
	if lines := strings.Count(view, "\n"); lines > 30 {
		t.Fatalf("view is %d lines, taller than the 30-line screen", lines)
	}
}

func TestViewsRenderAtAllSizes(t *testing.T) {
	m, _ := unlocked(t)
	m.store.Doc.Put(&vault.Entry{ID: "c", Kind: vault.KindCredential, Name: "k", CredType: vault.CredKey, PrivateKey: "SECRET", PublicKey: "ssh-ed25519 AAAA"})
	m.store.Doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "h", CredentialID: "c", Patterns: []string{"*.lan"}})
	for _, sz := range [][2]int{{20, 8}, {80, 24}, {200, 60}} {
		sized := send(m, tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		for tabIdx := tabStatus; tabIdx <= tabSync; tabIdx++ {
			sized.tab = tabIdx
			view := sized.View()
			if !strings.Contains(view, "Status") && sz[0] > 20 {
				t.Fatalf("tab bar missing at %v", sz)
			}
			if tabIdx == tabCreds && strings.Contains(view, "SECRET") {
				t.Fatal("secret shown without reveal")
			}
		}
	}
	sized := m
	sized.tab = tabCreds
	sized = send(sized, typ("v"))
	if !strings.Contains(sized.View(), "SECRET") {
		t.Fatal("v should reveal secrets")
	}
}

func TestFilterAndNavigation(t *testing.T) {
	m, _ := unlocked(t)
	for _, lines := range []string{"alpha", "beta", "gamma"} {
		m.store.Doc.Put(&vault.Entry{ID: lines, Kind: vault.KindHost, Name: lines, Hostname: lines + ".lan"})
	}
	m.tab = tabHosts
	m = send(m, typ("j"), typ("j"), typ("j")) // clamps at last
	if m.selected().Name != "gamma" {
		t.Fatalf("cursor: %v", m.selected())
	}
	m = send(m, typ("/"), typ("be"), key(tea.KeyEnter))
	if it := m.items(); len(it) != 1 || it[0].Name != "beta" {
		t.Fatalf("filter: %v", it)
	}
}

func TestSudoPasswordBelongsToTheHost(t *testing.T) {
	m, _ := unlocked(t)
	m.store.Doc.Put(&vault.Entry{ID: "c", Kind: vault.KindCredential, Name: "k", CredType: vault.CredKey, PrivateKey: "x", Password: "legacy-login"})
	m.store.Doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "web.example.com", CredentialID: "c"})
	m.tab = tabCreds
	m = send(m, typ("e"))
	if view := m.form.view(m.width); strings.Contains(view, "Sudo") || strings.Contains(view, "\nPassword") {
		t.Fatalf("a key credential offers neither sudo nor login password:\n%s", view)
	}
	m = send(m, key(tea.KeyEsc), typ("2"), typ("e"))
	if !strings.Contains(m.form.view(m.width), "Sudo password") {
		t.Fatalf("host form lacks the sudo password:\n%s", m.form.view(m.width))
	}
	m = setField(m, "sudo", "new-sudo")
	m = send(m, key(tea.KeyCtrlS))
	if got := m.store.Doc.Get("h").SudoPassword; m.err != "" || got != "new-sudo" {
		t.Fatalf("sudo not saved: %q %q", got, m.err)
	}
	m = send(m, typ("e"), key(tea.KeyCtrlS)) // saving again without typing keeps it
	if m.store.Doc.Get("h").SudoPassword != "new-sudo" {
		t.Fatal("empty field must keep the current sudo password")
	}
	if strings.Contains(m.View(), "new-sudo") {
		t.Fatal("sudo password shown without reveal")
	}
	m = send(m, typ("v"))
	if !strings.Contains(m.View(), "new-sudo") {
		t.Fatal("v should reveal the sudo password")
	}
}
