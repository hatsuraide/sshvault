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
	d := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(d, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(d, "data"))
	t.Setenv("HOME", d)
	t.Setenv("SSHVAULT_PASSPHRASE", "")
	os.Unsetenv("SSHVAULT_PASSPHRASE")
	c := settings.Default()
	c.VaultPath = filepath.Join(d, "vault.svlt")
	c.KeyringUnlock = false
	c.Agent.Socket = filepath.Join(d, "nope.sock")
	c.SSHConfigPath = filepath.Join(d, "ssh", "sshvault.conf")
	return c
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
	for _, v := range vals {
		if v != "" {
			m = send(m, typ(v))
		}
		m = send(m, key(tea.KeyTab))
	}
	return send(m, key(tea.KeyCtrlS))
}

func unlocked(t *testing.T) (model, settings.Settings) {
	t.Helper()
	cfg := testCfg(t)
	st, err := vault.Create(cfg.VaultPath, "pw")
	if err != nil {
		t.Fatal(err)
	}
	return newModel(cfg, st), cfg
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
	if m.formKind != "wiz-import" {
		t.Fatalf("want import step, got %q (err %q)", m.formKind, m.err)
	}
	m = send(m, key(tea.KeyRight), key(tea.KeyCtrlS)) // choose "no"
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
	if m.mode != modeMain || m.st == nil {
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
	m = fill(m, "deploy", "", "root", "prod", keyfile, "", "")
	if m.err != "" || m.form != nil {
		t.Fatalf("credential: %q", m.err)
	}
	c := m.st.Doc.FindKind(vault.KindCredential, "deploy")
	if c == nil || c.PrivateKey == "" || c.PublicKey == "" || c.Username != "root" || c.Folder != "prod" {
		t.Fatalf("credential not stored right: %+v", c)
	}

	m = send(m, typ("2"), typ("a"))
	m = fill(m, "web", "10.0.0.5", "2222", "", "deploy", "prod", "", "")
	if m.err != "" {
		t.Fatalf("host: %q", m.err)
	}
	h := m.st.Doc.FindKind(vault.KindHost, "web")
	if h == nil || h.Port != 2222 || h.CredentialID != c.ID {
		t.Fatalf("host: %+v", h)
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
	if m.st.Doc.FindKind(vault.KindHost, "web") == nil {
		t.Fatal("cancelled delete removed the host")
	}
	m = send(m, typ("d"), typ("y"))
	if m.st.Doc.FindKind(vault.KindHost, "web") != nil {
		t.Fatal("confirmed delete did not remove the host")
	}
	cfgText, _ = os.ReadFile(cfg.SSHConfigPath)
	if strings.Contains(string(cfgText), "Host web") {
		t.Fatal("ssh config still lists deleted host")
	}
}

func TestExportKeyModes(t *testing.T) {
	m, _ := unlocked(t)
	m.st.Doc.Put(&vault.Entry{ID: "c", Kind: vault.KindCredential, Name: "k", CredType: vault.CredKey, PrivateKey: "PRIVATE-DATA"})
	m.tab = tabCreds
	out := filepath.Join(t.TempDir(), "sub", "exported")
	m = send(m, typ("x"))
	if m.formKind != "export" {
		t.Fatalf("export form not opened: %q", m.err)
	}
	m.form.fields[0].in.SetValue(out)
	m = send(m, key(tea.KeyCtrlS))
	b, err := os.ReadFile(out)
	if err != nil || string(b) != "PRIVATE-DATA" {
		t.Fatalf("export: %v %q", err, b)
	}
	if st, _ := os.Stat(out); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	// never overwrite
	m = send(m, typ("x"))
	m.form.fields[0].in.SetValue(out)
	m = send(m, key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "already exists") {
		t.Fatalf("overwrite allowed: %q", m.err)
	}
}

func TestSettingsSaveAndValidate(t *testing.T) {
	m, cfg := unlocked(t)
	m.tab = tabSettings
	m = send(m, key(tea.KeyEnter))
	if m.formKind != "settings" {
		t.Fatal("settings form not opened")
	}
	set := func(m model, k, v string) model {
		for i := range m.form.fields {
			if m.form.fields[i].key == k {
				if m.form.fields[i].choices != nil {
					for j, c := range m.form.fields[i].choices {
						if c == v {
							m.form.fields[i].ci = j
						}
					}
				} else {
					m.form.fields[i].in.SetValue(v)
				}
			}
		}
		return m
	}
	m = set(m, "tInterval", "3")
	m = send(m, key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "interval") || m.form == nil {
		t.Fatalf("bad interval accepted: %q", m.err)
	}
	m = set(m, "tInterval", "60")
	m = set(m, "tEnabled", "yes") // enabled without URL/user must fail
	m = send(m, key(tea.KeyCtrlS))
	if !strings.Contains(m.err, "URL") {
		t.Fatalf("enabled termix without url accepted: %q", m.err)
	}
	m = set(m, "tEnabled", "no")
	m = set(m, "agentMode", "both")
	m = set(m, "tDir", "pull")
	m = send(m, key(tea.KeyCtrlS))
	if m.err != "" || m.form != nil {
		t.Fatalf("save failed: %q", m.err)
	}
	b, err := os.ReadFile(settings.Path())
	if err != nil || !strings.Contains(string(b), `"mode": "both"`) || !strings.Contains(string(b), `"direction": "pull"`) || !strings.Contains(string(b), `"intervalSeconds": 60`) {
		t.Fatalf("settings.json: %v\n%s", err, b)
	}
	if m.cfg.Agent.Mode != "both" || cfg.VaultPath != m.cfg.VaultPath {
		t.Fatal("in-memory config not updated")
	}
}

func TestViewsRenderAtAllSizes(t *testing.T) {
	m, _ := unlocked(t)
	m.st.Doc.Put(&vault.Entry{ID: "c", Kind: vault.KindCredential, Name: "k", CredType: vault.CredKey, PrivateKey: "SECRET", PublicKey: "ssh-ed25519 AAAA"})
	m.st.Doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "h", CredentialID: "c", Patterns: []string{"*.lan"}})
	for _, sz := range [][2]int{{20, 8}, {80, 24}, {200, 60}} {
		mm := send(m, tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		for tb := tabStatus; tb <= tabSync; tb++ {
			mm.tab = tb
			v := mm.View()
			if !strings.Contains(v, "Status") && sz[0] > 20 {
				t.Fatalf("tab bar missing at %v", sz)
			}
			if tb == tabCreds && strings.Contains(v, "SECRET") {
				t.Fatal("secret shown without reveal")
			}
		}
	}
	mm := m
	mm.tab = tabCreds
	mm = send(mm, typ("v"))
	if !strings.Contains(mm.View(), "SECRET") {
		t.Fatal("v should reveal secrets")
	}
}

func TestFilterAndNavigation(t *testing.T) {
	m, _ := unlocked(t)
	for _, n := range []string{"alpha", "beta", "gamma"} {
		m.st.Doc.Put(&vault.Entry{ID: n, Kind: vault.KindHost, Name: n, Hostname: n + ".lan"})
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
