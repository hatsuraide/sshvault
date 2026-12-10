package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/vault"
)

func isolate(t *testing.T) settings.Settings {
	t.Helper()
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(d, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(d, "data"))
	t.Setenv("XDG_RUNTIME_DIR", d)
	t.Setenv("SSHVAULT_PASSPHRASE", "pw")
	os.MkdirAll(filepath.Join(d, "cfg", "sshvault"), 0o700)
	os.WriteFile(filepath.Join(d, "cfg", "sshvault", "settings.json"), []byte(`{"keyringUnlock":false}`), 0o600)
	vault.WorkFactor = 10
	cfg, err := settings.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatch("init", nil); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func withStdin(t *testing.T, text string) {
	t.Helper()
	r, w, _ := os.Pipe()
	w.WriteString(text)
	w.Close()
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old })
}

func TestAddPasswordSameNameUpdates(t *testing.T) {
	cfg := isolate(t)
	for _, pw := range []string{"first\n", "second\n"} {
		withStdin(t, pw)
		if err := dispatch("add-password", []string{"dbpw", "--user", "admin"}); err != nil {
			t.Fatal(err)
		}
	}
	st, _ := vault.Open(cfg.VaultPath, "pw")
	live := st.Doc.Live(vault.KindCredential)
	if len(live) != 1 || live[0].Password != "second" {
		t.Fatalf("want one updated credential, got %d: %+v", len(live), live)
	}
}

func TestAddHostRejectsUnsafeValues(t *testing.T) {
	isolate(t)
	cases := [][]string{
		{"h", "bad host"},
		{"h", "10.0.0.1\nProxyCommand id"},
		{"h", "-oProxyCommand=id"},
		{"h", "ok.example.com", "--user", "root;id"},
		{"h", "ok.example.com", "--pattern", "*.lan\nMatch all"},
	}
	for _, c := range cases {
		if err := dispatch("add-host", c); err == nil {
			t.Errorf("accepted unsafe input %q", c)
		}
	}
	if err := dispatch("add-host", []string{"fine", "ok.example.com", "--user", "root", "--pattern", "*.lan"}); err != nil {
		t.Fatal(err)
	}
}

func TestRemovingCredentialClearsHostReference(t *testing.T) {
	cfg := isolate(t)
	withStdin(t, "pw\n")
	dispatch("add-password", []string{"cred"})
	dispatch("add-host", []string{"web", "web.example.com", "--cred", "cred"})
	if err := dispatch("rm", []string{"cred"}); err != nil {
		t.Fatal(err)
	}
	st, _ := vault.Open(cfg.VaultPath, "pw")
	if h := st.Doc.FindKind(vault.KindHost, "web"); h == nil || h.CredentialID != "" {
		t.Fatalf("host still references the deleted credential: %+v", h)
	}
	if b, _ := os.ReadFile(cfg.SSHConfigPath); !strings.Contains(string(b), "Host web") {
		t.Fatal("ssh config not regenerated")
	}
}

func TestGenKey(t *testing.T) {
	cfg := isolate(t)
	if err := dispatch("gen-key", []string{"deploy", "--type", "rsa-3072", "--comment", "ci@box", "--user", "root"}); err != nil {
		t.Fatal(err)
	}
	if err := dispatch("gen-key", []string{"deploy"}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("existing name must need --force: %v", err)
	}
	st, _ := vault.Open(cfg.VaultPath, "pw")
	e := st.Doc.FindKind(vault.KindCredential, "deploy")
	if e == nil || !strings.HasPrefix(e.PublicKey, "ssh-rsa ") || !strings.HasSuffix(e.PublicKey, " ci@box") || e.Username != "root" || e.PrivateKey == "" {
		t.Fatalf("generated: %+v", e)
	}
	old := e.PublicKey
	if err := dispatch("gen-key", []string{"deploy", "--force"}); err != nil {
		t.Fatal(err)
	}
	st, _ = vault.Open(cfg.VaultPath, "pw")
	if e := st.Doc.FindKind(vault.KindCredential, "deploy"); e.PublicKey == old || !strings.HasPrefix(e.PublicKey, "ssh-ed25519 ") || e.Username != "root" {
		t.Fatalf("--force must replace the key and keep the rest: %+v", e)
	}
}

// Every dispatched command is documented, and no help line is wider than 80 columns.
func TestHelpCoversCommandsAndFits(t *testing.T) {
	var b strings.Builder
	printOverview(&b)
	for _, c := range commands {
		printCommand(&b, &c)
		if !strings.Contains(b.String(), "  "+c.name) {
			t.Errorf("%s missing from the overview", c.name)
		}
	}
	for _, ln := range strings.Split(b.String(), "\n") {
		if len([]rune(ln)) > 80 {
			t.Errorf("line wider than 80: %q", ln)
		}
	}
	isolate(t)
	for _, name := range []string{"show", "rm", "add-key", "gen-key", "add-host", "sudo-password", "move-vault", "export-key", "add-password"} {
		err := dispatch(name, nil)
		if err == nil || !strings.Contains(err.Error(), "sshvault help "+name) {
			t.Errorf("%s without arguments: %v", name, err)
		}
	}
	if err := runHelp(&b, []string{"nope"}); err == nil {
		t.Error("help for an unknown command must fail")
	}
}

func TestUpdateRules(t *testing.T) {
	if !restartAllowed(true, false) || !restartAllowed(false, true) || restartAllowed(false, false) {
		t.Fatal("an unlocked daemon that cannot unlock itself must not be restarted")
	}
	isolate(t)
	if err := runUpdate(nil); err == nil || !strings.Contains(err.Error(), "development build") {
		t.Fatalf("dev build update: %v", err)
	}
	if cfg, _ := settings.Load(); !cfg.AutoUpdate {
		t.Fatal("auto-update must default to on for an existing settings.json without the key")
	}
}

func TestCLICredentialTypeChange(t *testing.T) {
	cfg := isolate(t)
	if err := dispatch("gen-key", []string{"c"}); err != nil {
		t.Fatal(err)
	}
	withStdin(t, "pw\n")
	if err := dispatch("add-password", []string{"c"}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("key -> password needs --force: %v", err)
	}
	withStdin(t, "pw\n")
	if err := dispatch("add-password", []string{"c", "--force"}); err != nil {
		t.Fatal(err)
	}
	st, _ := vault.Open(cfg.VaultPath, "pw")
	if e := st.Doc.FindKind(vault.KindCredential, "c"); e.CredType != vault.CredPassword || e.PrivateKey != "" || e.Password != "pw" {
		t.Fatalf("after --force: %+v", e)
	}
	key, _ := vault.GenerateKey("ed25519", "", "")
	kf := filepath.Join(t.TempDir(), "k")
	os.WriteFile(kf, key, 0o600)
	if err := dispatch("add-key", []string{"c", kf}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("password -> key needs --force: %v", err)
	}
	if err := dispatch("add-key", []string{"c", kf, "--force"}); err != nil {
		t.Fatal(err)
	}
	st, _ = vault.Open(cfg.VaultPath, "pw")
	if e := st.Doc.FindKind(vault.KindCredential, "c"); e.CredType != vault.CredKey || e.Password != "" || e.PrivateKey == "" {
		t.Fatalf("after add-key --force: %+v", e)
	}
}
