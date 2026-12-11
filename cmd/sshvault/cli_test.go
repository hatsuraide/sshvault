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
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "data"))
	t.Setenv("XDG_RUNTIME_DIR", dir)
	t.Setenv("SSHVAULT_PASSPHRASE", "pw")
	os.MkdirAll(filepath.Join(dir, "cfg", "sshvault"), 0o700)
	os.WriteFile(filepath.Join(dir, "cfg", "sshvault", "settings.json"), []byte(`{"keyringUnlock":false}`), 0o600)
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
	for _, password := range []string{"first\n", "second\n"} {
		withStdin(t, password)
		if err := dispatch("add-password", []string{"dbpw", "--user", "admin"}); err != nil {
			t.Fatal(err)
		}
	}
	store, _ := vault.Open(cfg.VaultPath, "pw")
	live := store.Doc.Live(vault.KindCredential)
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
	for _, args := range cases {
		if err := dispatch("add-host", args); err == nil {
			t.Errorf("accepted unsafe input %q", args)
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
	store, _ := vault.Open(cfg.VaultPath, "pw")
	if host := store.Doc.FindKind(vault.KindHost, "web"); host == nil || host.CredentialID != "" {
		t.Fatalf("host still references the deleted credential: %+v", host)
	}
	if out, _ := os.ReadFile(cfg.SSHConfigPath); !strings.Contains(string(out), "Host web") {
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
	store, _ := vault.Open(cfg.VaultPath, "pw")
	entry := store.Doc.FindKind(vault.KindCredential, "deploy")
	if entry == nil || !strings.HasPrefix(entry.PublicKey, "ssh-rsa ") || !strings.HasSuffix(entry.PublicKey, " ci@box") || entry.Username != "root" || entry.PrivateKey == "" {
		t.Fatalf("generated: %+v", entry)
	}
	old := entry.PublicKey
	if err := dispatch("gen-key", []string{"deploy", "--force"}); err != nil {
		t.Fatal(err)
	}
	store, _ = vault.Open(cfg.VaultPath, "pw")
	if entry := store.Doc.FindKind(vault.KindCredential, "deploy"); entry.PublicKey == old || !strings.HasPrefix(entry.PublicKey, "ssh-ed25519 ") || entry.Username != "root" {
		t.Fatalf("--force must replace the key and keep the rest: %+v", entry)
	}
}

// Every dispatched command is documented, and no help line is wider than 80 columns.
func TestHelpCoversCommandsAndFits(t *testing.T) {
	var out strings.Builder
	printOverview(&out)
	for _, command := range commands {
		printCommand(&out, &command)
		if !strings.Contains(out.String(), "  "+command.name) {
			t.Errorf("%s missing from the overview", command.name)
		}
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if len([]rune(line)) > 80 {
			t.Errorf("line wider than 80: %q", line)
		}
	}
	isolate(t)
	for _, name := range []string{"show", "rm", "add-key", "gen-key", "add-host", "sudo-password", "move-vault", "export-key", "add-password"} {
		err := dispatch(name, nil)
		if err == nil || !strings.Contains(err.Error(), "sshvault help "+name) {
			t.Errorf("%s without arguments: %v", name, err)
		}
	}
	if err := runHelp(&out, []string{"nope"}); err == nil {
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
	if cfg, _ := settings.Load(); cfg.AutoUpdate {
		t.Fatal("auto-update must default to off (the daemon only reports new releases)")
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
	store, _ := vault.Open(cfg.VaultPath, "pw")
	if entry := store.Doc.FindKind(vault.KindCredential, "c"); entry.CredType != vault.CredPassword || entry.PrivateKey != "" || entry.Password != "pw" {
		t.Fatalf("after --force: %+v", entry)
	}
	key, _ := vault.GenerateKey("ed25519", "", "")
	keyFile := filepath.Join(t.TempDir(), "k")
	os.WriteFile(keyFile, key, 0o600)
	if err := dispatch("add-key", []string{"c", keyFile}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("password -> key needs --force: %v", err)
	}
	if err := dispatch("add-key", []string{"c", keyFile, "--force"}); err != nil {
		t.Fatal(err)
	}
	store, _ = vault.Open(cfg.VaultPath, "pw")
	if entry := store.Doc.FindKind(vault.KindCredential, "c"); entry.CredType != vault.CredKey || entry.Password != "" || entry.PrivateKey == "" {
		t.Fatalf("after add-key --force: %+v", entry)
	}
}
