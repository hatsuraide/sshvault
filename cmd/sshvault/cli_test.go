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
