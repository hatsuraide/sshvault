package sshconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hatsuraide/sshvault/internal/vault"
)

func TestRenderAndWrite(t *testing.T) {
	d := vault.NewDocument()
	d.Put(&vault.Entry{ID: "c1", Kind: vault.KindCredential, Name: "my key", CredType: vault.CredKey, PublicKey: "ssh-ed25519 AAAA test", Username: "root"})
	d.Put(&vault.Entry{ID: "j", Kind: vault.KindHost, Name: "bastion", Hostname: "b.example.com"})
	d.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "10.0.0.5", Port: 2222, CredentialID: "c1", JumpHost: "j"})
	d.Put(&vault.Entry{ID: "e", Kind: vault.KindHost, Name: "lan-env", Patterns: []string{"*.lan", "10.3.0.*"}, CredentialID: "c1"})
	dir := t.TempDir()
	out := filepath.Join(dir, "cfg", "sshvault.conf")
	if err := Write(d, out, filepath.Join(dir, "pub")); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	s := string(got)
	for _, want := range []string{
		"Host web\n    HostName 10.0.0.5\n    Port 2222\n    User root\n",
		"IdentityFile " + filepath.Join(dir, "pub", "my-key.pub"),
		"IdentitiesOnly yes", "ProxyJump bastion", "Host *.lan 10.3.0.*\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Index(s, "Host web") > strings.Index(s, "Host *.lan") {
		t.Error("specific hosts must precede pattern blocks")
	}
	// stale pub files are removed
	os.WriteFile(filepath.Join(dir, "pub", "stale.pub"), []byte("x"), 0o644)
	Write(d, out, filepath.Join(dir, "pub"))
	if _, err := os.Stat(filepath.Join(dir, "pub", "stale.pub")); !os.IsNotExist(err) {
		t.Error("stale pub not removed")
	}
}
