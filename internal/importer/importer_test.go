package importer

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/hatsuraide/sshvault/internal/vault"
)

func keygen(t *testing.T, path string) {
	t.Helper()
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
}

func TestSSHConfigImport(t *testing.T) {
	dir := t.TempDir()
	keygen(t, filepath.Join(dir, "id_web"))
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("Host bastion\n  HostName b.example.com\n  User jump\n\nHost web *.web.lan\n  HostName 10.0.0.5\n  Port 2222\n  IdentityFile "+dir+"/id_web\n  ProxyJump bastion\n\nHost *\n  ServerAliveInterval 30\n"), 0o600)
	d := vault.NewDocument()
	r := SSHConfig(d, []string{cfg})
	web := d.FindKind(vault.KindHost, "web")
	if web == nil || web.Port != 2222 || web.Hostname != "10.0.0.5" || len(web.Patterns) != 1 {
		t.Fatalf("web: %+v report %+v", web, r)
	}
	if c := d.Get(web.CredentialID); c == nil || c.PrivateKey == "" || c.PublicKey == "" {
		t.Fatal("key not imported")
	}
	if j := d.Get(web.JumpHost); j == nil || j.Name != "bastion" {
		t.Fatal("jump host not linked")
	}
	n := len(d.Entries)
	SSHConfig(d, []string{cfg})
	if len(d.Entries) != n {
		t.Fatal("import must be idempotent")
	}
}

func TestEnvsImport(t *testing.T) {
	dir := t.TempDir()
	keygen(t, filepath.Join(dir, "home"))
	envs, keys := filepath.Join(dir, "envs"), filepath.Join(dir, "keys")
	os.MkdirAll(envs, 0o755)
	os.MkdirAll(keys, 0o755)
	os.WriteFile(filepath.Join(envs, "home.hosts"), []byte("*.lan\n10.3.0.*\n"), 0o644)
	os.WriteFile(filepath.Join(envs, "empty.hosts"), nil, 0o644)
	os.WriteFile(filepath.Join(envs, "home.opts"), []byte("User root\n"), 0o644)
	b, _ := os.ReadFile(filepath.Join(dir, "home.pub"))
	os.WriteFile(filepath.Join(keys, "home.pub"), b, 0o644)
	d := vault.NewDocument()
	Envs(d, envs, keys)
	h := d.FindKind(vault.KindHost, "home-env")
	if h == nil || len(h.Patterns) != 2 || h.User != "root" {
		t.Fatalf("%+v", h)
	}
	c := d.Get(h.CredentialID)
	if c == nil || c.PrivateKey != "" || c.PublicKey == "" {
		t.Fatalf("expected public-only credential: %+v", c)
	}
	// later adding the private key must keep the same credential and check the match
	raw, _ := os.ReadFile(filepath.Join(dir, "home"))
	e, err := d.UpsertKey("home", raw, "", false)
	if err != nil || e.ID != c.ID {
		t.Fatalf("upsert: %v", err)
	}
}
