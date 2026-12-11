package importer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestImportRefusesFIFOsHugeFilesAndHostileHosts(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "id_fifo")
	if err := exec.Command("mkfifo", fifo).Run(); err != nil {
		t.Skip("no mkfifo")
	}
	big := filepath.Join(dir, "id_big")
	os.WriteFile(big, make([]byte, 200*1024), 0o600)
	d := vault.NewDocument()
	done := make(chan *Report)
	go func() { done <- Keys(d, []string{dir}, "") }() // must not hang on the FIFO
	select {
	case r := <-done:
		if len(r.Added) != 0 {
			t.Fatalf("nothing should be imported: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("import hung on a FIFO")
	}
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("Host good alias.example\n  HostName good.example.com\n\nHost bad\n  HostName 10.0.0.1%h\n\nHost evil\n  HostName x\n  User -oProxyCommand=id\n"), 0o600)
	r := SSHConfig(d, []string{cfg})
	if d.FindKind(vault.KindHost, "bad") != nil || d.FindKind(vault.KindHost, "evil") != nil {
		t.Fatalf("unsafe hosts imported: %+v", r)
	}
	g := d.FindKind(vault.KindHost, "good")
	if g == nil || len(g.Patterns) != 1 || g.Patterns[0] != "alias.example" {
		t.Fatalf("extra alias not kept: %+v", g)
	}
}

func TestIdentityFilePubImportsPrivateNextToIt(t *testing.T) {
	dir := t.TempDir()
	keygen(t, filepath.Join(dir, "ec"))
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("Host h\n  HostName h.example.com\n  IdentityFile "+dir+"/ec.pub\n"), 0o600)
	d := vault.NewDocument()
	SSHConfig(d, []string{cfg})
	h := d.FindKind(vault.KindHost, "h")
	if c := d.Get(h.CredentialID); c == nil || c.PrivateKey == "" {
		t.Fatalf("private key next to the .pub not imported: %+v", c)
	}
}

// `Host a b` without HostName means two hosts (ssh connects to what was
// typed); importing b as an alias of a would send it to a.
func TestMultiNameBlockWithoutHostName(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("Host server1 server2 *.lan\n  User admin\n\nHost db db.example.com\n  HostName 10.0.0.9\n"), 0o600)
	d := vault.NewDocument()
	r := SSHConfig(d, []string{cfg})
	for _, n := range []string{"server1", "server2"} {
		h := d.FindKind(vault.KindHost, n)
		if h == nil || h.Hostname != n || h.User != "admin" || len(h.Patterns) != 0 {
			t.Fatalf("%s: %+v report %+v", n, h, r)
		}
	}
	if db := d.FindKind(vault.KindHost, "db"); db == nil || db.Hostname != "10.0.0.9" || len(db.Patterns) != 1 || db.Patterns[0] != "db.example.com" {
		t.Fatalf("db: %+v", db)
	}
	found := false
	for _, s := range r.Skipped {
		found = found || strings.Contains(s, "*.lan")
	}
	if !found {
		t.Fatalf("dropped pattern not reported: %+v", r.Skipped)
	}
}
