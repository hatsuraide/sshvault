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
	doc := vault.NewDocument()
	report := SSHConfig(doc, []string{cfg})
	web := doc.FindKind(vault.KindHost, "web")
	if web == nil || web.Port != 2222 || web.Hostname != "10.0.0.5" || len(web.Patterns) != 1 {
		t.Fatalf("web: %+v report %+v", web, report)
	}
	if cred := doc.Get(web.CredentialID); cred == nil || cred.PrivateKey == "" || cred.PublicKey == "" {
		t.Fatal("key not imported")
	}
	if j := doc.Get(web.JumpHost); j == nil || j.Name != "bastion" {
		t.Fatal("jump host not linked")
	}
	name := len(doc.Entries)
	SSHConfig(doc, []string{cfg})
	if len(doc.Entries) != name {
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
	doc := vault.NewDocument()
	Envs(doc, envs, keys)
	host := doc.FindKind(vault.KindHost, "home-env")
	if host == nil || len(host.Patterns) != 2 || host.User != "root" {
		t.Fatalf("%+v", host)
	}
	cred := doc.Get(host.CredentialID)
	if cred == nil || cred.PrivateKey != "" || cred.PublicKey == "" {
		t.Fatalf("expected public-only credential: %+v", cred)
	}
	// later adding the private key must keep the same credential and check the match
	raw, _ := os.ReadFile(filepath.Join(dir, "home"))
	e, err := doc.UpsertKey("home", raw, "", false)
	if err != nil || e.ID != cred.ID {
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
	doc := vault.NewDocument()
	done := make(chan *Report)
	go func() { done <- Keys(doc, []string{dir}, "") }() // must not hang on the FIFO
	select {
	case report := <-done:
		if len(report.Added) != 0 {
			t.Fatalf("nothing should be imported: %+v", report)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("import hung on a FIFO")
	}
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("Host good alias.example\n  HostName good.example.com\n\nHost bad\n  HostName 10.0.0.1%h\n\nHost evil\n  HostName x\n  User -oProxyCommand=id\n"), 0o600)
	report := SSHConfig(doc, []string{cfg})
	if doc.FindKind(vault.KindHost, "bad") != nil || doc.FindKind(vault.KindHost, "evil") != nil {
		t.Fatalf("unsafe hosts imported: %+v", report)
	}
	good := doc.FindKind(vault.KindHost, "good")
	if good == nil || len(good.Patterns) != 1 || good.Patterns[0] != "alias.example" {
		t.Fatalf("extra alias not kept: %+v", good)
	}
}

func TestIdentityFilePubImportsPrivateNextToIt(t *testing.T) {
	dir := t.TempDir()
	keygen(t, filepath.Join(dir, "ec"))
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("Host h\n  HostName h.example.com\n  IdentityFile "+dir+"/ec.pub\n"), 0o600)
	doc := vault.NewDocument()
	SSHConfig(doc, []string{cfg})
	host := doc.FindKind(vault.KindHost, "h")
	if cred := doc.Get(host.CredentialID); cred == nil || cred.PrivateKey == "" {
		t.Fatalf("private key next to the .pub not imported: %+v", cred)
	}
}

// `Host a b` without HostName means two hosts (ssh connects to what was
// typed); importing b as an alias of a would send it to a.
func TestMultiNameBlockWithoutHostName(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("Host server1 server2 *.lan\n  User admin\n\nHost db db.example.com\n  HostName 10.0.0.9\n"), 0o600)
	doc := vault.NewDocument()
	report := SSHConfig(doc, []string{cfg})
	for _, name := range []string{"server1", "server2"} {
		host := doc.FindKind(vault.KindHost, name)
		if host == nil || host.Hostname != name || host.User != "admin" || len(host.Patterns) != 0 {
			t.Fatalf("%s: %+v report %+v", name, host, report)
		}
	}
	if dbHost := doc.FindKind(vault.KindHost, "db"); dbHost == nil || dbHost.Hostname != "10.0.0.9" || len(dbHost.Patterns) != 1 || dbHost.Patterns[0] != "db.example.com" {
		t.Fatalf("db: %+v", dbHost)
	}
	found := false
	for _, skipped := range report.Skipped {
		found = found || strings.Contains(skipped, "*.lan")
	}
	if !found {
		t.Fatalf("dropped pattern not reported: %+v", report.Skipped)
	}
}
