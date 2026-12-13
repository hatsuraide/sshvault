package sshconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hatsuraide/sshvault/internal/vault"
)

const testPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDRW/RmQHT7veNFbGy9MJ1yGrXB2qThJOGZmVLed91om test"

func TestRenderAndWrite(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "c1", Kind: vault.KindCredential, Name: "my key", CredType: vault.CredKey, PublicKey: testPub, Username: "root"})
	doc.Put(&vault.Entry{ID: "j", Kind: vault.KindHost, Name: "bastion", Hostname: "b.example.com"})
	doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "10.0.0.5", Port: 2222, CredentialID: "c1", JumpHost: "j"})
	doc.Put(&vault.Entry{ID: "e", Kind: vault.KindHost, Name: "lan-env", Patterns: []string{"*.lan", "10.3.0.*"}, CredentialID: "c1"})
	dir := t.TempDir()
	out := filepath.Join(dir, "cfg", "sshvault.conf")
	if err := Write(doc, out, filepath.Join(dir, "pub"), Options{}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	s := string(got)
	for _, want := range []string{
		"Host web 10.0.0.5\n    HostName 10.0.0.5\n    Port 2222\n    User root\n",
		"IdentityFile " + filepath.Join(dir, "pub", "my-key-c1.pub"),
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
	Write(doc, out, filepath.Join(dir, "pub"), Options{})
	if _, err := os.Stat(filepath.Join(dir, "pub", "stale.pub")); !os.IsNotExist(err) {
		t.Error("stale pub not removed")
	}
}

// Hostile values (as a Termix server or a shared host could supply) must never
// reach the config as directives.
func TestRenderRejectsInjection(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "c1", Kind: vault.KindCredential, Name: "../../evil", CredType: vault.CredKey, PublicKey: testPub})
	doc.Put(&vault.Entry{ID: "h1", Kind: vault.KindHost, Name: "pwn\nMatch exec \"touch /tmp/x\"", Hostname: "10.0.0.1\nProxyCommand sh -c id", CredentialID: "c1"})
	doc.Put(&vault.Entry{ID: "h2", Kind: vault.KindHost, Name: "u", Hostname: "ok.example.com", User: "root\nLocalCommand id"})
	doc.Put(&vault.Entry{ID: "h3", Kind: vault.KindHost, Name: "p", Hostname: "p.example.com", Patterns: []string{"*.lan\nMatch all", "ok.lan", "a b"}})
	doc.Put(&vault.Entry{ID: "h4", Kind: vault.KindHost, Name: "dash", Hostname: "-oProxyCommand=id"})
	doc.Put(&vault.Entry{ID: "h5", Kind: vault.KindHost, Name: "pct", Hostname: "%h.example.com"})
	dir := t.TempDir()
	out := filepath.Join(dir, "sshvault.conf")
	if err := Write(doc, out, filepath.Join(dir, "pub"), Options{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	for _, line := range strings.Split(string(b), "\n") {
		l := strings.TrimSpace(line)
		for _, bad := range []string{"Match", "ProxyCommand", "LocalCommand", "touch", "-oProxy", "%h"} {
			if strings.HasPrefix(l, bad) || (strings.Contains(l, bad) && !strings.HasPrefix(l, "#")) {
				t.Errorf("injected content %q in line %q\n%s", bad, line, b)
			}
		}
	}
	if !strings.Contains(string(b), "Host p p.example.com ok.lan") {
		t.Errorf("valid pattern dropped or invalid kept:\n%s", b)
	}
	// pub file stays inside the pub dir
	matches, _ := filepath.Glob(filepath.Join(dir, "pub", "*.pub"))
	if len(matches) != 1 || !strings.HasPrefix(filepath.Base(matches[0]), "..-..-evil-c1") {
		t.Errorf("pub files: %v", matches)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil-c1.pub")); err == nil {
		t.Error("pub file escaped its directory")
	}
}

func TestAliasCollisionsAndJumpLoops(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "a", Kind: vault.KindHost, Name: "a b", Hostname: "1.1.1.1", JumpHost: "b"})
	doc.Put(&vault.Entry{ID: "b", Kind: vault.KindHost, Name: "a-b", Hostname: "2.2.2.2", JumpHost: "a"})
	doc.Put(&vault.Entry{ID: "s", Kind: vault.KindHost, Name: "self", Hostname: "3.3.3.3", JumpHost: "s"})
	out := Render(doc, func(*vault.Entry) string { return "x" }, Options{})
	if strings.Contains(out, "ProxyJump") {
		t.Errorf("loop must not render ProxyJump:\n%s", out)
	}
	if !strings.Contains(out, "Host a-b 1.1.1.1\n") || !strings.Contains(out, "Host a-b-2 2.2.2.2\n") {
		t.Errorf("alias collision not resolved:\n%s", out)
	}
}

func TestHostNameIsAPattern(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "t", Kind: vault.KindHost, Name: "DESKTOP", Hostname: "desktop.lan", Patterns: []string{"desk"}})
	doc.Put(&vault.Entry{ID: "s", Kind: vault.KindHost, Name: "same", Hostname: "same"})
	doc.Put(&vault.Entry{ID: "d1", Kind: vault.KindHost, Name: "dup1", Hostname: "10.0.0.9"})
	doc.Put(&vault.Entry{ID: "d2", Kind: vault.KindHost, Name: "dup2", Hostname: "10.0.0.9", User: "other"})
	doc.Put(&vault.Entry{ID: "p", Kind: vault.KindHost, Name: "pat", Hostname: "x.lan", Patterns: []string{"10.0.0.7"}})
	doc.Put(&vault.Entry{ID: "q", Kind: vault.KindHost, Name: "q", Hostname: "10.0.0.7"})
	doc.Put(&vault.Entry{ID: "a", Kind: vault.KindHost, Name: "alias-clash", Hostname: "pat"})
	out := Render(doc, func(*vault.Entry) string { return "x" }, Options{})
	for _, want := range []string{
		"Host DESKTOP desktop.lan desk\n",
		"Host same\n",
		"Host dup1\n", "Host dup2\n", // shared address: neither block claims it
		"Host q\n",           // already another host's pattern
		"Host alias-clash\n", // already another host's alias
		"Host pat x.lan 10.0.0.7\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// A pattern on one host must not capture another host's name or address,
// and aliases differing only in case are different in ssh's eyes.
func TestPatternsDoNotCaptureOtherHosts(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "g", Kind: vault.KindHost, Name: "aaa-gw", Hostname: "10.0.0.1", Patterns: []string{"prod-*", "gw.lan", "10.0.0.*", "!x"}})
	doc.Put(&vault.Entry{ID: "p", Kind: vault.KindHost, Name: "prod-db", Hostname: "10.0.0.2"})
	doc.Put(&vault.Entry{ID: "a", Kind: vault.KindHost, Name: "web", Hostname: "1.1.1.1"})
	doc.Put(&vault.Entry{ID: "b", Kind: vault.KindHost, Name: "WEB", Hostname: "1.1.1.2"})
	doc.Put(&vault.Entry{ID: "e", Kind: vault.KindHost, Name: "lan", Patterns: []string{"*.lan"}})
	out := Render(doc, func(*vault.Entry) string { return "x" }, Options{})
	for _, want := range []string{
		"Host aaa-gw 10.0.0.1 gw.lan !x\n",
		`# pattern "prod-*" left out: it also matches host prod-db`,
		`# pattern "10.0.0.*" left out: it also matches host prod-db`,
		"Host prod-db 10.0.0.2\n",
		"Host *.lan\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if !(strings.Contains(out, "Host web 1.1.1.1\n") && strings.Contains(out, "Host WEB-2 1.1.1.2\n")) &&
		!(strings.Contains(out, "Host WEB 1.1.1.2\n") && strings.Contains(out, "Host web-2 1.1.1.1\n")) {
		t.Errorf("case-only alias clash not resolved:\n%s", out)
	}
	if strings.Contains(out, "gw 10.0.0.1 prod-*") {
		t.Errorf("overlapping pattern kept:\n%s", out)
	}
}

func TestGlobMatch(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		ok            bool
	}{{"*", "x", true}, {"prod-*", "PROD-db", true}, {"10.0.0.?", "10.0.0.1", true}, {"10.0.0.?", "10.0.0.12", false}, {"a*b*c", "aXbYc", true}, {"a*b", "ab c", false}} {
		if globMatch(tc.pattern, tc.name) != tc.ok {
			t.Errorf("globMatch(%q, %q) != %v", tc.pattern, tc.name, tc.ok)
		}
	}
}

// ssh must never fall back to offering every agent key: hosts without a key
// get IdentitiesOnly too, password hosts go straight to the password, and
// hosts outside the vault are covered by a closing Host * block.
func TestNoHostIsOfferedEveryAgentKey(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "pw", Kind: vault.KindCredential, Name: "nas-pw", CredType: vault.CredPassword, Password: "secret", Username: "user"})
	doc.Put(&vault.Entry{ID: "nas", Kind: vault.KindHost, Name: "NAS", Hostname: "10.0.0.2", CredentialID: "pw"})
	doc.Put(&vault.Entry{ID: "bare", Kind: vault.KindHost, Name: "bare", Hostname: "10.0.0.3"})
	out := Render(doc, func(*vault.Entry) string { return "x" }, Options{})
	for _, want := range []string{
		"Host NAS 10.0.0.2\n    HostName 10.0.0.2\n    User user\n    # password login: sshvault ssh NAS enters it\n    IdentitiesOnly yes\n    PreferredAuthentications keyboard-interactive,password\n",
		"Host bare 10.0.0.3\n    HostName 10.0.0.3\n    IdentitiesOnly yes\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "secret") {
		t.Fatal("password in the config")
	}
	if !strings.HasSuffix(out, "\nHost *\n    IdentitiesOnly yes\n") {
		t.Errorf("no closing Host * block:\n%s", out)
	}
	if out := Render(doc, func(*vault.Entry) string { return "x" }, Options{AgentKeysForAllHosts: true}); strings.Contains(out, "Host *\n") {
		t.Errorf("Host * despite agentKeysForAllHosts:\n%s", out)
	}
}

func TestProxies(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "t", Kind: vault.KindHost, Name: "tor", Hostname: "abc.onion", Socks5: "127.0.0.1:9150"})
	doc.Put(&vault.Entry{ID: "c", Kind: vault.KindHost, Name: "cmd", Hostname: "c.example.com", Socks5: "127.0.0.1:9150",
		ProxyCommand: "nc -X connect -x proxy:3128 %h %p"})
	doc.Put(&vault.Entry{ID: "j", Kind: vault.KindHost, Name: "via", Hostname: "v.example.com", Socks5: "127.0.0.1:9150", JumpHost: "t"})
	doc.Put(&vault.Entry{ID: "b", Kind: vault.KindHost, Name: "bad", Hostname: "b.example.com", Socks5: "1.2.3.4:9150 %h\nLocalCommand id"})
	doc.Put(&vault.Entry{ID: "n", Kind: vault.KindHost, Name: "nl", Hostname: "n.example.com", ProxyCommand: "true\nLocalCommand id"})
	s := Render(doc, func(*vault.Entry) string { return "" }, Options{ProxyBinary: "/home/u/.local/bin/sshvault"})
	for _, want := range []string{
		"Host tor abc.onion\n    HostName abc.onion\n    IdentitiesOnly yes\n    ProxyCommand /home/u/.local/bin/sshvault proxy 127.0.0.1:9150 %h %p\n",
		"Host cmd c.example.com\n    HostName c.example.com\n    IdentitiesOnly yes\n    ProxyCommand nc -X connect -x proxy:3128 %h %p\n",
		"    ProxyJump tor\n    # proxy left out: ssh goes through the jump host",
		"Host bad b.example.com\n    HostName b.example.com\n    IdentitiesOnly yes\n    # socks5 proxy left out: invalid address\n",
		"    # ProxyCommand left out: not a single line\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "LocalCommand") {
		t.Fatalf("injection:\n%s", s)
	}
	if s := Render(doc, nil, Options{ProxyBinary: "/tmp/my dir/sshvault"}); !strings.Contains(s, "the sshvault binary path has special characters") {
		t.Errorf("unsafe binary path used:\n%s", s)
	}
}
