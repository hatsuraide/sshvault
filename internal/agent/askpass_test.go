package agent

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hatsuraide/sshvault/internal/vault"
)

// The test binary doubles as the askpass helper, as sshvault does.
func TestMain(m *testing.M) {
	if os.Getenv(AskpassEnv) != "" {
		if err := AskpassHelper(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestAskpassOnlyForTheChildOfItsSSHOnce(t *testing.T) {
	d := &Daemon{}
	token := d.addAskpass("pw")
	if _, err := d.takeAskpass(token, os.Getpid()); err == nil {
		t.Fatal("answered before ssh ran")
	}
	d.setAskpassPID(token, os.Getppid()+1000000)
	if _, err := d.takeAskpass(token, os.Getpid()); err == nil {
		t.Fatal("answered a process that is not a child of the ssh")
	}
	d.setAskpassPID(token, os.Getppid())
	if _, err := d.takeAskpass("wrong", os.Getpid()); err == nil {
		t.Fatal("answered a wrong token")
	}
	if got, err := d.takeAskpass(token, os.Getpid()); err != nil || got != "pw" {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err := d.takeAskpass(token, os.Getpid()); err == nil {
		t.Fatal("answered twice")
	}
	d.dropAskpass(token)
	if len(d.askpass) != 0 {
		t.Fatal("grant kept")
	}
}

// A host whose credential is a password logs in with it through askpass
// (and no agent keys), and the same password unlocks sudo when the host has
// no sudo password of its own.
func TestSudoWithPasswordLogin(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	fakeSudo(t, dir)
	sshLog := filepath.Join(dir, "ssh.log")
	fakeSSH := filepath.Join(dir, "ssh")
	os.WriteFile(fakeSSH, []byte(`#!/bin/sh
echo "$*" > "`+sshLog+`"
"$SSH_ASKPASS" "user@nas's password: " > "`+dir+`/login" || exit 255
"$SSH_ASKPASS" "again: " > "`+dir+`/second" 2>/dev/null && exit 254
[ "$(cat "`+dir+`/login")" = "`+sudoPW+`" ] || exit 255
rm -f "`+dir+`/login"
for a; do last=$a; done
exec sh -c "$last"
`), 0o755)

	path := filepath.Join(dir, "v.svlt")
	store, err := vault.Create(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	store.Doc.Put(&vault.Entry{ID: "c1", Kind: vault.KindCredential, Name: "nas (termix inline)", CredType: vault.CredPassword, Password: sudoPW})
	store.Doc.Put(&vault.Entry{ID: "h1", Kind: vault.KindHost, Name: "NAS", Hostname: "10.0.0.2", User: "user", CredentialID: "c1"})
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	cfg := cfgFor(dir, path, "own", "")
	cfg.SudoCommand = true
	cfg.SSHConfigPath = filepath.Join(dir, "sshvault.conf")
	os.WriteFile(cfg.SSHConfigPath, []byte("# generated\n"), 0o600)
	d := New(cfg)
	d.SSHBinary = fakeSSH
	d.AskpassBinary = os.Args[0]
	l, err := net.Listen("unix", CtlPath(cfg.Agent.Socket))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go d.serveCtl(l)
	if err := d.Unlock("pw"); err != nil {
		t.Fatal(err)
	}

	out, _ := os.CreateTemp(dir, "out")
	errf, _ := os.CreateTemp(dir, "err")
	code, err := Sudo(cfg.Agent.Socket, "NAS", []string{"echo", "root"}, strings.NewReader(""), out, errf)
	stdout, _ := os.ReadFile(out.Name())
	stderr, _ := os.ReadFile(errf.Name())
	if err != nil || code != 0 || string(stdout) != "root\n" {
		t.Fatalf("code %d err %v out %q stderr %q", code, err, stdout, stderr)
	}
	if strings.Contains(string(stdout)+string(stderr), sudoPW) {
		t.Fatal("the password leaked")
	}
	args, _ := os.ReadFile(sshLog)
	for _, want := range []string{"BatchMode=no", "PubkeyAuthentication=no", "NumberOfPasswordPrompts=1", "User=user"} {
		if !strings.Contains(string(args), want) {
			t.Errorf("ssh args %q lack %s", args, want)
		}
	}
	if strings.Contains(string(args), sudoPW) {
		t.Fatal("password in ssh argv")
	}
	if len(d.askpass) != 0 {
		t.Fatal("grant kept after the run")
	}
}
