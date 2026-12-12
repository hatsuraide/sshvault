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
		prompt := ""
		if len(os.Args) > 1 {
			prompt = os.Args[1]
		}
		if err := AskpassHelper(prompt); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestAskpassOnlyForTheChildOfItsSSHOnce(t *testing.T) {
	const prompt = "user@nas's password: "
	d := &Daemon{}
	token := d.addAskpass("pw", false)
	if _, _, err := d.takeAskpass(token, os.Getpid(), prompt); err == nil {
		t.Fatal("answered before ssh ran")
	}
	d.setAskpassPID(token, os.Getppid()+1000000)
	if _, _, err := d.takeAskpass(token, os.Getpid(), prompt); err == nil {
		t.Fatal("answered a process that is not a child of the ssh")
	}
	d.setAskpassPID(token, os.Getppid())
	if _, _, err := d.takeAskpass("wrong", os.Getpid(), prompt); err == nil {
		t.Fatal("answered a wrong token")
	}
	if _, _, err := d.takeAskpass(token, os.Getpid(), "Verification code: "); err == nil {
		t.Fatal("answered a prompt that is no password prompt")
	}
	if got, _, err := d.takeAskpass(token, os.Getpid(), prompt); err != nil || got != "pw" {
		t.Fatalf("got %q %v", got, err)
	}
	if _, _, err := d.takeAskpass(token, os.Getpid(), prompt); err == nil {
		t.Fatal("answered twice")
	}
	d.dropAskpass(token)
	if len(d.askpass) != 0 {
		t.Fatal("grant kept")
	}

	// sshvault ssh: what the daemon does not answer goes to the terminal
	token = d.addAskpass("pw", true)
	d.setAskpassPID(token, os.Getppid())
	if got, ask, err := d.takeAskpass(token, os.Getpid(), "Are you sure you want to continue connecting (yes/no/[fingerprint])? "); err != nil || ask != true || got != "" {
		t.Fatalf("host key question: %q %v %v", got, ask, err)
	}
	if got, ask, _ := d.takeAskpass(token, os.Getpid(), "(user@nas) Password: "); got != "pw" || ask {
		t.Fatalf("keyboard-interactive password: %q %v", got, ask)
	}
	if got, ask, _ := d.takeAskpass(token, os.Getpid(), prompt); got != "" || !ask {
		t.Fatalf("retry must go to the user: %q %v", got, ask)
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

func TestSSHEntersThePasswordOrFallsBackToPlain(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	sshLog := filepath.Join(dir, "ssh.log")
	fakeSSH := filepath.Join(dir, "ssh")
	os.WriteFile(fakeSSH, []byte(`#!/bin/sh
echo "TERM=$TERM $*" > "`+sshLog+`"
"$SSH_ASKPASS" "user@nas's password: " > "`+dir+`/login" || exit 255
[ "$(cat "`+dir+`/login")" = "login-pw" ] || exit 255
rm -f "`+dir+`/login"
echo "logged in"
exit 7
`), 0o755)

	path := filepath.Join(dir, "v.svlt")
	store, err := vault.Create(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	store.Doc.Put(&vault.Entry{ID: "c1", Kind: vault.KindCredential, Name: "nas-pw", CredType: vault.CredPassword, Password: "login-pw", Username: "user"})
	store.Doc.Put(&vault.Entry{ID: "h1", Kind: vault.KindHost, Name: "NAS", Hostname: "10.0.0.2", CredentialID: "c1"})
	store.Doc.Put(&vault.Entry{ID: "h2", Kind: vault.KindHost, Name: "bare", Hostname: "10.0.0.3"})
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	cfg := cfgFor(dir, path, "own", "")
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

	run := func(host string) (int, bool, string) {
		t.Helper()
		in, _ := os.Open(os.DevNull)
		out, _ := os.CreateTemp(dir, "out")
		errf, _ := os.CreateTemp(dir, "err")
		defer in.Close()
		defer out.Close()
		defer errf.Close()
		code, plain, err := SSH(cfg.Agent.Socket, host, []string{"uptime"}, in, out, errf)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		o, _ := os.ReadFile(out.Name())
		e, _ := os.ReadFile(errf.Name())
		if strings.Contains(string(o)+string(e), "login-pw") {
			t.Fatal("the password leaked")
		}
		return code, plain, string(o)
	}

	if _, plain, _ := run("NAS"); !plain {
		t.Fatal("locked daemon must fall back to plain ssh")
	}
	if err := d.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TERM", "xterm-test")
	for _, ref := range []string{"NAS", "user@10.0.0.2"} {
		code, plain, out := run(ref)
		if plain || code != 7 || out != "logged in\n" {
			t.Fatalf("%s: code %d plain %v out %q", ref, code, plain, out)
		}
	}
	args, _ := os.ReadFile(sshLog)
	for _, want := range []string{"TERM=xterm-test ", "PubkeyAuthentication=no", "HostName=10.0.0.2", "User=user", " NAS uptime\n"} {
		if !strings.Contains(string(args), want) {
			t.Errorf("ssh args %q lack %q", args, want)
		}
	}
	for _, ref := range []string{"bare", "root@10.0.0.2", "unknown.example"} {
		if _, plain, _ := run(ref); !plain {
			t.Errorf("%s: want plain ssh", ref)
		}
	}
}
