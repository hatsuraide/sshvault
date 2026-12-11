package agent

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hatsuraide/sshvault/internal/vault"
)

const sudoPW = "s3cret-pw"

// fakeSudo installs a sudo stand-in into dir and points the remote helper at
// it: `sudo -S -p ” -v` accepts sudoPW on stdin and leaves a timestamp,
// `sudo -n -- cmd` runs cmd if there is a timestamp (or NOPASSWD exists).
func fakeSudo(t *testing.T, dir string) {
	t.Helper()
	script := `#!/bin/sh
case "$1" in
-S) IFS= read -r got
    if [ "$got" = "` + sudoPW + `" ]; then : > "` + dir + `/ts"; exit 0; fi
    echo "Sorry, try again." >&2; exit 1 ;;
-n) shift; shift
    if [ -e "` + dir + `/ts" ] || [ -e "` + dir + `/NOPASSWD" ]; then exec "$@"; fi
    echo "sudo: a password is required" >&2; exit 1 ;;
esac
exit 2
`
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := sudoRemotePath
	sudoRemotePath = dir + ":/usr/bin:/bin"
	t.Cleanup(func() { sudoRemotePath = old })
}

// The remote command works under the usual login shells, keeps arguments
// intact, and gives the command the caller's stdin without the password.
func TestSudoRemoteCommand(t *testing.T) {
	args := []string{"sh", "-c", `cat; printf '[%s]' "$@"`, "x", "it's here", `a\b $HOME "q"`}
	want := "input-data[it's here][a\\b $HOME \"q\"]"
	for _, shell := range []string{"sh", "bash", "zsh"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		t.Run(shell, func(t *testing.T) {
			dir := t.TempDir()
			fakeSudo(t, dir)
			cmd := exec.Command(shell, "-c", sudoRemoteCommand(args))
			cmd.Stdin = strings.NewReader(sudoPW + "\ninput-data")
			out, err := cmd.CombinedOutput()
			if err != nil || string(out) != want {
				t.Fatalf("got %q (%v), want %q", out, err, want)
			}
		})
	}
}

func TestSudoRemoteCommandPasswordCases(t *testing.T) {
	cat := []string{"cat"}
	t.Run("wrong password", func(t *testing.T) {
		dir := t.TempDir()
		fakeSudo(t, dir)
		cmd := exec.Command("sh", "-c", sudoRemoteCommand(cat))
		cmd.Stdin = strings.NewReader("wrong\nx")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "did not accept the stored password") || strings.Contains(string(out), "x") {
			t.Fatalf("got %q (%v)", out, err)
		}
	})
	t.Run("no password stored, NOPASSWD", func(t *testing.T) {
		dir := t.TempDir()
		fakeSudo(t, dir)
		os.WriteFile(filepath.Join(dir, "NOPASSWD"), nil, 0o644)
		cmd := exec.Command("sh", "-c", sudoRemoteCommand(cat))
		cmd.Stdin = strings.NewReader("\nhello")
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != "hello" {
			t.Fatalf("got %q (%v)", out, err)
		}
	})
	t.Run("no password stored, password needed", func(t *testing.T) {
		dir := t.TempDir()
		fakeSudo(t, dir)
		cmd := exec.Command("sh", "-c", sudoRemoteCommand(cat))
		cmd.Stdin = strings.NewReader("\n")
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "a password is required") {
			t.Fatalf("got %q (%v)", out, err)
		}
	})
}

func TestRedactor(t *testing.T) {
	var b bytes.Buffer
	r := newRedactor(&b, "hunter2")
	in := "a hunter2 b hunt" + "er2 c hunter"
	for i := 0; i < len(in); i++ { // byte by byte: the secret is split across writes
		r.Write([]byte{in[i]})
	}
	r.Close()
	if got, want := b.String(), "a **** b **** c hunter"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// held-back bytes appear after a pause (prompts without a newline)
	b.Reset()
	r = newRedactor(&b, "hunter2")
	r.Write([]byte("Continue? [Y/n] "))
	time.Sleep(400 * time.Millisecond)
	r.mu.Lock()
	got := b.String()
	r.mu.Unlock()
	if got != "Continue? [Y/n] " {
		t.Fatalf("prompt not flushed: %q", got)
	}
}

func TestFindSudoHost(t *testing.T) {
	d := vault.NewDocument()
	d.Put(&vault.Entry{ID: "a", Kind: vault.KindHost, Name: "TINASHA", Hostname: "tinasha.lan"})
	d.Put(&vault.Entry{ID: "b", Kind: vault.KindHost, Name: "my web", Hostname: "10.0.0.5"})
	d.Put(&vault.Entry{ID: "c", Kind: vault.KindHost, Name: "x1", Hostname: "shared.lan"})
	d.Put(&vault.Entry{ID: "e", Kind: vault.KindHost, Name: "x2", Hostname: "shared.lan"})
	aliases := map[string]string{"a": "TINASHA", "b": "my-web", "c": "x1", "e": "x2"}
	for ref, want := range map[string]string{
		"TINASHA": "a", "tinasha": "a", "tinasha.lan": "a", "hatsura@tinasha.lan": "a",
		"my web": "b", "my-web": "b", "10.0.0.5": "b", "shared.lan": "", "nope": "",
	} {
		got := ""
		if h := findSudoHost(d, ref, aliases); h != nil {
			got = h.ID
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", ref, got, want)
		}
	}
}

// End to end through the control socket, with a fake ssh that runs the
// remote command locally.
func TestSudoThroughDaemon(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	fakeSudo(t, dir)
	sshLog := filepath.Join(dir, "ssh.log")
	fakeSSH := filepath.Join(dir, "ssh")
	os.WriteFile(fakeSSH, []byte(`#!/bin/sh
echo "$SSH_AUTH_SOCK $*" > "`+sshLog+`"
for a; do last=$a; done
exec sh -c "$last"
`), 0o755)

	p := filepath.Join(dir, "v.svlt")
	st, err := vault.Create(p, "pw")
	if err != nil {
		t.Fatal(err)
	}
	st.Doc.Put(&vault.Entry{ID: "h1", Kind: vault.KindHost, Name: "TINASHA", Hostname: "tinasha.lan", SudoPassword: sudoPW})
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	cfg := cfgFor(dir, p, "own", "")
	cfg.SudoCommand = true
	d := New(cfg)
	d.SSHBinary = fakeSSH
	l, err := net.Listen("unix", CtlPath(cfg.Agent.Socket))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go d.serveCtl(l)

	run := func(host, stdin string, args ...string) (int, string, string, error) {
		t.Helper()
		out, _ := os.CreateTemp(dir, "out")
		errf, _ := os.CreateTemp(dir, "err")
		defer out.Close()
		defer errf.Close()
		code, err := Sudo(cfg.Agent.Socket, host, args, strings.NewReader(stdin), out, errf)
		o, _ := os.ReadFile(out.Name())
		e, _ := os.ReadFile(errf.Name())
		if strings.Contains(string(o)+string(e), sudoPW) || (err != nil && strings.Contains(err.Error(), sudoPW)) {
			t.Fatalf("the password leaked: %q %q %v", o, e, err)
		}
		return code, string(o), string(e), err
	}

	if _, _, _, err := run("TINASHA", "", "true"); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("locked daemon: %v", err)
	}
	if err := d.Unlock("pw"); err != nil {
		t.Fatal(err)
	}

	code, out, _, err := run("tinasha.lan", "piped", "sh", "-c", "cat; echo; id -un >/dev/null; exit 3")
	if err != nil || code != 3 || out != "piped\n" {
		t.Fatalf("got code %d out %q err %v", code, out, err)
	}
	if log, _ := os.ReadFile(sshLog); !strings.HasPrefix(string(log), cfg.Agent.Socket+" -T -o BatchMode=yes") || !strings.Contains(string(log), " TINASHA exec ") {
		t.Fatalf("ssh called as %q", log)
	}

	// the command can print the password only if it already knows it, and
	// then it is masked
	if _, out, _, _ := run("TINASHA", "", "echo", "pw is "+sudoPW); out != "pw is ****\n" {
		t.Fatalf("not redacted: %q", out)
	}

	if _, _, _, err := run("nope", "", "true"); err == nil || !strings.Contains(err.Error(), `no host "nope"`) {
		t.Fatalf("unknown host: %v", err)
	}

	os.MkdirAll(filepath.Join(dir, "config", "sshvault"), 0o700)
	os.WriteFile(filepath.Join(dir, "config", "sshvault", "settings.json"), []byte(`{"sudoCommand": false}`), 0o600)
	if _, _, _, err := run("TINASHA", "", "true"); err == nil || !strings.Contains(err.Error(), "turned off") {
		t.Fatalf("setting off: %v", err)
	}
}

// Complete lines are written at once; only the end of an unfinished line waits.
func TestRedactorPassesLines(t *testing.T) {
	var b bytes.Buffer
	r := newRedactor(&b, "hunter2")
	r.Write([]byte("line one\nab"))
	if b.String() != "line one\n" {
		t.Fatalf("got %q", b.String())
	}
	r.Close()
}
