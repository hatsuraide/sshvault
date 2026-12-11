package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/sshconfig"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// `sshvault sudo <host> -- <command>` runs a command as root on a host. The
// daemon (which holds the unlocked vault) starts ssh itself and feeds the sudo
// password to sudo on the remote side, so the password never reaches the
// caller: it is not printed, not in any argv, and there is no control command
// that returns it. This lets AI agents use sudo without being able to read the
// password. The client passes its stdout and stderr as file descriptors and
// streams its stdin over the control connection; the exit code comes back in
// the response.

// sudoRemotePath is the PATH the remote helper uses to find sudo, so a sudo
// earlier in the user's own PATH is not picked up.
var sudoRemotePath = "/run/wrappers/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// sudoScript is the POSIX sh program run on the host. It reads the password
// (one line, possibly empty) from stdin, validates it with `sudo -S -v`, then
// runs the command with `sudo -n`, which uses the timestamp that -v just made.
// The password only ever reaches the stdin of `sudo -v`; the command gets the
// rest of stdin, so it cannot read the password even where sudo needs none.
//
// sshd does not stop a command when a session without a terminal goes away,
// so the command runs in the background while a watcher checks the ssh
// session (our parent); once it is gone, sudo gets SIGTERM and passes it on.
func sudoScript(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = shQuote(a)
	}
	return "IFS= read -r p\n" +
		"if [ -n \"$p\" ]; then\n" +
		"  printf '%s\\n' \"$p\" | sudo -S -p '' -v || { unset p; echo 'sshvault: sudo did not accept the stored password' >&2; exit 1; }\n" +
		"fi\n" +
		"unset p\n" +
		"parent=$PPID\n" +
		"exec 3<&0\n" + // a background job would get /dev/null as stdin
		"sudo -n -- " + strings.Join(q, " ") + " <&3 3<&- &\n" +
		"pid=$!\n" +
		"exec 3<&-\n" +
		"( while kill -0 \"$parent\" 2>/dev/null; do sleep 1; done; kill -TERM \"$pid\" 2>/dev/null ) </dev/null >/dev/null 2>&1 &\n" +
		"watch=$!\n" +
		"wait \"$pid\"; rc=$?\n" +
		"kill \"$watch\" 2>/dev/null\n" +
		"exit $rc\n"
}

// sudoRemoteCommand wraps the script for the remote login shell. The script
// travels base64-encoded, so its quoting means the same in sh, bash, zsh and
// fish; env -i drops variables and exported shell functions.
func sudoRemoteCommand(args []string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(sudoScript(args)))
	return "exec /usr/bin/env -i PATH=" + sudoRemotePath + ` sh -c 'eval "$(echo ` + b64 + ` | base64 -d)"'`
}

// findSudoHost resolves what the caller typed: an entry name (exact, then
// case-insensitive), the Host alias of the generated config, or a HostName
// (optionally user@host) that only one host has.
func findSudoHost(doc *vault.Document, ref string, aliases map[string]string) *vault.Entry {
	hosts := doc.Live(vault.KindHost)
	for _, match := range []func(*vault.Entry) bool{
		func(h *vault.Entry) bool { return h.Name == ref },
		func(h *vault.Entry) bool { return aliases[h.ID] == ref },
		func(h *vault.Entry) bool {
			return strings.EqualFold(h.Name, ref) || strings.EqualFold(aliases[h.ID], ref)
		},
	} {
		for _, h := range hosts {
			if match(h) {
				return h
			}
		}
	}
	addr := ref
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		addr = addr[i+1:]
	}
	var found *vault.Entry
	for _, h := range hosts {
		if strings.EqualFold(h.Hostname, addr) {
			if found != nil {
				return nil // ambiguous: the caller must use the name
			}
			found = h
		}
	}
	return found
}

// sudoAllowed reads the setting fresh, so turning it off takes effect at once.
func (d *Daemon) sudoAllowed() bool {
	if s, err := settings.Load(); err == nil {
		return s.SudoCommand
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg.SudoCommand
}

func (d *Daemon) agentSocketForSSH() string {
	if d.cfg.Agent.Mode == "push" {
		return d.cfg.Agent.PushTarget
	}
	return d.cfg.Agent.Socket
}

// sudo runs one `sshvault sudo` request. files are the client's stdout and
// stderr; stdin is the rest of the control connection.
func (d *Daemon) sudo(c net.Conn, req ctlReq, files []*os.File, stdin io.Reader) (int, error) {
	if len(files) != 2 {
		return -1, errors.New("sudo needs the caller's stdout and stderr")
	}
	if len(req.Args) == 0 {
		return -1, errors.New("no command given")
	}
	if !d.sudoAllowed() {
		return -1, errors.New("sshvault sudo is turned off (setting sudoCommand)")
	}
	d.mu.Lock()
	st := d.store
	sock := d.agentSocketForSSH()
	d.mu.Unlock()
	if st == nil {
		return -1, errors.New("the daemon is locked; run: sshvault unlock")
	}
	aliases := sshconfig.Aliases(st.Doc)
	h := findSudoHost(st.Doc, req.Host, aliases)
	if h == nil {
		return -1, fmt.Errorf("no host %q (use a host name from: sshvault list hosts)", req.Host)
	}
	alias := aliases[h.ID]
	if alias == "" {
		return -1, fmt.Errorf("host %q has no address", h.Name)
	}
	pw := h.SudoPassword

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cancelWhenPeerExits(ctx, c, cancel)

	cmd := exec.CommandContext(ctx, d.sshBinary(), "-T", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", alias, sudoRemoteCommand(req.Args))
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	out, errOut := newRedactor(files[0], pw), newRedactor(files[1], pw)
	cmd.Stdout, cmd.Stderr = out, errOut
	in, err := cmd.StdinPipe()
	if err != nil {
		return -1, err
	}
	if err := cmd.Start(); err != nil {
		return -1, fmt.Errorf("starting ssh: %v", err)
	}
	go func() {
		// the password line first, then the caller's stdin; Wait closes the
		// pipe when ssh exits, which ends this copy
		if _, err := io.WriteString(in, pw+"\n"); err == nil {
			io.Copy(in, stdin)
		}
		in.Close()
	}()
	err = cmd.Wait()
	out.Close()
	errOut.Close()
	code := 0
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		if code = ee.ExitCode(); code < 0 {
			code = 255 // killed by a signal
		}
	case err != nil:
		return -1, err
	}
	log.Printf("sudo on %s: %s (exit %d)", alias, filepath.Base(req.Args[0]), code)
	return code, nil
}

func (d *Daemon) sshBinary() string {
	if d.SSHBinary != "" {
		return d.SSHBinary
	}
	return "ssh"
}

// cancelWhenPeerExits stops the remote command when the calling process goes
// away (Ctrl-C), even if its output is a terminal that never reports errors.
func cancelWhenPeerExits(ctx context.Context, c net.Conn, cancel func()) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return
	}
	pid := 0
	raw.Control(func(fd uintptr) {
		if u, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			pid = int(u.Pid)
		}
	})
	if pid <= 0 {
		return
	}
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if syscall.Kill(pid, 0) == syscall.ESRCH {
				cancel()
				return
			}
		}
	}
}

// redactor replaces the secret in a byte stream with ****, also when it is
// split across writes. It holds back up to len(secret)-1 bytes of the last
// line and flushes them after a short pause, so prompts still appear.
type redactor struct {
	mu     sync.Mutex
	w      io.Writer
	secret []byte
	buf    []byte
	timer  *time.Timer
}

var redactMask = []byte("****")

func newRedactor(w io.Writer, secret string) *redactor {
	return &redactor{w: w, secret: []byte(secret)}
}

func (r *redactor) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.secret) == 0 {
		_, err := r.w.Write(p)
		return len(p), err
	}
	r.buf = append(r.buf, p...)
	r.buf = bytes.ReplaceAll(r.buf, r.secret, redactMask)
	// hold back what could be the start of the secret: at most len-1 bytes,
	// and never a newline (a password is one line)
	n := len(r.buf) - (len(r.secret) - 1)
	if i := bytes.LastIndexByte(r.buf, '\n'); i+1 > n {
		n = i + 1
	}
	if n > 0 {
		if _, err := r.w.Write(r.buf[:n]); err != nil {
			return 0, err
		}
		r.buf = append(r.buf[:0], r.buf[n:]...)
	}
	if len(r.buf) > 0 {
		if r.timer == nil {
			r.timer = time.AfterFunc(200*time.Millisecond, r.flush)
		} else {
			r.timer.Reset(200 * time.Millisecond)
		}
	}
	return len(p), nil
}

// flush writes the held-back bytes. Only a prefix of the secret can be among
// them, and only if the output paused in the middle of it.
func (r *redactor) flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.buf) > 0 {
		r.w.Write(r.buf)
		r.buf = r.buf[:0]
	}
}

func (r *redactor) Close() error {
	r.mu.Lock()
	if r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()
	r.flush()
	return nil
}

// Sudo asks the running daemon to run args as root on host, with this
// process's stdin, stdout and stderr. It returns the remote exit code.
func Sudo(agentSock, host string, args []string, stdin io.Reader, stdout, stderr *os.File) (int, error) {
	c, err := net.DialTimeout("unix", CtlPath(agentSock), 2*time.Second)
	if err != nil {
		return -1, fmt.Errorf("daemon not running (%v)", err)
	}
	defer c.Close()
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, errors.New("control socket is not a unix socket")
	}
	b, err := json.Marshal(ctlReq{Cmd: "sudo", Host: host, Args: args})
	if err != nil {
		return -1, err
	}
	rights := syscall.UnixRights(int(stdout.Fd()), int(stderr.Fd()))
	// no newline after the JSON: everything that follows it is stdin
	if _, _, err := uc.WriteMsgUnix(b, rights, nil); err != nil {
		return -1, err
	}
	go func() {
		io.Copy(uc, stdin)
		uc.CloseWrite()
	}()
	var r CtlResp
	if err := json.NewDecoder(uc).Decode(&r); err != nil {
		return -1, fmt.Errorf("daemon: %v", err)
	}
	if !r.OK {
		return -1, errors.New(r.Error)
	}
	return r.Exit, nil
}

// readCtlReq reads a control request plus any file descriptors sent with it.
// The returned reader yields what the client sent after the request.
func readCtlReq(c net.Conn) (ctlReq, []*os.File, io.Reader, error) {
	var req ctlReq
	var files []*os.File
	var first []byte
	if uc, ok := c.(*net.UnixConn); ok {
		buf := make([]byte, 64<<10)
		oob := make([]byte, syscall.CmsgSpace(4*4))
		n, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
		if err != nil {
			return req, nil, nil, err
		}
		first = buf[:n]
		if msgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for i := range msgs {
				fds, err := syscall.ParseUnixRights(&msgs[i])
				if err != nil {
					continue
				}
				for _, fd := range fds {
					files = append(files, os.NewFile(uintptr(fd), "client"))
				}
			}
		}
	}
	dec := json.NewDecoder(io.MultiReader(bytes.NewReader(first), c))
	if err := dec.Decode(&req); err != nil {
		closeFiles(files)
		return req, nil, nil, err
	}
	return req, files, io.MultiReader(dec.Buffered(), c), nil
}

func closeFiles(fs []*os.File) {
	for _, f := range fs {
		f.Close()
	}
}
