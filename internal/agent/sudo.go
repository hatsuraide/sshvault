package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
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
//
// This keeps the password away from cooperative callers; it is no boundary
// against a hostile process of the same user (which can read the keyring,
// change files ssh or the remote shell read, or plant a sudo as root).

// sudoRemotePath is the PATH the remote helper uses to find sudo, so a sudo
// earlier in the user's own PATH is not picked up.
var sudoRemotePath = "/run/wrappers/bin:/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin:/usr/local/bin:/usr/local/sbin"

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// sudoScript is the POSIX sh program run on the host. It first prints ready
// (a random line the daemon waits for, so the password is not sent while
// shell startup files still run), then reads the password (one line, possibly
// empty) from stdin, validates it with `sudo -S -v`, then
// runs the command with `sudo -n`, which uses the timestamp that -v just made.
// The password only ever reaches the stdin of `sudo -v`; the command gets the
// rest of stdin, so it cannot read the password even where sudo needs none.
//
// sshd does not stop a command when a session without a terminal goes away,
// so the command runs in the background while a watcher checks the ssh
// session (our parent); once it is gone, sudo gets SIGTERM and passes it on.
//
// The output of `sudo -v` is discarded: it is the only step that sees the
// password, so nothing it prints can carry the password back.
func sudoScript(ready string, args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = shQuote(arg)
	}
	return "printf '%s\\n' " + shQuote(ready) + "\n" +
		"IFS= read -r p\n" +
		"if [ -n \"$p\" ]; then\n" +
		"  printf '%s\\n' \"$p\" | sudo -S -p '' -v >/dev/null 2>&1 || { unset p; echo 'sshvault: sudo did not accept the stored password' >&2; exit 1; }\n" +
		"fi\n" +
		"unset p\n" +
		"parent=$PPID\n" +
		"exec 3<&0\n" + // a background job would get /dev/null as stdin
		"sudo -n -- " + strings.Join(quoted, " ") + " <&3 3<&- &\n" +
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
func sudoRemoteCommand(ready string, args []string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(sudoScript(ready, args)))
	return "exec /usr/bin/env -i PATH=" + sudoRemotePath + ` sh -c 'eval "$(echo ` + b64 + ` | base64 -d)"'`
}

// findSudoHost resolves what the caller typed: an entry name (exact, then
// case-insensitive), the Host alias of the generated config, or a HostName
// (optionally user@host) that only one host has.
func findSudoHost(doc *vault.Document, ref string, aliases map[string]string) *vault.Entry {
	hosts := doc.Live(vault.KindHost)
	for _, match := range []func(*vault.Entry) bool{
		func(host *vault.Entry) bool { return host.Name == ref },
		func(host *vault.Entry) bool { return aliases[host.ID] == ref },
		func(host *vault.Entry) bool {
			return strings.EqualFold(host.Name, ref) || strings.EqualFold(aliases[host.ID], ref)
		},
	} {
		for _, host := range hosts {
			if match(host) {
				return host
			}
		}
	}
	addr := ref
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		addr = addr[i+1:]
	}
	var found *vault.Entry
	for _, host := range hosts {
		if strings.EqualFold(host.Hostname, addr) {
			if found != nil {
				return nil // ambiguous: the caller must use the name
			}
			found = host
		}
	}
	return found
}

// sudoAllowed reads the setting fresh, so turning it off takes effect at once.
func (d *Daemon) sudoAllowed() bool {
	if current, err := settings.Load(); err == nil {
		return current.SudoCommand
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
//
// ssh reads only the generated config (not ~/.ssh/config, which other
// programs can change), and the entry's address, port and user are given on
// the command line, where they win over any config block: the password goes
// to the host it belongs to, whatever patterns overlap.
func (d *Daemon) sudo(conn net.Conn, req ctlReq, files []*os.File, stdin io.Reader) (int, error) {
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
	store := d.store
	sock := d.agentSocketForSSH()
	cfgPath := d.cfg.SSHConfigPath
	ctlPath := CtlPath(d.cfg.Agent.Socket)
	d.mu.Unlock()
	if store == nil {
		return -1, errors.New("the daemon is locked; run: sshvault unlock")
	}
	aliases := sshconfig.Aliases(store.Doc)
	host := findSudoHost(store.Doc, req.Host, aliases)
	if host == nil {
		return -1, fmt.Errorf("no host %q (use a host name from: sshvault list hosts)", req.Host)
	}
	alias := aliases[host.ID]
	if alias == "" {
		return -1, fmt.Errorf("host %q has no address", host.Name)
	}
	if _, err := os.Stat(cfgPath); err != nil {
		return -1, fmt.Errorf("the generated ssh config is missing (%v); run: sshvault config", err)
	}
	sshBin, err := d.sshBinary()
	if err != nil {
		return -1, err
	}
	sudoPassword := host.SudoPassword
	loginPassword := ""
	if cred := store.Doc.Get(host.CredentialID); cred != nil && !cred.Deleted && cred.CredType == vault.CredPassword {
		loginPassword = cred.Password
	}
	if sudoPassword == "" {
		sudoPassword = loginPassword // sudo asks for the user's own password
	}

	// a host with a key logs in with it (IdentitiesOnly in the config); a
	// host with a password logs in with that alone, through askpass, so ssh
	// does not offer every agent key first ("Too many authentication failures")
	auth := []string{"-o", "BatchMode=yes"}
	if loginPassword != "" {
		auth = []string{"-o", "BatchMode=no", "-o", "PubkeyAuthentication=no",
			"-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "NumberOfPasswordPrompts=1"}
	}
	args := append([]string{"-F", cfgPath, "-T"}, auth...)
	args = append(args, "-o", "ClearAllForwardings=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "HostName="+host.Hostname)
	if host.Port > 0 && host.Port < 65536 {
		args = append(args, "-o", fmt.Sprintf("Port=%d", host.Port))
	}
	if user := sshconfig.EffectiveUser(store.Doc, host); user != "" {
		args = append(args, "-o", "User="+user)
	}
	ready := "sshvault-ready-" + randHex(16)
	args = append(args, alias, sudoRemoteCommand(ready, req.Args))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cancelWhenPeerExits(ctx, conn, cancel)

	cmd := exec.CommandContext(ctx, sshBin, args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	token := ""
	if loginPassword != "" {
		askpassBin := d.AskpassBinary
		if askpassBin == "" {
			if askpassBin, err = os.Executable(); err != nil {
				return -1, fmt.Errorf("finding the askpass helper: %v", err)
			}
		}
		token = d.addAskpass(loginPassword)
		defer d.dropAskpass(token)
		cmd.Env = append(cmd.Env, "SSH_ASKPASS="+askpassBin, "SSH_ASKPASS_REQUIRE=force",
			AskpassEnv+"="+token, askpassCtlEnv+"="+ctlPath)
	}
	stdout := newReadyWriter(files[0], ready)
	cmd.Stdout, cmd.Stderr = stdout, files[1]
	sshStdin, err := cmd.StdinPipe()
	if err != nil {
		return -1, err
	}
	if err := cmd.Start(); err != nil {
		return -1, fmt.Errorf("starting ssh: %v", err)
	}
	if token != "" {
		d.setAskpassPID(token, cmd.Process.Pid)
	}
	done := make(chan struct{})
	go func() {
		// the password line once the remote script runs, then the caller's
		// stdin; Wait closes the pipe when ssh exits, which ends this copy
		select {
		case <-stdout.ready:
			if _, err := io.WriteString(sshStdin, sudoPassword+"\n"); err == nil {
				io.Copy(sshStdin, stdin)
			}
		case <-done:
		}
		sshStdin.Close()
	}()
	err = cmd.Wait()
	close(done)
	stdout.Close()
	code := 0
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		if code = exitErr.ExitCode(); code < 0 {
			code = 255 // killed by a signal
		}
	case err != nil:
		return -1, err
	}
	log.Printf("sudo on %s: %s (exit %d)", alias, filepath.Base(req.Args[0]), code)
	return code, nil
}

func randHex(n int) string {
	random := make([]byte, n)
	if _, err := rand.Read(random); err != nil {
		panic(err)
	}
	return hex.EncodeToString(random)
}

// sshCandidates are the places ssh is looked for. A fixed list, not PATH:
// the daemon's environment can be changed by other programs of the user.
var sshCandidates = []string{"/usr/bin/ssh", "/run/current-system/sw/bin/ssh", "/usr/local/bin/ssh", "/bin/ssh"}

func (d *Daemon) sshBinary() (string, error) {
	if d.SSHBinary != "" {
		return d.SSHBinary, nil
	}
	for _, candidate := range sshCandidates {
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("ssh not found in %s", strings.Join(sshCandidates, ", "))
}

// cancelWhenPeerExits stops the remote command when the calling process goes
// away (Ctrl-C), even if its output is a terminal that never reports errors.
func cancelWhenPeerExits(ctx context.Context, conn net.Conn, cancel func()) {
	pid := peerPID(conn)
	if pid <= 0 {
		return
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if syscall.Kill(pid, 0) == syscall.ESRCH {
				cancel()
				return
			}
		}
	}
}

// readyWriter passes the remote output on, except the ready line, and closes
// ready once that line has been seen. Output before it (from shell startup
// files) is held until then, at most 64 KiB.
type readyWriter struct {
	mu    sync.Mutex
	out   io.Writer
	line  []byte // the ready line, newline included
	held  []byte // output seen before the ready line
	seen  bool
	ready chan struct{}
}

func newReadyWriter(out io.Writer, ready string) *readyWriter {
	return &readyWriter{out: out, line: []byte(ready + "\n"), ready: make(chan struct{})}
}

func (r *readyWriter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen {
		_, err := r.out.Write(p)
		return len(p), err
	}
	r.held = append(r.held, p...)
	if i := bytes.Index(r.held, r.line); i >= 0 {
		r.seen = true
		close(r.ready)
		rest := append(r.held[:i:i], r.held[i+len(r.line):]...)
		r.held = nil
		if len(rest) > 0 {
			if _, err := r.out.Write(rest); err != nil {
				return 0, err
			}
		}
		return len(p), nil
	}
	// keep only a possible partial ready line once more than 64 KiB is held
	if keep := len(r.line) - 1; len(r.held) > 64<<10+keep {
		flush := len(r.held) - keep
		if _, err := r.out.Write(r.held[:flush]); err != nil {
			return 0, err
		}
		r.held = append(r.held[:0], r.held[flush:]...)
	}
	return len(p), nil
}

// Close writes what was held back if the ready line never came.
func (r *readyWriter) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.held) > 0 {
		r.out.Write(r.held)
		r.held = nil
	}
	return nil
}

// Sudo asks the running daemon to run args as root on host, with this
// process's stdin, stdout and stderr. It returns the remote exit code.
func Sudo(agentSock, host string, args []string, stdin io.Reader, stdout, stderr *os.File) (int, error) {
	conn, err := net.DialTimeout("unix", CtlPath(agentSock), 2*time.Second)
	if err != nil {
		return -1, fmt.Errorf("daemon not running (%v)", err)
	}
	defer conn.Close()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, errors.New("control socket is not a unix socket")
	}
	request, err := json.Marshal(ctlReq{Cmd: "sudo", Host: host, Args: args})
	if err != nil {
		return -1, err
	}
	rights := syscall.UnixRights(int(stdout.Fd()), int(stderr.Fd()))
	// no newline after the JSON: everything that follows it is stdin
	if _, _, err := unixConn.WriteMsgUnix(request, rights, nil); err != nil {
		return -1, err
	}
	go func() {
		io.Copy(unixConn, stdin)
		unixConn.CloseWrite()
	}()
	var resp CtlResp
	if err := json.NewDecoder(unixConn).Decode(&resp); err != nil {
		return -1, fmt.Errorf("daemon: %v", err)
	}
	if !resp.OK {
		return -1, errors.New(resp.Error)
	}
	return resp.Exit, nil
}

// readCtlReq reads a control request plus any file descriptors sent with it.
// The returned reader yields what the client sent after the request.
func readCtlReq(conn net.Conn) (ctlReq, []*os.File, io.Reader, error) {
	var req ctlReq
	var files []*os.File
	var first []byte
	if unixConn, ok := conn.(*net.UnixConn); ok {
		buf := make([]byte, 64<<10)
		oob := make([]byte, syscall.CmsgSpace(4*4))
		n, oobn, _, _, err := unixConn.ReadMsgUnix(buf, oob)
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
	dec := json.NewDecoder(io.MultiReader(bytes.NewReader(first), conn))
	if err := dec.Decode(&req); err != nil {
		closeFiles(files)
		return req, nil, nil, err
	}
	return req, files, io.MultiReader(dec.Buffered(), conn), nil
}

func closeFiles(files []*os.File) {
	for _, file := range files {
		file.Close()
	}
}
