package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hatsuraide/sshvault/internal/sshconfig"
	"github.com/hatsuraide/sshvault/internal/vault"
	"golang.org/x/term"
)

// `sshvault ssh <host> [command]` logs in to a host whose credential is a
// password without showing the password. Like `sshvault sudo`, the daemon
// starts ssh itself (with the address, port and user pinned and only the
// generated config) and enters the password through askpass. ssh runs on the
// caller's terminal, which the client passes as file descriptors; prompts the
// daemon does not answer (host key, second factor, a retry) are asked there.
// Hosts that need no stored password get Plain: the client runs ssh itself.

// passwordHost returns the host's login password if sshvault ssh should
// enter it for ref: the host's credential is a password, and ref names no
// other user than the host's.
func passwordHost(doc *vault.Document, host *vault.Entry, ref string) string {
	cred := doc.Get(host.CredentialID)
	if cred == nil || cred.Deleted || cred.CredType != vault.CredPassword || cred.Password == "" {
		return ""
	}
	if at := strings.LastIndex(ref, "@"); at >= 0 && ref[:at] != sshconfig.EffectiveUser(doc, host) {
		return "" // the password belongs to another account
	}
	return cred.Password
}

// pinnedArgs fix where ssh connects, so a password goes only to the host it
// belongs to: command-line options win over every config block.
func pinnedArgs(doc *vault.Document, host *vault.Entry) []string {
	args := []string{"-o", "HostName=" + host.Hostname}
	if host.Port > 0 && host.Port < 65536 {
		args = append(args, "-o", fmt.Sprintf("Port=%d", host.Port))
	}
	if user := sshconfig.EffectiveUser(doc, host); user != "" {
		args = append(args, "-o", "User="+user)
	}
	return args
}

// ssh runs one `sshvault ssh` request; files are the caller's stdin, stdout
// and stderr. Bytes the client sends on conn mean its window size changed.
func (d *Daemon) ssh(conn net.Conn, req ctlReq, files []*os.File, rest io.Reader) (code int, plain bool, err error) {
	if len(files) != 3 {
		return -1, false, errors.New("ssh needs the caller's stdin, stdout and stderr")
	}
	d.mu.Lock()
	store := d.store
	sock := d.agentSocketForSSH()
	cfgPath := d.cfg.SSHConfigPath
	ctlPath := CtlPath(d.cfg.Agent.Socket)
	d.mu.Unlock()
	if store == nil {
		return -1, true, nil // locked: plain ssh asks for the password
	}
	aliases := sshconfig.Aliases(store.Doc)
	host := findSudoHost(store.Doc, req.Host, aliases)
	if host == nil || aliases[host.ID] == "" {
		return -1, true, nil
	}
	password := passwordHost(store.Doc, host, req.Host)
	if password == "" {
		return -1, true, nil
	}
	alias := aliases[host.ID]
	if _, err := os.Stat(cfgPath); err != nil {
		return -1, false, fmt.Errorf("the generated ssh config is missing (%v); run: sshvault config", err)
	}
	sshBin, err := d.sshBinary()
	if err != nil {
		return -1, false, err
	}
	askpassBin := d.AskpassBinary
	if askpassBin == "" {
		if askpassBin, err = os.Executable(); err != nil {
			return -1, false, fmt.Errorf("finding the askpass helper: %v", err)
		}
	}

	args := []string{"-F", cfgPath, "-o", "BatchMode=no", "-o", "PubkeyAuthentication=no",
		"-o", "PreferredAuthentications=keyboard-interactive,password",
		"-o", "StrictHostKeyChecking=ask"}
	args = append(args, pinnedArgs(store.Doc, host)...)
	args = append(args, alias)
	args = append(args, req.Args...)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cancelWhenPeerExits(ctx, conn, cancel)

	token := d.addAskpass(password, true)
	defer d.dropAskpass(token)
	cmd := exec.CommandContext(ctx, sshBin, args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock,
		"SSH_ASKPASS="+askpassBin, "SSH_ASKPASS_REQUIRE=force",
		AskpassEnv+"="+token, askpassCtlEnv+"="+ctlPath, askpassTTYEnv+"=1")
	if req.Term != "" && !strings.ContainsAny(req.Term, "\x00\n") {
		cmd.Env = append(cmd.Env, "TERM="+req.Term)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = files[0], files[1], files[2]
	if err := cmd.Start(); err != nil {
		return -1, false, fmt.Errorf("starting ssh: %v", err)
	}
	d.setAskpassPID(token, cmd.Process.Pid)
	go func() { // window size changes
		buf := make([]byte, 64)
		for {
			if _, err := rest.Read(buf); err != nil {
				return
			}
			cmd.Process.Signal(syscall.SIGWINCH)
		}
	}()
	err = cmd.Wait()
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		if code = exitErr.ExitCode(); code < 0 {
			code = 255
		}
	case err != nil:
		return -1, false, err
	}
	log.Printf("ssh to %s with the stored password (exit %d)", alias, code)
	return code, false, nil
}

// SSH asks the daemon to run `sshvault ssh` on the caller's terminal. plain
// means the daemon enters no password for this host (or is not running):
// the caller should run ssh itself.
func SSH(agentSock, host string, args []string, stdin, stdout, stderr *os.File) (code int, plain bool, err error) {
	conn, err := net.DialTimeout("unix", CtlPath(agentSock), 2*time.Second)
	if err != nil {
		return -1, true, nil
	}
	defer conn.Close()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, true, nil
	}
	request, err := json.Marshal(ctlReq{Cmd: "ssh", Host: host, Args: args, Term: os.Getenv("TERM")})
	if err != nil {
		return -1, false, err
	}
	rights := syscall.UnixRights(int(stdin.Fd()), int(stdout.Fd()), int(stderr.Fd()))
	if _, _, err := unixConn.WriteMsgUnix(request, rights, nil); err != nil {
		return -1, false, err
	}
	// ssh changes the terminal mode; put it back if ssh is killed
	if state, err := term.GetState(int(stdin.Fd())); err == nil {
		defer term.Restore(int(stdin.Fd()), state)
	}
	// ssh runs in the daemon, outside this terminal's foreground group, so
	// window size changes are passed on; ^C before ssh takes the terminal
	// ends this process, which the daemon notices and stops ssh
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	defer signal.Stop(winch)
	go func() {
		for range winch {
			if _, err := unixConn.Write([]byte{1}); err != nil {
				return
			}
		}
	}()
	var resp CtlResp
	if err := json.NewDecoder(unixConn).Decode(&resp); err != nil {
		return -1, false, fmt.Errorf("daemon: %v", err)
	}
	if resp.Plain {
		if resp.Locked {
			fmt.Fprintln(stderr, "sshvault: the daemon is locked, so the password is not entered for you (sshvault unlock)")
		}
		return -1, true, nil
	}
	if !resp.OK {
		return -1, false, errors.New(resp.Error)
	}
	return resp.Exit, false, nil
}
