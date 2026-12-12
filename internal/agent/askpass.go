package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

// Password login for `sshvault sudo`. ssh only reads a login password from a
// terminal or from an SSH_ASKPASS program, so the daemon points SSH_ASKPASS at
// its own binary. That helper asks the daemon over the control socket with a
// one-time token; the daemon answers once, and only to a process whose parent
// is the ssh it started. The password is never in an argv or an environment.

// AskpassEnv carries the one-time token; when it is set, sshvault runs as the
// askpass helper.
const AskpassEnv = "SSHVAULT_ASKPASS"

// askpassCtlEnv is the control socket the helper asks.
const askpassCtlEnv = "SSHVAULT_ASKPASS_CTL"

type askpassGrant struct {
	password string
	sshPID   int  // the ssh process; set once it runs
	used     bool // the password was handed out
	// interactive: prompts the daemon does not answer (host key, second
	// factor, a retry after a wrong password) go to the user's terminal
	interactive bool
}

// askpassTTYEnv tells the helper it may ask the user on its terminal.
const askpassTTYEnv = "SSHVAULT_ASKPASS_TTY"

// addAskpass registers a login password for one ssh run and returns its token.
func (d *Daemon) addAskpass(password string, interactive bool) string {
	token := randHex(16)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.askpass == nil {
		d.askpass = map[string]*askpassGrant{}
	}
	d.askpass[token] = &askpassGrant{password: password, interactive: interactive}
	return token
}

func (d *Daemon) setAskpassPID(token string, pid int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if grant := d.askpass[token]; grant != nil {
		grant.sshPID = pid
	}
}

func (d *Daemon) dropAskpass(token string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.askpass, token)
}

// takeAskpass answers prompt for token, only to a child of its ssh: the
// password once, for a password prompt. Otherwise ask is true if the user may
// be asked on the terminal.
func (d *Daemon) takeAskpass(token string, peer int, prompt string) (password string, ask bool, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	grant := d.askpass[token]
	if token == "" || grant == nil {
		return "", false, errors.New("no password for this request")
	}
	if grant.sshPID == 0 || peer <= 0 || parentPID(peer) != grant.sshPID {
		return "", false, errors.New("askpass is only answered for the ssh started by sshvault")
	}
	if !grant.used && isPasswordPrompt(prompt) {
		grant.used = true
		return grant.password, false, nil
	}
	if grant.interactive {
		return "", true, nil
	}
	return "", false, errors.New("no password for this prompt")
}

// isPasswordPrompt matches ssh's "user@host's password: " and the usual
// keyboard-interactive "Password: ", not passphrases, codes or a new password.
func isPasswordPrompt(prompt string) bool {
	lower := strings.ToLower(prompt)
	return strings.Contains(lower, "password") && !strings.Contains(lower, "new password") &&
		!strings.Contains(lower, "passphrase")
}

// parentPID reads the parent of pid from /proc (0 if unknown).
func parentPID(pid int) int {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// "pid (comm) state ppid ...": comm may contain spaces and parentheses
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		return 0
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}

// AskpassHelper runs when ssh starts sshvault as SSH_ASKPASS with the prompt:
// it prints the login password the daemon holds for this run, or (sshvault
// ssh) asks the user on the terminal ssh passed on as stdin.
func AskpassHelper(prompt string) error {
	ctlPath := os.Getenv(askpassCtlEnv)
	if ctlPath == "" {
		return errors.New("askpass: no control socket")
	}
	conn, err := net.DialTimeout("unix", ctlPath, 2*time.Second)
	if err != nil {
		return fmt.Errorf("askpass: daemon not running (%v)", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(conn).Encode(ctlReq{Cmd: "askpass", Token: os.Getenv(AskpassEnv), Prompt: prompt}); err != nil {
		return err
	}
	var resp CtlResp
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return fmt.Errorf("askpass: %v", err)
	}
	if !resp.OK {
		return errors.New("askpass: " + resp.Error)
	}
	answer := resp.Secret
	if resp.Ask {
		if os.Getenv(askpassTTYEnv) == "" {
			return errors.New("askpass: no terminal to ask on")
		}
		if answer, err = askTerminal(prompt); err != nil {
			return err
		}
	}
	_, err = fmt.Println(answer)
	return err
}

// askTerminal asks the user on stdin, which ssh passes on from sshvault ssh.
// Questions (yes/no) are echoed, everything else is read hidden.
func askTerminal(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("askpass: no terminal to ask on")
	}
	fmt.Fprint(os.Stderr, prompt)
	if strings.Contains(prompt, "(yes/no") {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		return strings.TrimRight(line, "\r\n"), err
	}
	answer, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(answer), err
}
