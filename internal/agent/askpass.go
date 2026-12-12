package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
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
	sshPID   int // the ssh process; set once it runs
	used     bool
}

// addAskpass registers a login password for one ssh run and returns its token.
func (d *Daemon) addAskpass(password string) string {
	token := randHex(16)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.askpass == nil {
		d.askpass = map[string]*askpassGrant{}
	}
	d.askpass[token] = &askpassGrant{password: password}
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

// takeAskpass hands out the password of token once, to a child of its ssh.
func (d *Daemon) takeAskpass(token string, peer int) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	grant := d.askpass[token]
	if token == "" || grant == nil || grant.used {
		return "", errors.New("no password for this request")
	}
	if grant.sshPID == 0 || peer <= 0 || parentPID(peer) != grant.sshPID {
		return "", errors.New("askpass is only answered for the ssh started by sshvault sudo")
	}
	grant.used = true
	return grant.password, nil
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

// AskpassHelper runs when ssh starts sshvault as SSH_ASKPASS: it prints the
// login password the daemon holds for this run.
func AskpassHelper() error {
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
	if err := json.NewEncoder(conn).Encode(ctlReq{Cmd: "askpass", Token: os.Getenv(AskpassEnv)}); err != nil {
		return err
	}
	var resp CtlResp
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return fmt.Errorf("askpass: %v", err)
	}
	if !resp.OK {
		return errors.New("askpass: " + resp.Error)
	}
	_, err = fmt.Println(resp.Secret)
	return err
}
