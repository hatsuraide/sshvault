// Package agent runs the sshvault ssh-agent daemon: it serves the keys of an
// unlocked vault on a unix socket and optionally pushes them into another
// agent. A small control socket lets `sshvault unlock|lock|status` talk to it.
package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hatsuraide/sshvault/internal/keyring"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/vault"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// CtlPath is the control socket belonging to an agent socket.
func CtlPath(agentSock string) string { return agentSock + ".ctl" }

type Daemon struct {
	cfg settings.Settings

	mu     sync.Mutex
	pass   string
	store  *vault.Store
	keys   agent.Agent // in-memory keyring of vault keys; nil when locked
	pushed map[string]ssh.PublicKey
	stamp  string // vault file mtime+size at last load

	// OnReload runs (unlocked) after every successful vault (re)load.
	OnReload func(*vault.Store)

	// SyncFunc, if set, runs periodically while unlocked (Termix sync). It may
	// modify and save the store and returns a short summary for the log.
	SyncFunc     func(*vault.Store) (summary string, err error)
	SyncInterval time.Duration
	syncNow      chan struct{}
	lastSync     time.Time
	lastSyncErr  string
}

func New(cfg settings.Settings) *Daemon {
	return &Daemon{cfg: cfg, pushed: map[string]ssh.PublicKey{}, syncNow: make(chan struct{}, 1)}
}

func (d *Daemon) Locked() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.store == nil }

func (d *Daemon) KeyCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.keys == nil {
		return 0
	}
	l, _ := d.keys.List()
	return len(l)
}

func fileStamp(p string) string {
	st, err := os.Stat(p)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d-%d", st.ModTime().UnixNano(), st.Size())
}

// Unlock opens the vault with passphrase and loads its keys.
func (d *Daemon) Unlock(pass string) error {
	st, err := vault.Open(d.cfg.VaultPath, pass)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.pass, d.store = pass, st
	d.mu.Unlock()
	return d.load()
}

// Lock forgets the passphrase and all keys (push mode: removes pushed keys).
func (d *Daemon) Lock() {
	d.mu.Lock()
	d.pass, d.store, d.keys, d.stamp = "", nil, nil, ""
	d.mu.Unlock()
	d.syncPush(nil)
}

// load (re)builds the key set from d.store.
func (d *Daemon) load() error {
	d.mu.Lock()
	st := d.store
	d.mu.Unlock()
	if st == nil {
		return errors.New("locked")
	}
	kr := agent.NewKeyring()
	var pubs []ssh.PublicKey
	for _, e := range st.Doc.Live(vault.KindCredential) {
		if e.CredType != vault.CredKey || e.PrivateKey == "" {
			continue
		}
		var raw any
		var err error
		if e.Passphrase != "" {
			raw, err = ssh.ParseRawPrivateKeyWithPassphrase([]byte(e.PrivateKey), []byte(e.Passphrase))
		} else {
			raw, err = ssh.ParseRawPrivateKey([]byte(e.PrivateKey))
		}
		if err != nil {
			log.Printf("skipping key %q: %v", e.Name, err)
			continue
		}
		if err := kr.Add(agent.AddedKey{PrivateKey: raw, Comment: e.Name}); err != nil {
			log.Printf("skipping key %q: %v", e.Name, err)
			continue
		}
	}
	l, _ := kr.List()
	for _, k := range l {
		pubs = append(pubs, k)
	}
	d.mu.Lock()
	d.keys = kr
	d.stamp = fileStamp(d.cfg.VaultPath)
	d.mu.Unlock()
	d.syncPush(pubs)
	if d.OnReload != nil {
		d.OnReload(st)
	}
	log.Printf("vault loaded: %d keys", len(l))
	return nil
}

// syncPush mirrors the loaded keys into the push-target agent (mode push|both).
func (d *Daemon) syncPush(want []ssh.PublicKey) {
	if d.cfg.Agent.Mode != "push" && d.cfg.Agent.Mode != "both" {
		return
	}
	if d.cfg.Agent.PushTarget == "" {
		return
	}
	conn, err := net.DialTimeout("unix", d.cfg.Agent.PushTarget, 3*time.Second)
	if err != nil {
		log.Printf("push: %v", err)
		return
	}
	defer conn.Close()
	cl := agent.NewClient(conn)

	d.mu.Lock()
	defer d.mu.Unlock()
	wantSet := map[string]bool{}
	for _, p := range want {
		wantSet[string(p.Marshal())] = true
	}
	for k, p := range d.pushed {
		if !wantSet[k] {
			_ = cl.Remove(p)
			delete(d.pushed, k)
		}
	}
	if d.keys == nil {
		return
	}
	// re-add from the vault store so the target gets private keys
	for _, e := range d.store.Doc.Live(vault.KindCredential) {
		if e.CredType != vault.CredKey || e.PrivateKey == "" {
			continue
		}
		var raw any
		var perr error
		if e.Passphrase != "" {
			raw, perr = ssh.ParseRawPrivateKeyWithPassphrase([]byte(e.PrivateKey), []byte(e.Passphrase))
		} else {
			raw, perr = ssh.ParseRawPrivateKey([]byte(e.PrivateKey))
		}
		if perr != nil {
			continue
		}
		if err := cl.Add(agent.AddedKey{PrivateKey: raw, Comment: e.Name}); err != nil {
			log.Printf("push %q: %v", e.Name, err)
			continue
		}
		if s, err := ssh.NewSignerFromKey(raw); err == nil {
			d.pushed[string(s.PublicKey().Marshal())] = s.PublicKey()
		}
	}
}

// proxy is the agent.Agent served to clients; it always reflects the current key set.
type proxy struct{ d *Daemon }

var errManaged = errors.New("keys are managed by sshvault (use `sshvault add-key`)")

func (p proxy) cur() agent.Agent {
	p.d.mu.Lock()
	defer p.d.mu.Unlock()
	return p.d.keys
}
func (p proxy) List() ([]*agent.Key, error) {
	if k := p.cur(); k != nil {
		return k.List()
	}
	return nil, nil
}
func (p proxy) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	if k := p.cur(); k != nil {
		return k.Sign(key, data)
	}
	return nil, errors.New("sshvault is locked")
}
func (p proxy) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if k := p.cur(); k != nil {
		if ea, ok := k.(agent.ExtendedAgent); ok {
			return ea.SignWithFlags(key, data, flags)
		}
		return k.Sign(key, data)
	}
	return nil, errors.New("sshvault is locked")
}
func (p proxy) Signers() ([]ssh.Signer, error) {
	if k := p.cur(); k != nil {
		return k.Signers()
	}
	return nil, nil
}
func (p proxy) Add(agent.AddedKey) error   { return errManaged }
func (p proxy) Remove(ssh.PublicKey) error { return errManaged }
func (p proxy) RemoveAll() error           { return errManaged }
func (p proxy) Lock([]byte) error          { return errManaged }
func (p proxy) Unlock([]byte) error        { return errManaged }
func (p proxy) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

func listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		c.Close()
		return nil, fmt.Errorf("socket %s is already served by another process", path)
	}
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o600)
}

// Run serves until the process is killed.
func (d *Daemon) Run() error {
	al, err := listen(d.cfg.Agent.Socket)
	if err != nil {
		return err
	}
	cl, err := listen(CtlPath(d.cfg.Agent.Socket))
	if err != nil {
		al.Close()
		return err
	}
	log.Printf("agent socket %s (mode %s)", d.cfg.Agent.Socket, d.cfg.Agent.Mode)

	d.tryAutoUnlock()
	go d.watch()
	if d.SyncFunc != nil {
		go d.syncLoop()
	}
	go d.serveCtl(cl)

	for {
		c, err := al.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			_ = agent.ServeAgent(proxy{d}, c)
		}()
	}
}

func (d *Daemon) tryAutoUnlock() {
	if !d.Locked() {
		return
	}
	pass := ""
	if v, ok := os.LookupEnv("SSHVAULT_PASSPHRASE"); ok {
		pass = v
	} else if d.cfg.KeyringUnlock {
		p, err := keyring.Get(d.cfg.VaultPath)
		if err != nil {
			return
		}
		pass = p
	} else {
		return
	}
	if _, err := os.Stat(d.cfg.VaultPath); err != nil {
		return
	}
	if err := d.Unlock(pass); err != nil {
		log.Printf("auto-unlock failed: %v", err)
	}
}

// watch reloads when the vault file changes (Nextcloud sync) and retries
// the keyring while locked (the keyring may come up after the daemon).
func (d *Daemon) watch() {
	for range time.Tick(2 * time.Second) {
		d.mu.Lock()
		locked, stamp, pass := d.store == nil, d.stamp, d.pass
		d.mu.Unlock()
		if locked {
			d.tryAutoUnlock()
			continue
		}
		if cur := fileStamp(d.cfg.VaultPath); cur != "" && cur != stamp {
			time.Sleep(300 * time.Millisecond) // let the writer finish
			if st, err := vault.Open(d.cfg.VaultPath, pass); err != nil {
				log.Printf("reload: %v", err)
			} else {
				d.mu.Lock()
				d.store = st
				d.mu.Unlock()
				_ = d.load()
			}
		}
	}
}

// syncLoop runs SyncFunc shortly after unlock and then every SyncInterval.
// Only state changes of the error text are logged, so a down server is quiet.
func (d *Daemon) syncLoop() {
	iv := d.SyncInterval
	if iv < 10*time.Second {
		iv = 10 * time.Second
	}
	for {
		for d.Locked() {
			time.Sleep(2 * time.Second)
		}
		d.runSync()
		select {
		case <-time.After(iv):
		case <-d.syncNow:
		}
	}
}

func (d *Daemon) runSync() {
	d.mu.Lock()
	st := d.store
	d.mu.Unlock()
	if st == nil {
		return
	}
	summary, err := d.SyncFunc(st)
	d.mu.Lock()
	prev := d.lastSyncErr
	d.lastSync = time.Now()
	d.lastSyncErr = ""
	if err != nil {
		d.lastSyncErr = err.Error()
	}
	if err == nil && d.store != nil && d.pass == st.Passphrase {
		d.store = st // adopt the merged, saved document
	}
	d.mu.Unlock()
	switch {
	case err != nil && err.Error() != prev:
		log.Printf("termix sync: %v", err)
	case err == nil && summary != "":
		log.Printf("termix sync: %s", summary)
		_ = d.load() // keys and ssh config may have changed
	}
}

type ctlReq struct {
	Cmd        string `json:"cmd"`
	Passphrase string `json:"passphrase,omitempty"`
}
type CtlResp struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Locked bool   `json:"locked"`
	Keys   int    `json:"keys"`
	Vault  string `json:"vault,omitempty"`

	LastSync string `json:"lastSync,omitempty"`
	SyncErr  string `json:"syncError,omitempty"`
}

func (d *Daemon) serveCtl(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			var req ctlReq
			if json.NewDecoder(c).Decode(&req) != nil {
				return
			}
			resp := CtlResp{OK: true}
			switch req.Cmd {
			case "unlock":
				if err := d.Unlock(req.Passphrase); err != nil {
					resp.OK, resp.Error = false, err.Error()
				}
			case "lock":
				d.Lock()
			case "reload":
				if d.Locked() {
					resp.OK, resp.Error = false, "locked"
				} else if err := d.load(); err != nil {
					resp.OK, resp.Error = false, err.Error()
				}
			case "sync":
				if d.SyncFunc == nil {
					resp.OK, resp.Error = false, "termix sync is not enabled"
				} else {
					select {
					case d.syncNow <- struct{}{}:
					default:
					}
				}
			case "status":
			default:
				resp.OK, resp.Error = false, "unknown command"
			}
			resp.Locked, resp.Keys, resp.Vault = d.Locked(), d.KeyCount(), d.cfg.VaultPath
			d.mu.Lock()
			if !d.lastSync.IsZero() {
				resp.LastSync = d.lastSync.Format(time.RFC3339)
			}
			resp.SyncErr = d.lastSyncErr
			d.mu.Unlock()
			_ = json.NewEncoder(c).Encode(resp)
		}()
	}
}

// Ctl sends one command to a running daemon.
func Ctl(agentSock, cmd, pass string) (*CtlResp, error) {
	c, err := net.DialTimeout("unix", CtlPath(agentSock), 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("daemon not running (%v)", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(c).Encode(ctlReq{Cmd: cmd, Passphrase: pass}); err != nil {
		return nil, err
	}
	var r CtlResp
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		return nil, err
	}
	if !r.OK {
		return &r, errors.New(r.Error)
	}
	return &r, nil
}

// Fingerprint is a short stable id for a public key (SHA256, base64).
func Fingerprint(k ssh.PublicKey) string {
	h := sha256.Sum256(k.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}
