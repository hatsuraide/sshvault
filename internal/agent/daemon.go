// Package agent runs the sshvault ssh-agent daemon: it serves the keys of an
// unlocked vault on a unix socket and optionally pushes them into another
// agent. A small control socket lets `sshvault unlock|lock|status` talk to it.
//
// Concurrency model: a *vault.Store published into the daemon is never mutated
// afterwards. Reloads and syncs build a new Store and swap the pointer under
// d.mu, so readers (agent requests, ssh config rendering) never race with writers.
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
	"syscall"
	"time"

	"github.com/hatsuraide/sshvault/internal/keyring"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/vault"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// CtlPath is the control socket belonging to an agent socket.
func CtlPath(agentSock string) string { return agentSock + ".ctl" }

// heldPath marks a lock the user asked for. It sits next to the socket (the
// runtime dir), so the lock survives daemon restarts (settings saved, updates)
// but not a reboot or a new login, where the keyring auto-unlock applies again.
func heldPath(agentSock string) string { return agentSock + ".locked" }

const pushTimeout = 10 * time.Second

// pushLifetime is the lifetime of keys pushed into another agent; they are
// pushed again every pushLifetime/2 while unlocked.
const pushLifetime = time.Hour

type Daemon struct {
	cfg settings.Settings

	mu         sync.Mutex
	passphrase string
	store      *vault.Store
	keys       agent.Agent              // in-memory keyring of vault keys; nil when locked
	pushed     map[string]ssh.PublicKey // keys in the push target, by marshaled public key
	stamp      string                   // vault file mtime+size observed BEFORE the store was opened
	// lastAutoAttempt is passphrase+stamp of the last failed auto-unlock
	// (avoids retry storms).
	lastAutoAttempt string
	held            bool // locked on request: no auto-unlock until an explicit Unlock

	listeners []net.Listener

	// OnReload runs (unlocked) after every successful vault (re)load.
	OnReload func(*vault.Store)

	// SyncFunc, if set, runs periodically while unlocked (Termix sync). It must
	// not modify the store it is given; it returns the new store to adopt (or
	// nil for no change) and a short summary for the log.
	SyncFunc     func(*vault.Store) (summary string, next *vault.Store, err error)
	SyncInterval time.Duration
	syncNow      chan struct{}
	lastSync     time.Time
	lastSyncErr  string

	SSHBinary string // ssh used by `sshvault sudo` (tests set a fake); default: see sshCandidates
	// AskpassBinary is started by ssh to read a login password (askpass.go);
	// default: this executable.
	AskpassBinary string
	askpass       map[string]*askpassGrant

	Version    string // reported in status
	updateNote string // last auto-update result, reported in status
	available  string // newer release found but not installed (autoUpdate off)
}

// SetUpdateNote records the outcome of the last update check for status.
func (d *Daemon) SetUpdateNote(note string) { d.mu.Lock(); d.updateNote = note; d.mu.Unlock() }

// SetUpdateAvailable records a newer release that was not installed.
func (d *Daemon) SetUpdateAvailable(version string) {
	d.mu.Lock()
	d.available = version
	d.mu.Unlock()
}

func (d *Daemon) UpdateAvailable() string { d.mu.Lock(); defer d.mu.Unlock(); return d.available }

func New(cfg settings.Settings) *Daemon {
	_, err := os.Lstat(heldPath(cfg.Agent.Socket))
	return &Daemon{cfg: cfg, pushed: map[string]ssh.PublicKey{}, syncNow: make(chan struct{}, 1), held: err == nil}
}

func (d *Daemon) Locked() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.store == nil }

func (d *Daemon) KeyCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.keys == nil {
		return 0
	}
	keys, _ := d.keys.List()
	return len(keys)
}

func fileStamp(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d-%d", info.ModTime().UnixNano(), info.Size())
}

// Unlock opens the vault with passphrase and loads its keys.
func (d *Daemon) Unlock(passphrase string) error { return d.unlock(passphrase, false) }

// unlock is Unlock; auto unlocks (keyring, environment) give way to a lock the
// user asked for, even one that arrives while the vault is being opened.
func (d *Daemon) unlock(passphrase string, auto bool) error {
	path := d.vaultPath()
	stamp := fileStamp(path) // before Open: a write during Open is noticed later
	store, err := vault.Open(path, passphrase)
	if err != nil {
		return err
	}
	d.mu.Lock()
	if auto && d.held {
		d.mu.Unlock()
		return nil
	}
	if d.cfg.VaultPath != path { // moved meanwhile
		d.mu.Unlock()
		return fmt.Errorf("the vault was moved; try again")
	}
	d.passphrase, d.store, d.stamp, d.held = passphrase, store, stamp, false
	d.mu.Unlock()
	os.Remove(heldPath(d.cfg.Agent.Socket))
	return d.load()
}

// vaultPath is the current vault file; Move can change it while running.
func (d *Daemon) vaultPath() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg.VaultPath
}

// Move switches the daemon to a vault file at another path (the caller has
// already written it there). While unlocked, the new file must open with the
// current passphrase; while locked, only the path changes.
func (d *Daemon) Move(path string) error {
	if path == "" {
		return fmt.Errorf("no path")
	}
	d.mu.Lock()
	passphrase, locked := d.passphrase, d.store == nil
	if locked {
		d.cfg.VaultPath, d.lastAutoAttempt = path, ""
		d.mu.Unlock()
		return nil
	}
	d.mu.Unlock()
	stamp := fileStamp(path)
	store, err := vault.Open(path, passphrase)
	if err != nil {
		return err
	}
	d.mu.Lock()
	if d.store == nil || d.passphrase != passphrase { // locked or re-unlocked meanwhile
		d.cfg.VaultPath, d.lastAutoAttempt = path, ""
		d.mu.Unlock()
		return nil
	}
	d.cfg.VaultPath, d.store, d.stamp = path, store, stamp
	d.mu.Unlock()
	return d.load()
}

// Lock forgets the passphrase and all keys and removes pushed keys. A push
// failure is reported, but the daemon is locked either way. It stays locked
// (no keyring auto-unlock) until Unlock is called or the daemon restarts.
func (d *Daemon) Lock() error {
	if err := os.WriteFile(heldPath(d.cfg.Agent.Socket), nil, 0o600); err != nil {
		log.Printf("lock will not survive a daemon restart: %v", err)
	}
	return d.forget(true)
}

// forget drops the passphrase and keys and removes pushed keys; held keeps
// auto-unlock off afterwards. Shutdown uses it without writing the marker, so
// a restart (settings saved, update) unlocks from the keyring as before.
func (d *Daemon) forget(held bool) error {
	d.mu.Lock()
	d.passphrase, d.store, d.keys, d.stamp, d.lastAutoAttempt, d.held = "", nil, nil, "", "", held
	d.mu.Unlock()
	return d.syncPush()
}

// parseKeys turns the vault's key credentials into agent keys, logging (never
// printing key material) the ones that cannot be used.
func parseKeys(doc *vault.Document) []agent.AddedKey {
	var out []agent.AddedKey
	for _, cred := range doc.Live(vault.KindCredential) {
		if cred.CredType != vault.CredKey || cred.PrivateKey == "" {
			continue
		}
		raw, err := vault.ParseRawKey([]byte(cred.PrivateKey), cred.Passphrase)
		if err != nil {
			log.Printf("skipping key %q: %v", cred.Name, err)
			continue
		}
		out = append(out, agent.AddedKey{PrivateKey: raw, Comment: cred.Name})
	}
	return out
}

// load (re)builds the key set from d.store.
func (d *Daemon) load() error {
	d.mu.Lock()
	store := d.store
	d.mu.Unlock()
	if store == nil {
		return errors.New("locked")
	}
	keys := agent.NewKeyring()
	for _, key := range parseKeys(store.Doc) {
		if err := keys.Add(key); err != nil {
			log.Printf("skipping key %q: %v", key.Comment, err)
		}
	}
	d.mu.Lock()
	if d.store != store { // replaced meanwhile (locked, or a newer reload): that one will load
		d.mu.Unlock()
		return nil
	}
	d.keys = keys
	d.mu.Unlock()
	if err := d.syncPush(); err != nil {
		log.Printf("push: %v", err)
	}
	if d.OnReload != nil {
		d.OnReload(store)
	}
	loaded, _ := keys.List()
	log.Printf("vault loaded: %d keys", len(loaded))
	return nil
}

// syncPush mirrors the loaded keys into the push-target agent (mode push|both).
// All network I/O happens outside d.mu and under a deadline, so an
// unresponsive target can never block the agent itself.
func (d *Daemon) syncPush() error {
	if (d.cfg.Agent.Mode != "push" && d.cfg.Agent.Mode != "both") || d.cfg.Agent.PushTarget == "" {
		return nil
	}
	d.mu.Lock()
	var toAdd []agent.AddedKey
	if d.store != nil && d.keys != nil {
		toAdd = parseKeys(d.store.Doc)
	}
	previouslyPushed := make(map[string]ssh.PublicKey, len(d.pushed))
	for k, v := range d.pushed {
		previouslyPushed[k] = v
	}
	d.mu.Unlock()

	wanted := map[string]ssh.PublicKey{}
	for _, key := range toAdd {
		if signer, err := ssh.NewSignerFromKey(key.PrivateKey); err == nil {
			wanted[string(signer.PublicKey().Marshal())] = signer.PublicKey()
		}
	}
	conn, err := net.DialTimeout("unix", d.cfg.Agent.PushTarget, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(pushTimeout))
	target := agent.NewClient(conn)

	var firstErr error
	for marshaled, pubKey := range previouslyPushed {
		if _, keep := wanted[marshaled]; keep {
			continue
		}
		if err := target.Remove(pubKey); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("remove pushed key: %w", err)
		} else if err == nil {
			d.mu.Lock()
			delete(d.pushed, marshaled)
			d.mu.Unlock()
		}
	}
	for _, key := range toAdd {
		signer, err := ssh.NewSignerFromKey(key.PrivateKey)
		if err != nil {
			continue
		}
		// pushed keys expire, so they do not outlive a daemon that is killed
		// without cleaning up; the watcher pushes them again before that
		key.LifetimeSecs = uint32(pushLifetime / time.Second)
		if err := target.Add(key); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("push %q: %w", key.Comment, err)
			}
			continue
		}
		d.mu.Lock()
		d.pushed[string(signer.PublicKey().Marshal())] = signer.PublicKey()
		d.mu.Unlock()
	}
	return firstErr
}

// proxy is the agent.Agent served to clients; it always reflects the current key set.
type proxy struct{ d *Daemon }

var errManaged = errors.New("keys are managed by sshvault (use `sshvault add-key`)")

func (p proxy) current() agent.Agent {
	p.d.mu.Lock()
	defer p.d.mu.Unlock()
	return p.d.keys
}
func (p proxy) List() ([]*agent.Key, error) {
	if keys := p.current(); keys != nil {
		return keys.List()
	}
	return nil, nil
}
func (p proxy) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	if keys := p.current(); keys != nil {
		return keys.Sign(key, data)
	}
	return nil, errors.New("sshvault is locked")
}
func (p proxy) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if keys := p.current(); keys != nil {
		if extended, ok := keys.(agent.ExtendedAgent); ok {
			return extended.SignWithFlags(key, data, flags)
		}
		return keys.Sign(key, data)
	}
	return nil, errors.New("sshvault is locked")
}
func (p proxy) Signers() ([]ssh.Signer, error) {
	if keys := p.current(); keys != nil {
		return keys.Signers()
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

// listen binds a unix socket. It removes a stale socket left by a dead
// process, but refuses to delete anything that is not a socket.
func listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// others must not be able to swap the socket: refuse a directory they can
	// write to, unless it is sticky (like /tmp: only the owner may replace it)
	if dirInfo, err := os.Stat(filepath.Dir(path)); err == nil {
		othersCanWrite := dirInfo.Mode().Perm()&0o022 != 0
		sticky := dirInfo.Mode()&os.ModeSticky != 0
		if othersCanWrite && !sticky {
			return nil, fmt.Errorf("%s is writable by other users: choose another agent.socket", filepath.Dir(path))
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket: refusing to remove it (check agent.socket in the settings)", path)
		}
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return nil, fmt.Errorf("socket %s is already served by another process", path)
		}
		os.Remove(path)
	}
	// the socket is created 0600 (no window in which others could connect)
	oldMask := syscall.Umask(0o177)
	listener, err := net.Listen("unix", path)
	syscall.Umask(oldMask)
	if err != nil {
		return nil, err
	}
	return listener, os.Chmod(path, 0o600)
}

// peerCred returns the credentials of the process on the other end of conn.
func peerCred(conn net.Conn) *syscall.Ucred {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return nil
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return nil
	}
	var cred *syscall.Ucred
	raw.Control(func(fd uintptr) {
		if ucred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			cred = ucred
		}
	})
	return cred
}

func peerPID(conn net.Conn) int {
	if cred := peerCred(conn); cred != nil {
		return int(cred.Pid)
	}
	return 0
}

// sameUser is true if conn comes from a process of the user the daemon runs
// as (or root). The socket modes already ensure this; this guards against a
// socket path in a directory others can reach.
func sameUser(conn net.Conn) bool {
	cred := peerCred(conn)
	return cred != nil && (int(cred.Uid) == os.Getuid() || cred.Uid == 0)
}

// Run serves until the process is killed or Shutdown is called.
func (d *Daemon) Run() error {
	agentListener, err := listen(d.cfg.Agent.Socket)
	if err != nil {
		return err
	}
	ctlListener, err := listen(CtlPath(d.cfg.Agent.Socket))
	if err != nil {
		agentListener.Close()
		return err
	}
	d.mu.Lock()
	d.listeners = []net.Listener{agentListener, ctlListener}
	d.mu.Unlock()
	log.Printf("agent socket %s (mode %s)", d.cfg.Agent.Socket, d.cfg.Agent.Mode)

	d.tryAutoUnlock()
	go d.watch()
	go d.serveCtl(ctlListener)
	if d.SyncFunc != nil {
		go d.syncLoop()
	}

	for {
		conn, err := agentListener.Accept()
		if err != nil {
			return nil // closed by Shutdown
		}
		go func() {
			defer conn.Close()
			if !sameUser(conn) {
				return
			}
			_ = agent.ServeAgent(proxy{d}, conn)
		}()
	}
}

// Shutdown locks the daemon (removing pushed keys), closes the listeners and
// removes the sockets. Call it from a signal handler.
func (d *Daemon) Shutdown() {
	if err := d.forget(true); err != nil {
		log.Printf("shutdown: %v", err)
	}
	d.mu.Lock()
	listeners := d.listeners
	d.mu.Unlock()
	for _, listener := range listeners {
		listener.Close()
	}
	os.Remove(d.cfg.Agent.Socket)
	os.Remove(CtlPath(d.cfg.Agent.Socket))
}

func (d *Daemon) tryAutoUnlock() {
	d.mu.Lock()
	skip := d.store != nil || d.held // unlocked, or locked on request
	d.mu.Unlock()
	if skip {
		return
	}
	path := d.vaultPath()
	stamp := fileStamp(path)
	if stamp == "" {
		return
	}
	var passphrase string
	if fromEnv, ok := os.LookupEnv("SSHVAULT_PASSPHRASE"); ok {
		passphrase = fromEnv
	} else if d.cfg.KeyringUnlock {
		fromKeyring, err := keyring.Get(path)
		if err != nil {
			return
		}
		passphrase = fromKeyring
	} else {
		return
	}
	attempt := passphrase + "|" + stamp
	d.mu.Lock()
	same := d.lastAutoAttempt == attempt
	d.mu.Unlock()
	if same {
		return // already failed with exactly this passphrase and file
	}
	if err := d.unlock(passphrase, true); err != nil {
		d.mu.Lock()
		d.lastAutoAttempt = attempt
		d.mu.Unlock()
		log.Printf("auto-unlock failed: %v", err)
	}
}

// watch reloads when the vault file changes (file sync, CLI edits) and
// retries the keyring while locked (the keyring may come up after the daemon).
func (d *Daemon) watch() {
	lastPush := time.Now()
	for range time.Tick(2 * time.Second) {
		d.mu.Lock()
		locked, stamp, passphrase, path := d.store == nil, d.stamp, d.passphrase, d.cfg.VaultPath
		d.mu.Unlock()
		if locked {
			d.tryAutoUnlock()
			continue
		}
		if time.Since(lastPush) > pushLifetime/2 {
			lastPush = time.Now()
			if err := d.syncPush(); err != nil {
				log.Printf("push: %v", err)
			}
		}
		if current := fileStamp(path); current == "" || current == stamp {
			continue
		}
		time.Sleep(300 * time.Millisecond) // let the writer finish
		newStamp := fileStamp(path)        // taken before Open: later writes are seen next tick
		store, err := vault.Open(path, passphrase)
		d.mu.Lock()
		if d.store == nil || d.passphrase != passphrase || d.cfg.VaultPath != path { // locked, re-unlocked or moved meanwhile
			d.mu.Unlock()
			continue
		}
		d.stamp = newStamp // also on failure: do not retry the same bad file every tick
		if err == nil {
			d.store = store
		}
		d.mu.Unlock()
		if err != nil {
			log.Printf("reload: %v", err)
			continue
		}
		_ = d.load()
	}
}

// syncLoop runs SyncFunc shortly after unlock and then every SyncInterval.
// Only changes of the error text are logged, so a down server is quiet.
func (d *Daemon) syncLoop() {
	interval := d.SyncInterval
	if interval < 10*time.Second {
		interval = 10 * time.Second
	}
	for {
		for d.Locked() {
			time.Sleep(2 * time.Second)
		}
		d.runSync()
		select {
		case <-time.After(interval):
		case <-d.syncNow:
		}
	}
}

func (d *Daemon) runSync() {
	d.mu.Lock()
	store := d.store
	d.mu.Unlock()
	if store == nil {
		return
	}
	summary, next, err := d.SyncFunc(store)
	d.mu.Lock()
	prev := d.lastSyncErr
	d.lastSync = time.Now()
	d.lastSyncErr = ""
	if err != nil {
		d.lastSyncErr = err.Error()
	}
	adopted := false
	if err == nil && next != nil && d.store == store { // nothing replaced it while we synced
		d.store = next
		adopted = true
	}
	d.mu.Unlock()
	switch {
	case err != nil && err.Error() != prev:
		log.Printf("termix sync: %v", err)
	case err == nil && summary != "":
		log.Printf("termix sync: %s", summary)
	}
	if adopted {
		_ = d.load() // keys and ssh config may have changed
	}
}

type ctlReq struct {
	Cmd        string `json:"cmd"`
	Passphrase string `json:"passphrase,omitempty"`
	Path       string `json:"path,omitempty"`

	Host   string   `json:"host,omitempty"`   // sudo
	Args   []string `json:"args,omitempty"`   // sudo
	Token  string   `json:"token,omitempty"`  // askpass
	Prompt string   `json:"prompt,omitempty"` // askpass
	Term   string   `json:"term,omitempty"`   // ssh: the caller's TERM
}
type CtlResp struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Locked bool   `json:"locked"`
	Keys   int    `json:"keys"`
	Vault  string `json:"vault,omitempty"`

	LastSync string `json:"lastSync,omitempty"`
	SyncErr  string `json:"syncError,omitempty"`
	Version  string `json:"version,omitempty"`
	Update   string `json:"update,omitempty"`
	// Available is a newer release the daemon found but did not install.
	Available string `json:"available,omitempty"`

	Exit   int    `json:"exit,omitempty"`   // sudo: the remote exit code
	Secret string `json:"secret,omitempty"` // askpass: the login password
	Ask    bool   `json:"ask,omitempty"`    // askpass: ask the user instead
	Plain  bool   `json:"plain,omitempty"`  // ssh: no password to enter, run plain ssh
}

func (d *Daemon) serveCtl(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go d.handleCtl(conn)
	}
}

// handleCtl answers one control request on conn and closes it.
func (d *Daemon) handleCtl(conn net.Conn) {
	defer conn.Close()
	if !sameUser(conn) {
		return
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	req, files, rest, err := readCtlReq(conn)
	if err != nil {
		return
	}
	defer closeFiles(files)
	resp := CtlResp{OK: true}
	switch req.Cmd {
	case "sudo":
		conn.SetDeadline(time.Time{}) // runs as long as the command does
		code, err := d.sudo(conn, req, files, rest)
		if err != nil {
			resp.OK, resp.Error = false, err.Error()
		}
		resp.Exit = code
	case "askpass":
		secret, ask, err := d.takeAskpass(req.Token, peerPID(conn), req.Prompt)
		if err != nil {
			resp.OK, resp.Error = false, err.Error()
		}
		resp.Secret, resp.Ask = secret, ask
	case "ssh":
		conn.SetDeadline(time.Time{}) // runs as long as the session does
		code, plain, err := d.ssh(conn, req, files, rest)
		if err != nil {
			resp.OK, resp.Error = false, err.Error()
		}
		resp.Exit, resp.Plain = code, plain
	case "unlock":
		if err := d.Unlock(req.Passphrase); err != nil {
			resp.OK, resp.Error = false, err.Error()
		}
	case "lock":
		if err := d.Lock(); err != nil {
			resp.OK, resp.Error = false, "locked, but keys may remain in the push target: "+err.Error()
		}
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
	case "move":
		if err := d.Move(req.Path); err != nil {
			resp.OK, resp.Error = false, err.Error()
		}
	case "status":
	default:
		resp.OK, resp.Error = false, "unknown command"
	}
	resp.Locked, resp.Keys, resp.Vault = d.Locked(), d.KeyCount(), d.vaultPath()
	d.mu.Lock()
	if !d.lastSync.IsZero() {
		resp.LastSync = d.lastSync.Format(time.RFC3339)
	}
	resp.SyncErr = d.lastSyncErr
	resp.Version, resp.Update, resp.Available = d.Version, d.updateNote, d.available
	d.mu.Unlock()
	_ = json.NewEncoder(conn).Encode(resp)
}

// Ctl sends one command to a running daemon.
func Ctl(agentSock, cmd, passphrase string) (*CtlResp, error) {
	return ctl(agentSock, ctlReq{Cmd: cmd, Passphrase: passphrase})
}

// CtlMove tells a running daemon that the vault now lives at path.
func CtlMove(agentSock, path string) (*CtlResp, error) {
	return ctl(agentSock, ctlReq{Cmd: "move", Path: path})
}

func ctl(agentSock string, req ctlReq) (*CtlResp, error) {
	conn, err := net.DialTimeout("unix", CtlPath(agentSock), 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("daemon not running (%v)", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var resp CtlResp
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}

// Fingerprint is a short stable id for a public key (SHA256, base64).
func Fingerprint(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
