package agent

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/vault"
	"golang.org/x/crypto/ssh/agent"
)

func init() { vault.WorkFactor = 10 }

func genKeyFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, name)).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return b
}

func mkVault(t *testing.T) (dir, path string, store *vault.Store) {
	t.Helper()
	dir = t.TempDir()
	path = filepath.Join(dir, "v.svlt")
	var err error
	if store, err = vault.Create(path, "pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Doc.UpsertKey("k", genKeyFile(t, dir, "k"), "", false); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	return
}

func cfgFor(dir, path, mode, target string) settings.Settings {
	return settings.Settings{VaultPath: path, Agent: settings.Agent{Mode: mode, PushTarget: target, Socket: filepath.Join(dir, "a.sock")}}
}

// An unresponsive push target must never block the agent itself.
func TestHungPushTargetDoesNotFreezeAgent(t *testing.T) {
	dir, path, _ := mkVault(t)
	target := filepath.Join(dir, "target.sock")
	l, err := net.Listen("unix", target)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			if _, err := l.Accept(); err != nil {
				return
			}
		}
	}()
	d := New(cfgFor(dir, path, "both", target))
	go d.Unlock("pw")
	time.Sleep(500 * time.Millisecond)
	done := make(chan struct{})
	go func() { proxy{d}.List(); d.Locked(); d.KeyCount(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("agent blocked by an unresponsive push target")
	}
}

// The sync function works on a copy; concurrent loads must not race with it.
func TestSyncAndReloadDoNotRace(t *testing.T) {
	dir, path, _ := mkVault(t)
	d := New(cfgFor(dir, path, "own", ""))
	d.OnReload = func(store *vault.Store) { _ = store.Doc.Live("") }
	d.SyncFunc = func(store *vault.Store) (string, *vault.Store, error) {
		work := &vault.Store{Path: store.Path, Passphrase: store.Passphrase, Doc: store.Doc.Clone()}
		for i := 0; i < 50; i++ {
			work.Doc.Put(&vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, Name: "h"})
			for _, entry := range work.Doc.Entries {
				entry.Name = uuid.NewString()
			}
		}
		return "changed", work, nil
	}
	if err := d.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); d.runSync() }()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = d.load()
		}
	}()
	wg.Wait()
}

func TestListenRefusesToDeleteRegularFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "precious")
	os.WriteFile(path, []byte("data"), 0o600)
	if l, err := listen(path); err == nil {
		l.Close()
		t.Fatal("listen must refuse a non-socket path")
	}
	if b, _ := os.ReadFile(path); string(b) != "data" {
		t.Fatal("regular file was removed")
	}
}

func startAgent(t *testing.T, sock string) agent.Agent {
	t.Helper()
	keys := agent.NewKeyring()
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(keys, c)
		}
	}()
	return keys
}

// Push mode loads keys into the other agent and Lock/Shutdown take them out again.
func TestPushModeCleansUp(t *testing.T) {
	dir, path, _ := mkVault(t)
	target := filepath.Join(dir, "t.sock")
	keys := startAgent(t, target)
	d := New(cfgFor(dir, path, "push", target))
	if err := d.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	if l, _ := keys.List(); len(l) != 1 {
		t.Fatalf("pushed %d keys, want 1", len(l))
	}
	if err := d.Lock(); err != nil {
		t.Fatal(err)
	}
	if l, _ := keys.List(); len(l) != 0 {
		t.Fatalf("%d keys left in the push target after lock", len(l))
	}
	if err := d.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	d.Shutdown()
	if l, _ := keys.List(); len(l) != 0 {
		t.Fatal("keys left in the push target after shutdown")
	}
}

// A vault edited by another process (CLI, file sync) is picked up, also when
// the edit happens right after the daemon last loaded.
func TestReloadsExternalEdits(t *testing.T) {
	dir, path, _ := mkVault(t)
	d := New(cfgFor(dir, path, "own", ""))
	if err := d.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	go d.watch()
	for i, name := range []string{"k2", "k3"} {
		store, err := vault.Open(path, "pw")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Doc.UpsertKey(name, genKeyFile(t, dir, name), "", false); err != nil {
			t.Fatal(err)
		}
		if err := store.Save(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(8 * time.Second)
		for d.KeyCount() != i+2 && time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
		}
		if d.KeyCount() != i+2 {
			t.Fatalf("after adding %s the agent serves %d keys, want %d", name, d.KeyCount(), i+2)
		}
	}
}

// A wrong passphrase in the keyring must not make the daemon re-run scrypt every tick.
func TestAutoUnlockBacksOff(t *testing.T) {
	dir, path, _ := mkVault(t)
	t.Setenv("SSHVAULT_PASSPHRASE", "wrong")
	d := New(cfgFor(dir, path, "own", ""))
	d.tryAutoUnlock()
	d.mu.Lock()
	first := d.lastAutoAttempt
	d.mu.Unlock()
	if first == "" {
		t.Fatal("failed attempt not remembered")
	}
	start := time.Now()
	for i := 0; i < 20; i++ {
		d.tryAutoUnlock()
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("repeated failed attempts are not skipped")
	}
}

// Moving the vault switches a running daemon over without a restart: it keeps
// serving the keys and watches the new file from then on.
func TestMoveSwitchesToNewFile(t *testing.T) {
	dir, path, store := mkVault(t)
	d := New(cfgFor(dir, path, "own", ""))
	if err := d.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	go d.watch()
	newPath := filepath.Join(dir, "moved", "v.svlt")
	moved := &vault.Store{Path: newPath, Passphrase: "pw", Doc: store.Doc.Clone()}
	if err := moved.Save(); err != nil {
		t.Fatal(err)
	}
	if err := d.Move(newPath); err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
	if d.vaultPath() != newPath || d.KeyCount() != 1 || d.Locked() {
		t.Fatalf("after move: path %s, %d keys, locked %v", d.vaultPath(), d.KeyCount(), d.Locked())
	}
	if _, err := moved.Doc.UpsertKey("k2", genKeyFile(t, dir, "k2"), "", false); err != nil {
		t.Fatal(err)
	}
	if err := moved.Save(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(8 * time.Second)
	for d.KeyCount() != 2 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if d.KeyCount() != 2 {
		t.Fatal("edits of the new file are not picked up")
	}
	// a file that does not open with the passphrase is refused, the old path stays
	bad := filepath.Join(dir, "bad.svlt")
	if _, err := vault.Create(bad, "other"); err != nil {
		t.Fatal(err)
	}
	if err := d.Move(bad); err == nil || d.vaultPath() != newPath {
		t.Fatal("move to a vault with another passphrase must fail")
	}
	// while locked only the path changes
	d.Lock()
	if err := d.Move(path); err != nil || d.vaultPath() != path {
		t.Fatal("locked move must just switch the path")
	}
}

// A key whose vault entry carries a passphrase it does not need (as Termix can
// hand back) is still served.
func TestStalePassphraseKeyIsServed(t *testing.T) {
	doc := vault.NewDocument()
	plain, _ := vault.GenerateKey("ed25519", "", "")
	entry, err := doc.UpsertKey("k", plain, "", false)
	if err != nil {
		t.Fatal(err)
	}
	entry.Passphrase = "stale-from-termix"
	doc.Put(entry)
	if keys := parseKeys(doc); len(keys) != 1 {
		t.Fatalf("got %d keys, want 1", len(keys))
	}
}

// A lock the user asked for holds: the keyring/environment auto-unlock must
// not undo it, only an explicit Unlock does.
func TestLockIsNotAutoUnlocked(t *testing.T) {
	dir, path, _ := mkVault(t)
	t.Setenv("SSHVAULT_PASSPHRASE", "pw")
	d := New(cfgFor(dir, path, "own", ""))
	d.tryAutoUnlock()
	if d.Locked() {
		t.Fatal("auto-unlock at start did not work")
	}
	d.Lock()
	d.tryAutoUnlock()
	if !d.Locked() {
		t.Fatal("auto-unlock undid a requested lock")
	}
	if err := d.Unlock("pw"); err != nil || d.Locked() {
		t.Fatalf("explicit unlock: %v", err)
	}
	d.Lock()
	if err := d.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	d.Lock()
	d.tryAutoUnlock()
	if !d.Locked() {
		t.Fatal("auto-unlock undid a lock after an unlock/lock cycle")
	}

	// the lock survives a daemon restart, an explicit unlock clears it
	d2 := New(cfgFor(dir, path, "own", ""))
	d2.tryAutoUnlock()
	if !d2.Locked() {
		t.Fatal("restarted daemon auto-unlocked a requested lock")
	}
	if err := d2.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	d3 := New(cfgFor(dir, path, "own", ""))
	d3.tryAutoUnlock()
	if d3.Locked() {
		t.Fatal("auto-unlock stays off after an explicit unlock")
	}
}

// Stopping the daemon must not leave the lock marker behind: the next start
// unlocks from the keyring as usual.
func TestShutdownDoesNotHoldTheLock(t *testing.T) {
	dir, path, _ := mkVault(t)
	t.Setenv("SSHVAULT_PASSPHRASE", "pw")
	cfg := cfgFor(dir, path, "own", "")
	d := New(cfg)
	d.tryAutoUnlock()
	d.Shutdown()
	if _, err := os.Lstat(heldPath(cfg.Agent.Socket)); err == nil {
		t.Fatal("shutdown wrote the lock marker")
	}
	d2 := New(cfg)
	d2.tryAutoUnlock()
	if d2.Locked() {
		t.Fatal("restart after shutdown stayed locked")
	}
}
