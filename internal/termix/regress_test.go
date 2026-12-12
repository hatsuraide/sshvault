package termix

// Regression tests from the adversarial review. Each asserts the CORRECT behaviour.
// failure demonstrates the bug.

import (
	"strings"
	"testing"
	"time"

	"github.com/hatsuraide/sshvault/internal/sshconfig"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// A pull that sees a keyPassword difference (public key identical) replaces
// the local private key with keyOf(rid), which is "" when no Termix host uses
// the credential (or when the reveal call fails transiently).
func TestReviewPullWipesLocalPrivateKey(t *testing.T) {
	doc := vault.NewDocument()
	key := genKey(t)
	cred, _ := doc.UpsertKey("deploy", []byte(key), "", false)
	remote := newFake()
	run(t, doc, remote, Options{}) // pushes credential, links it
	rid := cred.TermixID
	// Termix side: someone sets a key password field (or the server returns a
	// different keyPassword); remote becomes newer.
	time.Sleep(5 * time.Millisecond)
	remote.creds[rid]["keyPassword"] = "something"
	remote.creds[rid]["updatedAt"] = stamp()
	run(t, doc, remote, Options{})
	if cred.PrivateKey == "" {
		t.Fatalf("BUG: local private key wiped by pull (no host references credential, keyOf returned \"\")")
	}
}

// Deleting a credential that a host references produces a sync that never
// settles: every run reports "update local" and marks the vault changed.
func TestReviewDanglingCredentialPingPong(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	cred := doc.FindKind(vault.KindCredential, "deploy")
	doc.Delete(cred.ID) // `sshvault rm deploy`
	var last string
	for i := 0; i < 4; i++ {
		res := run(t, doc, remote, Options{})
		last = verbs(res)
		t.Logf("run %d: %s changed=%v", i, last, res.Changed)
	}
	if strings.Contains(last, "update local:web") {
		t.Fatalf("BUG: sync never converges after rm of referenced credential: %s", last)
	}
}

// A Termix server whose clock (or stored updatedAt) is ahead makes every local
// edit lose: "newest wins" overwrites the user's edit with the remote value.
func TestReviewFutureRemoteTimestampEatsLocalEdits(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	host := doc.FindKind(vault.KindHost, "web")
	for _, remoteHost := range remote.hosts {
		remoteHost["updatedAt"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	}
	host.Hostname = "10.9.9.9" // user edit after the last sync
	doc.Put(host)
	run(t, doc, remote, Options{})
	if host.Hostname != "10.9.9.9" {
		t.Fatalf("BUG: local edit silently reverted to %q (remote clock ahead)", host.Hostname)
	}
}

// A remote host that jumps through itself becomes "ProxyJump <self>" in the
// generated ssh config (ssh recurses spawning itself).
func TestReviewSelfJumpPulled(t *testing.T) {
	doc := vault.NewDocument()
	remote := newFake()
	remote.hosts[5] = Obj{"id": float64(5), "name": "loop", "ip": "10.0.0.1", "port": float64(22), "username": "u",
		"authType": "none", "updatedAt": stamp(), "jumpHosts": []any{map[string]any{"hostId": float64(5)}}}
	run(t, doc, remote, Options{Direction: "pull"})
	conf := sshconfig.Render(doc, func(*vault.Entry) string { return "x" }, sshconfig.Options{})
	if strings.Contains(conf, "ProxyJump loop") {
		t.Fatalf("BUG: self jump accepted from Termix:\n%s", conf)
	}
}

// First sync against an existing Termix account: an alias host with the same
// ip/port/user is linked to the remote host that has the other name, before
// the exact-name match gets a chance.
func TestReviewLinkPrefersIPOverExactName(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "x1", Kind: vault.KindHost, Name: "a-alias", Hostname: "10.0.0.5", User: "root"})
	doc.Put(&vault.Entry{ID: "x2", Kind: vault.KindHost, Name: "web", Hostname: "10.0.0.5", User: "root"})
	remote := newFake()
	remote.hosts[9] = Obj{"id": float64(9), "name": "web", "ip": "10.0.0.5", "port": float64(22), "username": "root",
		"authType": "none", "notes": "important remote-only notes", "updatedAt": "2020-01-01T00:00:00Z"}
	res := run(t, doc, remote, Options{})
	t.Logf("%s", verbs(res))
	if doc.Get("x2").TermixID != 9 {
		t.Fatalf("BUG: remote host 'web' linked to vault host %q, not to vault host 'web'; remote now named %q",
			map[bool]string{true: "a-alias"}[doc.Get("x1").TermixID == 9], remote.hosts[9].Str("name"))
	}
}

// First sync after `import ssh-config` into an account that already has the
// host in Termix: the freshly imported (newer, sparse) vault entry wins as a
// whole and blanks the remote folder/tags/notes. Same for credentials.
func TestReviewFirstLinkWipesRemoteMetadata(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "x2", Kind: vault.KindHost, Name: "web", Hostname: "10.0.0.5", User: "root"})
	remote := newFake()
	remote.hosts[9] = Obj{"id": float64(9), "name": "web", "ip": "10.0.0.5", "port": float64(22), "username": "root",
		"authType": "none", "folder": "prod", "tags": []any{"db"}, "notes": "runbook: ...", "updatedAt": "2026-01-01T00:00:00Z"}
	res := run(t, doc, remote, Options{})
	t.Logf("%s", verbs(res))
	if remote.hosts[9].Str("notes") == "" || remote.hosts[9].Str("folder") == "" {
		t.Fatalf("BUG: first sync wiped remote metadata: folder=%q notes=%q tags=%v", remote.hosts[9].Str("folder"), remote.hosts[9].Str("notes"), remote.hosts[9].Tags())
	}
}
