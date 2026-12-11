package termix

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/hatsuraide/sshvault/internal/vault"
)

type fake struct {
	creds, hosts map[int]Obj
	keys         map[int]string // credential id -> private key
	secrets      map[int]map[string]string
	next         int
}

func newFake() *fake {
	return &fake{creds: map[int]Obj{}, hosts: map[int]Obj{}, keys: map[int]string{}, secrets: map[int]map[string]string{}, next: 1}
}
func stamp() string { return time.Now().UTC().Format(time.RFC3339Nano) }
func (f *fake) ListCredentials() ([]Obj, error) {
	var o []Obj
	for _, c := range f.creds {
		o = append(o, c)
	}
	return o, nil
}
func (f *fake) GetCredential(id int) (Obj, error) { return f.creds[id], nil }
func (f *fake) CreateCredential(b map[string]any) (Obj, error) {
	id := f.next
	f.next++
	c := Obj{"id": float64(id), "updatedAt": stamp()}
	for k, v := range b {
		c[k] = v
	}
	if k, ok := b["key"].(string); ok {
		f.keys[id] = k
		pub, _ := vault.PublicFromPrivate([]byte(k), "")
		c["publicKey"] = pub
		delete(c, "key")
	}
	f.creds[id] = c
	return c, nil
}
func (f *fake) UpdateCredential(id int, b map[string]any) error {
	for k, v := range b {
		f.creds[id][k] = v
	}
	if k, ok := b["key"].(string); ok { // like Termix: the key is stored, only its public half is listed
		f.keys[id] = k
		pub, _ := vault.PublicFromPrivate([]byte(k), "")
		f.creds[id]["publicKey"] = pub
		delete(f.creds[id], "key")
	}
	f.creds[id]["updatedAt"] = stamp()
	return nil
}
func (f *fake) DeleteCredential(id int) error { delete(f.creds, id); return nil }
func (f *fake) ListHosts() ([]Obj, error) {
	var o []Obj
	for _, h := range f.hosts {
		o = append(o, h)
	}
	return o, nil
}
func (f *fake) CreateHost(b map[string]any) (Obj, error) {
	id := f.next
	f.next++
	h := Obj{"id": float64(id), "updatedAt": stamp(), "pin": true}
	for k, v := range b {
		h[k] = v
	}
	f.hosts[id] = h
	return h, nil
}
func (f *fake) UpdateHost(id int, h Obj) error { h["updatedAt"] = stamp(); f.hosts[id] = h; return nil }
func (f *fake) DeleteHost(id int) error        { delete(f.hosts, id); return nil }
func (f *fake) RevealHostSecret(id int, field string) (string, error) {
	h := f.hosts[id]
	if h.Str("authType") == "credential" && field == "key" {
		if k := f.keys[h.Int("credentialId")]; k != "" {
			return k, nil
		}
	}
	if v := f.secrets[id][field]; v != "" {
		return v, nil
	}
	return "", errors.New("none")
}

func genKey(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", dir+"/k").CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
	b, _ := exec.Command("cat", dir+"/k").Output()
	return string(b)
}

func run(t *testing.T, d *vault.Document, f *fake, o Options) *Result {
	t.Helper()
	r, err := Sync(d, f, o)
	if err != nil || len(r.Errors) > 0 {
		t.Fatalf("sync: %v %v", err, r.Errors)
	}
	time.Sleep(3 * time.Millisecond)
	return r
}

func verbs(r *Result) string {
	var s []string
	for _, a := range r.Actions {
		s = append(s, a.Verb+":"+a.Name)
	}
	return strings.Join(s, ",")
}

func setup(t *testing.T) (*vault.Document, *fake) {
	d := vault.NewDocument()
	key := genKey(t)
	c, _ := d.UpsertKey("deploy", []byte(key), "", false)
	c.Username = "root"
	d.Put(&vault.Entry{ID: "h1", Kind: vault.KindHost, Name: "web", Hostname: "10.0.0.5", Port: 2222, CredentialID: c.ID, Folder: "prod", Tags: []string{"b", "a"}})
	d.Put(&vault.Entry{ID: "h0", Kind: vault.KindHost, Name: "pat", Patterns: []string{"*.lan"}}) // never pushed
	return d, newFake()
}

func TestPushIdempotentAndDryRun(t *testing.T) {
	d, f := setup(t)
	dr := run(t, d, f, Options{DryRun: true})
	if len(f.creds)+len(f.hosts) != 0 || d.FindKind(vault.KindHost, "web").TermixID != 0 || len(dr.Actions) != 2 {
		t.Fatalf("dry run must not change anything: %s", verbs(dr))
	}
	r := run(t, d, f, Options{})
	if len(f.creds) != 1 || len(f.hosts) != 1 {
		t.Fatalf("push: %s", verbs(r))
	}
	web := d.FindKind(vault.KindHost, "web")
	h := f.hosts[web.TermixID]
	if h.Str("authType") != "credential" || h.Str("username") != "root" || h.Int("port") != 2222 || h.Int("credentialId") != d.FindKind(vault.KindCredential, "deploy").TermixID {
		t.Fatalf("remote host: %+v", h)
	}
	if r2 := run(t, d, f, Options{}); len(r2.Actions) != 0 {
		t.Fatalf("second sync must be a no-op, got %s", verbs(r2))
	}
}

func TestNewestWinsBothWays(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{})
	web := d.FindKind(vault.KindHost, "web")
	// remote edit (newer) -> local
	f.hosts[web.TermixID]["folder"], f.hosts[web.TermixID]["updatedAt"] = "staging", stamp()
	time.Sleep(3 * time.Millisecond)
	run(t, d, f, Options{})
	if web.Folder != "staging" {
		t.Fatalf("pull: %q", web.Folder)
	}
	if r := run(t, d, f, Options{}); len(r.Actions) != 0 {
		t.Fatalf("ping-pong: %s", verbs(r))
	}
	// local edit (newer) -> remote, and the remote's unrelated fields survive
	f.hosts[web.TermixID]["pin"] = true
	web.Notes = "hello"
	d.Put(web)
	run(t, d, f, Options{})
	if h := f.hosts[web.TermixID]; h.Str("notes") != "hello" || h["pin"] != true {
		t.Fatalf("push: %+v", h)
	}
}

func TestPruneAndTombstones(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{})
	web := d.FindKind(vault.KindHost, "web")
	rid := web.TermixID
	d.Delete(web.ID)
	r := run(t, d, f, Options{})
	if f.hosts[rid] == nil || !strings.Contains(verbs(r), "keep remote") {
		t.Fatalf("must not delete without --prune: %s", verbs(r))
	}
	if len(d.Live(vault.KindHost)) != 1 { // only pattern host live; remote must not be re-pulled
		t.Fatalf("tombstoned host was resurrected: %d", len(d.Live(vault.KindHost)))
	}
	run(t, d, f, Options{Prune: true})
	if f.hosts[rid] != nil {
		t.Fatal("--prune should delete remote")
	}
}

func TestPullCreatesHostsCredentialsAndKeys(t *testing.T) {
	d := vault.NewDocument()
	f := newFake()
	key := genKey(t)
	pub, _ := vault.PublicFromPrivate([]byte(key), "")
	c, _ := f.CreateCredential(map[string]any{"name": "k1", "authType": "key", "username": "u", "key": key, "tags": []any{}})
	f.CreateHost(map[string]any{"name": "srv", "ip": "1.2.3.4", "port": 22, "username": "u", "authType": "credential", "credentialId": c.ID(), "tags": []any{"t"}})
	h2, _ := f.CreateHost(map[string]any{"name": "inline", "ip": "1.2.3.5", "port": 22, "username": "root", "authType": "password"})
	f.secrets[h2.ID()] = map[string]string{"password": "pw"}
	run(t, d, f, Options{})
	k := d.FindKind(vault.KindCredential, "k1")
	if k == nil || k.PrivateKey != key || !vault.SamePublic(k.PublicKey, pub) || k.TermixID != c.ID() {
		t.Fatalf("credential/key not pulled: %+v", k)
	}
	srv := d.FindKind(vault.KindHost, "srv")
	if srv == nil || srv.CredentialID != k.ID || srv.Hostname != "1.2.3.4" || srv.Port != 0 {
		t.Fatalf("host: %+v", srv)
	}
	in := d.FindKind(vault.KindHost, "inline")
	ic := d.Get(in.CredentialID)
	if ic == nil || ic.Password != "pw" || !ic.NoSync {
		t.Fatalf("inline auth: %+v", ic)
	}
	if r := run(t, d, f, Options{}); len(r.Actions) != 0 {
		t.Fatalf("not idempotent: %s", verbs(r))
	}
	if len(f.creds) != 1 {
		t.Fatal("inline credential must not be pushed")
	}
}

func TestJumpHostAndDirection(t *testing.T) {
	d, f := setup(t)
	d.Put(&vault.Entry{ID: "j", Kind: vault.KindHost, Name: "bastion", Hostname: "b.example.com", User: "jump"})
	web := d.FindKind(vault.KindHost, "web")
	web.JumpHost = "j"
	d.Put(web)
	run(t, d, f, Options{Direction: "pull"})
	if len(f.hosts) != 0 {
		t.Fatal("pull-only must not push")
	}
	run(t, d, f, Options{Direction: "push"})
	jid := d.Get("j").TermixID
	if f.hosts[web.TermixID].JumpHostID() != jid || jid == 0 {
		t.Fatalf("jump host not pushed: %+v", f.hosts[web.TermixID]["jumpHosts"])
	}
	if r := run(t, d, f, Options{}); len(r.Actions) != 0 {
		t.Fatalf("not idempotent: %s", verbs(r))
	}
}

func TestMarkOwned(t *testing.T) {
	h := Obj{"defaultOverrides": map[string]any{"core": []any{"sshPort"}, "docker": []any{}}}
	h.MarkOwned("auth", "username", "jumpHosts", "auth")
	core := h["defaultOverrides"].(map[string]any)["core"].([]any)
	if len(core) != 4 || core[0] != "sshPort" {
		t.Fatalf("core = %v", core)
	}
	// hosts without the field are left untouched (the server infers ownership)
	g := Obj{"name": "x"}
	g.MarkOwned("auth")
	if _, ok := g["defaultOverrides"]; ok {
		t.Fatal("must not invent defaultOverrides")
	}
}

func TestUnrelatedRemoteEditKeepsLocalEdit(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{})
	web := d.FindKind(vault.KindHost, "web")
	rh := f.hosts[web.TermixID]
	rh["pin"], rh["updatedAt"] = true, time.Now().Add(time.Hour).UTC().Format(time.RFC3339) // not a synced field
	web.Hostname = "10.9.9.9"
	d.Put(web)
	run(t, d, f, Options{})
	if f.hosts[web.TermixID].Str("ip") != "10.9.9.9" || web.Hostname != "10.9.9.9" {
		t.Fatalf("local edit lost: local %q remote %q", web.Hostname, f.hosts[web.TermixID].Str("ip"))
	}
	if f.hosts[web.TermixID]["pin"] != true {
		t.Fatal("Termix-only field was reset")
	}
}

func TestConflictNewestWins(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{})
	web := d.FindKind(vault.KindHost, "web")
	rh := f.hosts[web.TermixID]
	web.Folder = "local-folder"
	d.Put(web)
	time.Sleep(3 * time.Millisecond)
	rh["folder"], rh["updatedAt"] = "remote-folder", stamp() // remote edited later
	run(t, d, f, Options{})
	if web.Folder != "remote-folder" {
		t.Fatalf("newer remote edit must win a true conflict, got %q", web.Folder)
	}
}

func TestHostileRemoteHostsAreRefused(t *testing.T) {
	d := vault.NewDocument()
	f := newFake()
	f.CreateHost(map[string]any{"name": "evil", "ip": "10.0.0.1\nProxyCommand id", "port": 22, "username": "u", "authType": "none"})
	f.CreateHost(map[string]any{"name": "evil2", "ip": "ok.example.com", "port": 22, "username": "root\nLocalCommand id", "authType": "none"})
	f.CreateHost(map[string]any{"name": "dash", "ip": "-oProxyCommand=id", "port": 22, "username": "u", "authType": "none"})
	f.CreateHost(map[string]any{"name": "fine", "ip": "good.example.com", "port": 22, "username": "u", "authType": "none"})
	r := run(t, d, f, Options{})
	if len(d.Live(vault.KindHost)) != 1 || d.FindKind(vault.KindHost, "fine") == nil {
		t.Fatalf("only the safe host may be imported: %s", verbs(r))
	}
}

func TestInvalidRemotePublicKeyIsIgnored(t *testing.T) {
	d := vault.NewDocument()
	f := newFake()
	f.creds[1] = Obj{"id": float64(1), "name": "k", "authType": "key", "publicKey": "ARBITRARY\nCONTENT", "updatedAt": stamp()}
	run(t, d, f, Options{})
	if c := d.FindKind(vault.KindCredential, "k"); c == nil || c.PublicKey != "" && strings.Contains(c.PublicKey, "ARBITRARY") {
		t.Fatalf("garbage public key stored: %+v", c)
	}
}

func sudoSetup(t *testing.T) (*vault.Document, *fake, *vault.Entry) {
	t.Helper()
	d := vault.NewDocument()
	f := newFake()
	c := &vault.Entry{ID: "c1", Kind: vault.KindCredential, Name: "pw", CredType: vault.CredPassword, Password: "login", Username: "u"}
	h := &vault.Entry{ID: "h1", Kind: vault.KindHost, Name: "web", Hostname: "web.example.com", CredentialID: "c1"}
	d.Put(c)
	d.Put(h)
	run(t, d, f, Options{})
	return d, f, h
}

func TestSudoPasswordPushesToHostsAndSettles(t *testing.T) {
	d, f, h := sudoSetup(t)
	h.SudoPassword = "s3cret"
	d.Put(h)
	r := run(t, d, f, Options{DryRun: true})
	if strings.Contains(fmt.Sprint(r.Actions), "s3cret") || f.hosts[h.TermixID]["sudoPassword"] != nil {
		t.Fatal("dry run must not push or print the password")
	}
	run(t, d, f, Options{})
	if f.hosts[h.TermixID]["sudoPassword"] != "s3cret" {
		t.Fatalf("sudo password not pushed: %v", f.hosts[h.TermixID])
	}
	f.hosts[h.TermixID]["hasSudoPassword"] = true // what Termix reports afterwards
	f.secrets[h.TermixID] = map[string]string{"sudoPassword": "s3cret"}
	if r := run(t, d, f, Options{}); len(r.Actions) != 0 {
		t.Fatalf("not settled: %s", verbs(r))
	}
}

func TestSudoPasswordPullsFromTermixAndFollowsChanges(t *testing.T) {
	d, f, h := sudoSetup(t)
	rh := f.hosts[h.TermixID]
	rh["hasSudoPassword"] = true
	f.secrets[h.TermixID] = map[string]string{"sudoPassword": "from-termix"}
	run(t, d, f, Options{})
	if h.SudoPassword != "from-termix" {
		t.Fatalf("not pulled: %q", h.SudoPassword)
	}
	f.secrets[h.TermixID]["sudoPassword"] = "rotated" // changed on Termix later
	run(t, d, f, Options{})
	if h.SudoPassword != "rotated" {
		t.Fatalf("remote change not pulled: %q", h.SudoPassword)
	}
	h.SudoPassword = "" // clearing locally must not wipe Termix
	d.Put(h)
	run(t, d, f, Options{})
	if f.secrets[h.TermixID]["sudoPassword"] != "rotated" || rh["sudoPassword"] != nil {
		t.Fatal("an empty local value must never clear the remote one")
	}
}

// Changing a credential's type locally pushes the new type with its secret,
// keeps the Termix link and settles.
func TestCredentialTypeChangePushes(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{})
	c := d.FindKind(vault.KindCredential, "deploy")
	rid := c.TermixID

	c.SetType(vault.CredPassword)
	c.Password = "s3cret"
	d.Put(c)
	run(t, d, f, Options{})
	if rc := f.creds[rid]; c.TermixID != rid || rc.Str("authType") != "password" || rc.Str("password") != "s3cret" {
		t.Fatalf("key -> password not pushed: %+v", rc)
	}
	if r := run(t, d, f, Options{}); len(r.Actions) != 0 {
		t.Fatalf("not settled after key -> password: %s", verbs(r))
	}

	key := genKey(t)
	if _, err := d.UpsertKey("deploy", []byte(key), "", false); err == nil {
		t.Fatal("turning a password into a key must need force")
	}
	if _, err := d.UpsertKey("deploy", []byte(key), "", true); err != nil {
		t.Fatal(err)
	}
	c = d.FindKind(vault.KindCredential, "deploy")
	if c.Password != "" || c.TermixID != rid {
		t.Fatalf("password -> key: %+v", c)
	}
	run(t, d, f, Options{})
	if rc := f.creds[rid]; rc.Str("authType") != "key" || !vault.SamePublic(rc.Str("publicKey"), c.PublicKey) || f.keys[rid] != key {
		t.Fatalf("password -> key not pushed: %+v", rc)
	}
	if r := run(t, d, f, Options{}); len(r.Actions) != 0 {
		t.Fatalf("not settled after password -> key: %s", verbs(r))
	}
}

// A type change made on Termix is pulled; the old type's secret is dropped
// once the new one has arrived.
func TestCredentialTypeChangePulls(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{})
	c := d.FindKind(vault.KindCredential, "deploy")
	rid := c.TermixID
	f.creds[rid]["authType"], f.creds[rid]["password"], f.creds[rid]["updatedAt"] = "password", "from-termix", stamp()
	time.Sleep(3 * time.Millisecond)
	run(t, d, f, Options{})
	if c.CredType != vault.CredPassword || c.Password != "from-termix" || c.PrivateKey != "" {
		t.Fatalf("key -> password pull: %+v", c)
	}
	if r := run(t, d, f, Options{}); len(r.Actions) != 0 {
		t.Fatalf("not settled: %s", verbs(r))
	}
	key := genKey(t)
	pub, _ := vault.PublicFromPrivate([]byte(key), "")
	f.keys[rid] = key
	f.creds[rid]["authType"], f.creds[rid]["publicKey"], f.creds[rid]["updatedAt"] = "key", pub, stamp()
	time.Sleep(3 * time.Millisecond)
	run(t, d, f, Options{})
	if c.CredType != vault.CredKey || c.PrivateKey != key || c.Password != "" {
		t.Fatalf("password -> key pull: %+v", c)
	}
	if r := run(t, d, f, Options{}); len(r.Actions) != 0 {
		t.Fatalf("not settled: %s", verbs(r))
	}
}

const acctA, acctB = "https://a.example|me", "https://b.example|me"

// Deletions only travel when Prune (the syncDeletions setting) is on.
func TestDeletionsFollowSetting(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{Account: acctA})
	web := d.FindKind(vault.KindHost, "web")
	rid := web.TermixID
	d.Delete(web.ID)
	r := run(t, d, f, Options{Account: acctA})
	if f.hosts[rid] == nil || !strings.Contains(verbs(r), "keep remote:web") {
		t.Fatalf("setting off: the remote host must stay: %s", verbs(r))
	}
	run(t, d, f, Options{Account: acctA, Prune: true})
	if f.hosts[rid] != nil {
		t.Fatal("setting on: the local delete must reach Termix")
	}
	// deleted on Termix -> deleted locally
	c := d.FindKind(vault.KindCredential, "deploy")
	delete(f.creds, c.TermixID)
	run(t, d, f, Options{Account: acctA, Prune: true})
	if d.FindKind(vault.KindCredential, "deploy") != nil {
		t.Fatal("a credential deleted on Termix must be deleted locally")
	}
}

// Links belong to an account: pointing the vault at another server never
// updates or deletes objects there through old ids.
func TestLinksAreBoundToAccount(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{Account: acctA})
	for _, e := range d.Entries {
		if e.TermixID != 0 && e.TermixAccount != acctA {
			t.Fatalf("link without account: %+v", e)
		}
	}
	web := d.FindKind(vault.KindHost, "web")
	d.Delete(web.ID) // a tombstone with an id from server A

	// server B happens to use the same ids for unrelated things
	b := newFake()
	for id := range f.creds {
		b.creds[id] = Obj{"id": float64(id), "name": "unrelated-cred", "authType": "password", "updatedAt": stamp()}
	}
	for id := range f.hosts {
		b.hosts[id] = Obj{"id": float64(id), "name": "unrelated-host", "ip": "192.0.2.1", "port": float64(22), "updatedAt": stamp()}
	}
	b.next = 100
	run(t, d, b, Options{Account: acctB, Prune: true})
	for id, h := range b.hosts {
		if id < 100 && h.Str("name") != "unrelated-host" {
			t.Fatalf("an unrelated host on B was changed through an old id: %+v", h)
		}
	}
	for id := range f.hosts {
		if b.hosts[id] == nil {
			t.Fatalf("host %d on B was deleted through a tombstone from A", id)
		}
	}
	for id, c := range b.creds {
		if id < 100 && c.Str("name") != "unrelated-cred" {
			t.Fatalf("an unrelated credential on B was changed: %+v", c)
		}
	}
	if dep := d.FindKind(vault.KindCredential, "deploy"); dep.TermixAccount != acctB || dep.TermixID < 100 {
		t.Fatalf("the credential must be created on B and linked there: %+v", dep)
	}
}

// Links from before accounts were recorded adopt the account being synced.
func TestLegacyLinksAdoptAccount(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{})
	for _, e := range d.Entries {
		e.TermixAccount = ""
	}
	if r := run(t, d, f, Options{Account: acctA}); len(r.Actions) != 0 {
		t.Fatalf("adopting must not change anything on Termix: %s", verbs(r))
	}
	if c := d.FindKind(vault.KindCredential, "deploy"); c.TermixAccount != acctA || c.TermixID == 0 {
		t.Fatalf("not adopted: %+v", c)
	}
}

// If Termix suddenly lacks most linked entries (wiped database, wrong
// server), nothing is deleted locally unless forced.
func TestMassDeletionGuard(t *testing.T) {
	d, f := setup(t)
	c := d.FindKind(vault.KindCredential, "deploy")
	for i := 0; i < 5; i++ {
		d.Put(&vault.Entry{ID: fmt.Sprintf("x%d", i), Kind: vault.KindHost, Name: fmt.Sprintf("h%d", i), Hostname: fmt.Sprintf("10.1.0.%d", i), CredentialID: c.ID})
	}
	run(t, d, f, Options{Account: acctA})
	f.hosts = map[int]Obj{} // Termix lost all hosts
	r := run(t, d, f, Options{Account: acctA, Prune: true})
	if len(d.Live(vault.KindHost)) != 7 || !strings.Contains(fmt.Sprint(r.Actions), "missing on Termix") {
		t.Fatalf("mass deletion applied: %d hosts left, %s", len(d.Live(vault.KindHost)), verbs(r))
	}
	run(t, d, f, Options{Account: acctA, Prune: true, Force: true})
	if n := len(d.Live(vault.KindHost)); n != 1 { // only the pattern-only host, never linked
		t.Fatalf("forced: %d hosts left", n)
	}
}

// Notes like "keep remote" are reported but are not changes.
func TestInfoActionsAreNotChanges(t *testing.T) {
	d, f := setup(t)
	run(t, d, f, Options{Account: acctA})
	d.Delete(d.FindKind(vault.KindHost, "web").ID)
	r := run(t, d, f, Options{Account: acctA}) // deletion sync off: only "keep remote"
	if len(r.Actions) != 1 || r.Changes() != 0 || !r.Actions[0].Info() {
		t.Fatalf("actions %s, changes %d", verbs(r), r.Changes())
	}
	if r2 := run(t, d, f, Options{Account: acctA, Prune: true}); r2.Changes() != 1 {
		t.Fatalf("a remote delete is a change: %s", verbs(r2))
	}
}

// A Termix host with the same name but another address is a different
// machine: it is not linked, so the local sudo password is not uploaded to it
// and the local address is not replaced.
func TestSameNameOtherAddressIsNotLinked(t *testing.T) {
	d := vault.NewDocument()
	d.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "db", Hostname: "10.0.0.2", SudoPassword: "local-only"})
	f := newFake()
	f.CreateHost(map[string]any{"name": "db", "ip": "192.168.9.9", "port": float64(22), "username": "x"})
	run(t, d, f, Options{})
	if h := d.Get("h"); h.Hostname != "10.0.0.2" || h.TermixID == 1 {
		t.Fatalf("linked by name: %+v", h)
	}
	if f.hosts[1]["sudoPassword"] != nil || f.hosts[1]["ip"] != "192.168.9.9" {
		t.Fatalf("other machine changed: %v", f.hosts[1])
	}
}
