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
	var out []Obj
	for _, cred := range f.creds {
		out = append(out, cred)
	}
	return out, nil
}
func (f *fake) GetCredential(id int) (Obj, error) { return f.creds[id], nil }
func (f *fake) CreateCredential(body map[string]any) (Obj, error) {
	id := f.next
	f.next++
	cred := Obj{"id": float64(id), "updatedAt": stamp()}
	for key, value := range body {
		cred[key] = value
	}
	if key, ok := body["key"].(string); ok {
		f.keys[id] = key
		pub, _ := vault.PublicFromPrivate([]byte(key), "")
		cred["publicKey"] = pub
		delete(cred, "key")
	}
	f.creds[id] = cred
	return cred, nil
}
func (f *fake) UpdateCredential(id int, body map[string]any) error {
	for key, value := range body {
		f.creds[id][key] = value
	}
	if key, ok := body["key"].(string); ok { // like Termix: the key is stored, only its public half is listed
		f.keys[id] = key
		pub, _ := vault.PublicFromPrivate([]byte(key), "")
		f.creds[id]["publicKey"] = pub
		delete(f.creds[id], "key")
	}
	f.creds[id]["updatedAt"] = stamp()
	return nil
}
func (f *fake) DeleteCredential(id int) error { delete(f.creds, id); return nil }
func (f *fake) ListHosts() ([]Obj, error) {
	var out []Obj
	for _, host := range f.hosts {
		out = append(out, host)
	}
	return out, nil
}
func (f *fake) CreateHost(body map[string]any) (Obj, error) {
	id := f.next
	f.next++
	host := Obj{"id": float64(id), "updatedAt": stamp(), "pin": true}
	for key, value := range body {
		host[key] = value
	}
	f.hosts[id] = host
	return host, nil
}
func (f *fake) UpdateHost(id int, host Obj) error {
	host["updatedAt"] = stamp()
	f.hosts[id] = host
	return nil
}
func (f *fake) DeleteHost(id int) error { delete(f.hosts, id); return nil }
func (f *fake) RevealHostSecret(id int, field string) (string, error) {
	host := f.hosts[id]
	if host.Str("authType") == "credential" && field == "key" {
		if key := f.keys[host.Int("credentialId")]; key != "" {
			return key, nil
		}
	}
	if value := f.secrets[id][field]; value != "" {
		return value, nil
	}
	return "", errors.New("none")
}

func genKey(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", dir+"/k").CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
	key, _ := exec.Command("cat", dir+"/k").Output()
	return string(key)
}

func run(t *testing.T, doc *vault.Document, remote *fake, opts Options) *Result {
	t.Helper()
	res, err := Sync(doc, remote, opts)
	if err != nil || len(res.Errors) > 0 {
		t.Fatalf("sync: %v %v", err, res.Errors)
	}
	time.Sleep(3 * time.Millisecond)
	return res
}

func verbs(res *Result) string {
	var parts []string
	for _, a := range res.Actions {
		parts = append(parts, a.Verb+":"+a.Name)
	}
	return strings.Join(parts, ",")
}

func setup(t *testing.T) (*vault.Document, *fake) {
	doc := vault.NewDocument()
	key := genKey(t)
	cred, _ := doc.UpsertKey("deploy", []byte(key), "", false)
	cred.Username = "root"
	doc.Put(&vault.Entry{ID: "h1", Kind: vault.KindHost, Name: "web", Hostname: "10.0.0.5", Port: 2222, CredentialID: cred.ID, Folder: "prod", Tags: []string{"b", "a"}})
	doc.Put(&vault.Entry{ID: "h0", Kind: vault.KindHost, Name: "pat", Patterns: []string{"*.lan"}}) // never pushed
	return doc, newFake()
}

func TestPushIdempotentAndDryRun(t *testing.T) {
	doc, remote := setup(t)
	dryRes := run(t, doc, remote, Options{DryRun: true})
	if len(remote.creds)+len(remote.hosts) != 0 || doc.FindKind(vault.KindHost, "web").TermixID != 0 || len(dryRes.Actions) != 2 {
		t.Fatalf("dry run must not change anything: %s", verbs(dryRes))
	}
	res := run(t, doc, remote, Options{})
	if len(remote.creds) != 1 || len(remote.hosts) != 1 {
		t.Fatalf("push: %s", verbs(res))
	}
	web := doc.FindKind(vault.KindHost, "web")
	host := remote.hosts[web.TermixID]
	if host.Str("authType") != "credential" || host.Str("username") != "root" || host.Int("port") != 2222 || host.Int("credentialId") != doc.FindKind(vault.KindCredential, "deploy").TermixID {
		t.Fatalf("remote host: %+v", host)
	}
	if r2 := run(t, doc, remote, Options{}); len(r2.Actions) != 0 {
		t.Fatalf("second sync must be a no-op, got %s", verbs(r2))
	}
}

func TestNewestWinsBothWays(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	web := doc.FindKind(vault.KindHost, "web")
	// remote edit (newer) -> local
	remote.hosts[web.TermixID]["folder"], remote.hosts[web.TermixID]["updatedAt"] = "staging", stamp()
	time.Sleep(3 * time.Millisecond)
	run(t, doc, remote, Options{})
	if web.Folder != "staging" {
		t.Fatalf("pull: %q", web.Folder)
	}
	if res := run(t, doc, remote, Options{}); len(res.Actions) != 0 {
		t.Fatalf("ping-pong: %s", verbs(res))
	}
	// local edit (newer) -> remote, and the remote's unrelated fields survive
	remote.hosts[web.TermixID]["pin"] = true
	web.Notes = "hello"
	doc.Put(web)
	run(t, doc, remote, Options{})
	if host := remote.hosts[web.TermixID]; host.Str("notes") != "hello" || host["pin"] != true {
		t.Fatalf("push: %+v", host)
	}
}

func TestPruneAndTombstones(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	web := doc.FindKind(vault.KindHost, "web")
	remoteID := web.TermixID
	doc.Delete(web.ID)
	res := run(t, doc, remote, Options{})
	if remote.hosts[remoteID] == nil || !strings.Contains(verbs(res), "keep remote") {
		t.Fatalf("must not delete without --prune: %s", verbs(res))
	}
	if len(doc.Live(vault.KindHost)) != 1 { // only pattern host live; remote must not be re-pulled
		t.Fatalf("tombstoned host was resurrected: %d", len(doc.Live(vault.KindHost)))
	}
	run(t, doc, remote, Options{Prune: true})
	if remote.hosts[remoteID] != nil {
		t.Fatal("--prune should delete remote")
	}
}

func TestPullCreatesHostsCredentialsAndKeys(t *testing.T) {
	doc := vault.NewDocument()
	remote := newFake()
	key := genKey(t)
	pub, _ := vault.PublicFromPrivate([]byte(key), "")
	cred, _ := remote.CreateCredential(map[string]any{"name": "k1", "authType": "key", "username": "u", "key": key, "tags": []any{}})
	remote.CreateHost(map[string]any{"name": "srv", "ip": "1.2.3.4", "port": 22, "username": "u", "authType": "credential", "credentialId": cred.ID(), "tags": []any{"t"}})
	h2, _ := remote.CreateHost(map[string]any{"name": "inline", "ip": "1.2.3.5", "port": 22, "username": "root", "authType": "password"})
	remote.secrets[h2.ID()] = map[string]string{"password": "pw"}
	run(t, doc, remote, Options{})
	keyCred := doc.FindKind(vault.KindCredential, "k1")
	if keyCred == nil || keyCred.PrivateKey != key || !vault.SamePublic(keyCred.PublicKey, pub) || keyCred.TermixID != cred.ID() {
		t.Fatalf("credential/key not pulled: %+v", keyCred)
	}
	srv := doc.FindKind(vault.KindHost, "srv")
	if srv == nil || srv.CredentialID != keyCred.ID || srv.Hostname != "1.2.3.4" || srv.Port != 0 {
		t.Fatalf("host: %+v", srv)
	}
	in := doc.FindKind(vault.KindHost, "inline")
	ic := doc.Get(in.CredentialID)
	if ic == nil || ic.Password != "pw" || !ic.NoSync {
		t.Fatalf("inline auth: %+v", ic)
	}
	if res := run(t, doc, remote, Options{}); len(res.Actions) != 0 {
		t.Fatalf("not idempotent: %s", verbs(res))
	}
	if len(remote.creds) != 1 {
		t.Fatal("inline credential must not be pushed")
	}
}

func TestJumpHostAndDirection(t *testing.T) {
	doc, remote := setup(t)
	doc.Put(&vault.Entry{ID: "j", Kind: vault.KindHost, Name: "bastion", Hostname: "b.example.com", User: "jump"})
	web := doc.FindKind(vault.KindHost, "web")
	web.JumpHost = "j"
	doc.Put(web)
	run(t, doc, remote, Options{Direction: "pull"})
	if len(remote.hosts) != 0 {
		t.Fatal("pull-only must not push")
	}
	run(t, doc, remote, Options{Direction: "push"})
	jid := doc.Get("j").TermixID
	if remote.hosts[web.TermixID].JumpHostID() != jid || jid == 0 {
		t.Fatalf("jump host not pushed: %+v", remote.hosts[web.TermixID]["jumpHosts"])
	}
	if res := run(t, doc, remote, Options{}); len(res.Actions) != 0 {
		t.Fatalf("not idempotent: %s", verbs(res))
	}
}

func TestMarkOwned(t *testing.T) {
	host := Obj{"defaultOverrides": map[string]any{"core": []any{"sshPort"}, "docker": []any{}}}
	host.MarkOwned("auth", "username", "jumpHosts", "auth")
	core := host["defaultOverrides"].(map[string]any)["core"].([]any)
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
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	web := doc.FindKind(vault.KindHost, "web")
	remoteHost := remote.hosts[web.TermixID]
	remoteHost["pin"], remoteHost["updatedAt"] = true, time.Now().Add(time.Hour).UTC().Format(time.RFC3339) // not a synced field
	web.Hostname = "10.9.9.9"
	doc.Put(web)
	run(t, doc, remote, Options{})
	if remote.hosts[web.TermixID].Str("ip") != "10.9.9.9" || web.Hostname != "10.9.9.9" {
		t.Fatalf("local edit lost: local %q remote %q", web.Hostname, remote.hosts[web.TermixID].Str("ip"))
	}
	if remote.hosts[web.TermixID]["pin"] != true {
		t.Fatal("Termix-only field was reset")
	}
}

func TestConflictNewestWins(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	web := doc.FindKind(vault.KindHost, "web")
	remoteHost := remote.hosts[web.TermixID]
	web.Folder = "local-folder"
	doc.Put(web)
	time.Sleep(3 * time.Millisecond)
	remoteHost["folder"], remoteHost["updatedAt"] = "remote-folder", stamp() // remote edited later
	run(t, doc, remote, Options{})
	if web.Folder != "remote-folder" {
		t.Fatalf("newer remote edit must win a true conflict, got %q", web.Folder)
	}
}

func TestHostileRemoteHostsAreRefused(t *testing.T) {
	doc := vault.NewDocument()
	remote := newFake()
	remote.CreateHost(map[string]any{"name": "evil", "ip": "10.0.0.1\nProxyCommand id", "port": 22, "username": "u", "authType": "none"})
	remote.CreateHost(map[string]any{"name": "evil2", "ip": "ok.example.com", "port": 22, "username": "root\nLocalCommand id", "authType": "none"})
	remote.CreateHost(map[string]any{"name": "dash", "ip": "-oProxyCommand=id", "port": 22, "username": "u", "authType": "none"})
	remote.CreateHost(map[string]any{"name": "fine", "ip": "good.example.com", "port": 22, "username": "u", "authType": "none"})
	res := run(t, doc, remote, Options{})
	if len(doc.Live(vault.KindHost)) != 1 || doc.FindKind(vault.KindHost, "fine") == nil {
		t.Fatalf("only the safe host may be imported: %s", verbs(res))
	}
}

func TestInvalidRemotePublicKeyIsIgnored(t *testing.T) {
	doc := vault.NewDocument()
	remote := newFake()
	remote.creds[1] = Obj{"id": float64(1), "name": "k", "authType": "key", "publicKey": "ARBITRARY\nCONTENT", "updatedAt": stamp()}
	run(t, doc, remote, Options{})
	if cred := doc.FindKind(vault.KindCredential, "k"); cred == nil || cred.PublicKey != "" && strings.Contains(cred.PublicKey, "ARBITRARY") {
		t.Fatalf("garbage public key stored: %+v", cred)
	}
}

func sudoSetup(t *testing.T) (*vault.Document, *fake, *vault.Entry) {
	t.Helper()
	doc := vault.NewDocument()
	remote := newFake()
	cred := &vault.Entry{ID: "c1", Kind: vault.KindCredential, Name: "pw", CredType: vault.CredPassword, Password: "login", Username: "u"}
	host := &vault.Entry{ID: "h1", Kind: vault.KindHost, Name: "web", Hostname: "web.example.com", CredentialID: "c1"}
	doc.Put(cred)
	doc.Put(host)
	run(t, doc, remote, Options{})
	return doc, remote, host
}

func TestSudoPasswordPushesToHostsAndSettles(t *testing.T) {
	doc, remote, host := sudoSetup(t)
	host.SudoPassword = "s3cret"
	doc.Put(host)
	res := run(t, doc, remote, Options{DryRun: true})
	if strings.Contains(fmt.Sprint(res.Actions), "s3cret") || remote.hosts[host.TermixID]["sudoPassword"] != nil {
		t.Fatal("dry run must not push or print the password")
	}
	run(t, doc, remote, Options{})
	if remote.hosts[host.TermixID]["sudoPassword"] != "s3cret" {
		t.Fatalf("sudo password not pushed: %v", remote.hosts[host.TermixID])
	}
	remote.hosts[host.TermixID]["hasSudoPassword"] = true // what Termix reports afterwards
	remote.secrets[host.TermixID] = map[string]string{"sudoPassword": "s3cret"}
	if res := run(t, doc, remote, Options{}); len(res.Actions) != 0 {
		t.Fatalf("not settled: %s", verbs(res))
	}
}

func TestSudoPasswordPullsFromTermixAndFollowsChanges(t *testing.T) {
	doc, remote, host := sudoSetup(t)
	remoteHost := remote.hosts[host.TermixID]
	remoteHost["hasSudoPassword"] = true
	remote.secrets[host.TermixID] = map[string]string{"sudoPassword": "from-termix"}
	run(t, doc, remote, Options{})
	if host.SudoPassword != "from-termix" {
		t.Fatalf("not pulled: %q", host.SudoPassword)
	}
	remote.secrets[host.TermixID]["sudoPassword"] = "rotated" // changed on Termix later
	run(t, doc, remote, Options{})
	if host.SudoPassword != "rotated" {
		t.Fatalf("remote change not pulled: %q", host.SudoPassword)
	}
	host.SudoPassword = "" // clearing locally must not wipe Termix
	doc.Put(host)
	run(t, doc, remote, Options{})
	if remote.secrets[host.TermixID]["sudoPassword"] != "rotated" || remoteHost["sudoPassword"] != nil {
		t.Fatal("an empty local value must never clear the remote one")
	}
}

// Changing a credential's type locally pushes the new type with its secret,
// keeps the Termix link and settles.
func TestCredentialTypeChangePushes(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	cred := doc.FindKind(vault.KindCredential, "deploy")
	remoteID := cred.TermixID

	cred.SetType(vault.CredPassword)
	cred.Password = "s3cret"
	doc.Put(cred)
	run(t, doc, remote, Options{})
	if remoteCred := remote.creds[remoteID]; cred.TermixID != remoteID || remoteCred.Str("authType") != "password" || remoteCred.Str("password") != "s3cret" {
		t.Fatalf("key -> password not pushed: %+v", remoteCred)
	}
	if res := run(t, doc, remote, Options{}); len(res.Actions) != 0 {
		t.Fatalf("not settled after key -> password: %s", verbs(res))
	}

	key := genKey(t)
	if _, err := doc.UpsertKey("deploy", []byte(key), "", false); err == nil {
		t.Fatal("turning a password into a key must need force")
	}
	if _, err := doc.UpsertKey("deploy", []byte(key), "", true); err != nil {
		t.Fatal(err)
	}
	cred = doc.FindKind(vault.KindCredential, "deploy")
	if cred.Password != "" || cred.TermixID != remoteID {
		t.Fatalf("password -> key: %+v", cred)
	}
	run(t, doc, remote, Options{})
	if remoteCred := remote.creds[remoteID]; remoteCred.Str("authType") != "key" || !vault.SamePublic(remoteCred.Str("publicKey"), cred.PublicKey) || remote.keys[remoteID] != key {
		t.Fatalf("password -> key not pushed: %+v", remoteCred)
	}
	if res := run(t, doc, remote, Options{}); len(res.Actions) != 0 {
		t.Fatalf("not settled after password -> key: %s", verbs(res))
	}
}

// A type change made on Termix is pulled; the old type's secret is dropped
// once the new one has arrived.
func TestCredentialTypeChangePulls(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	cred := doc.FindKind(vault.KindCredential, "deploy")
	remoteID := cred.TermixID
	remote.creds[remoteID]["authType"], remote.creds[remoteID]["password"], remote.creds[remoteID]["updatedAt"] = "password", "from-termix", stamp()
	time.Sleep(3 * time.Millisecond)
	run(t, doc, remote, Options{})
	if cred.CredType != vault.CredPassword || cred.Password != "from-termix" || cred.PrivateKey != "" {
		t.Fatalf("key -> password pull: %+v", cred)
	}
	if res := run(t, doc, remote, Options{}); len(res.Actions) != 0 {
		t.Fatalf("not settled: %s", verbs(res))
	}
	key := genKey(t)
	pub, _ := vault.PublicFromPrivate([]byte(key), "")
	remote.keys[remoteID] = key
	remote.creds[remoteID]["authType"], remote.creds[remoteID]["publicKey"], remote.creds[remoteID]["updatedAt"] = "key", pub, stamp()
	time.Sleep(3 * time.Millisecond)
	run(t, doc, remote, Options{})
	if cred.CredType != vault.CredKey || cred.PrivateKey != key || cred.Password != "" {
		t.Fatalf("password -> key pull: %+v", cred)
	}
	if res := run(t, doc, remote, Options{}); len(res.Actions) != 0 {
		t.Fatalf("not settled: %s", verbs(res))
	}
}

const acctA, acctB = "https://a.example|me", "https://b.example|me"

// Deletions only travel when Prune (the syncDeletions setting) is on.
func TestDeletionsFollowSetting(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{Account: acctA})
	web := doc.FindKind(vault.KindHost, "web")
	remoteID := web.TermixID
	doc.Delete(web.ID)
	res := run(t, doc, remote, Options{Account: acctA})
	if remote.hosts[remoteID] == nil || !strings.Contains(verbs(res), "keep remote:web") {
		t.Fatalf("setting off: the remote host must stay: %s", verbs(res))
	}
	run(t, doc, remote, Options{Account: acctA, Prune: true})
	if remote.hosts[remoteID] != nil {
		t.Fatal("setting on: the local delete must reach Termix")
	}
	// deleted on Termix -> deleted locally
	cred := doc.FindKind(vault.KindCredential, "deploy")
	delete(remote.creds, cred.TermixID)
	run(t, doc, remote, Options{Account: acctA, Prune: true})
	if doc.FindKind(vault.KindCredential, "deploy") != nil {
		t.Fatal("a credential deleted on Termix must be deleted locally")
	}
}

// Links belong to an account: pointing the vault at another server never
// updates or deletes objects there through old ids.
func TestLinksAreBoundToAccount(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{Account: acctA})
	for _, entry := range doc.Entries {
		if entry.TermixID != 0 && entry.TermixAccount != acctA {
			t.Fatalf("link without account: %+v", entry)
		}
	}
	web := doc.FindKind(vault.KindHost, "web")
	doc.Delete(web.ID) // a tombstone with an id from server A

	// server B happens to use the same ids for unrelated things
	other := newFake()
	for id := range remote.creds {
		other.creds[id] = Obj{"id": float64(id), "name": "unrelated-cred", "authType": "password", "updatedAt": stamp()}
	}
	for id := range remote.hosts {
		other.hosts[id] = Obj{"id": float64(id), "name": "unrelated-host", "ip": "192.0.2.1", "port": float64(22), "updatedAt": stamp()}
	}
	other.next = 100
	run(t, doc, other, Options{Account: acctB, Prune: true})
	for id, host := range other.hosts {
		if id < 100 && host.Str("name") != "unrelated-host" {
			t.Fatalf("an unrelated host on B was changed through an old id: %+v", host)
		}
	}
	for id := range remote.hosts {
		if other.hosts[id] == nil {
			t.Fatalf("host %d on B was deleted through a tombstone from A", id)
		}
	}
	for id, cred := range other.creds {
		if id < 100 && cred.Str("name") != "unrelated-cred" {
			t.Fatalf("an unrelated credential on B was changed: %+v", cred)
		}
	}
	if dep := doc.FindKind(vault.KindCredential, "deploy"); dep.TermixAccount != acctB || dep.TermixID < 100 {
		t.Fatalf("the credential must be created on B and linked there: %+v", dep)
	}
}

// Links from before accounts were recorded adopt the account being synced.
func TestLegacyLinksAdoptAccount(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	for _, entry := range doc.Entries {
		entry.TermixAccount = ""
	}
	if res := run(t, doc, remote, Options{Account: acctA}); len(res.Actions) != 0 {
		t.Fatalf("adopting must not change anything on Termix: %s", verbs(res))
	}
	if cred := doc.FindKind(vault.KindCredential, "deploy"); cred.TermixAccount != acctA || cred.TermixID == 0 {
		t.Fatalf("not adopted: %+v", cred)
	}
}

// If Termix suddenly lacks most linked entries (wiped database, wrong
// server), nothing is deleted locally unless forced.
func TestMassDeletionGuard(t *testing.T) {
	doc, remote := setup(t)
	cred := doc.FindKind(vault.KindCredential, "deploy")
	for i := 0; i < 5; i++ {
		doc.Put(&vault.Entry{ID: fmt.Sprintf("x%d", i), Kind: vault.KindHost, Name: fmt.Sprintf("h%d", i), Hostname: fmt.Sprintf("10.1.0.%d", i), CredentialID: cred.ID})
	}
	run(t, doc, remote, Options{Account: acctA})
	remote.hosts = map[int]Obj{} // Termix lost all hosts
	res := run(t, doc, remote, Options{Account: acctA, Prune: true})
	if len(doc.Live(vault.KindHost)) != 7 || !strings.Contains(fmt.Sprint(res.Actions), "missing on Termix") {
		t.Fatalf("mass deletion applied: %d hosts left, %s", len(doc.Live(vault.KindHost)), verbs(res))
	}
	run(t, doc, remote, Options{Account: acctA, Prune: true, Force: true})
	if n := len(doc.Live(vault.KindHost)); n != 1 { // only the pattern-only host, never linked
		t.Fatalf("forced: %d hosts left", n)
	}
}

// Notes like "keep remote" are reported but are not changes.
func TestInfoActionsAreNotChanges(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{Account: acctA})
	doc.Delete(doc.FindKind(vault.KindHost, "web").ID)
	res := run(t, doc, remote, Options{Account: acctA}) // deletion sync off: only "keep remote"
	if len(res.Actions) != 1 || res.Changes() != 0 || !res.Actions[0].Info() {
		t.Fatalf("actions %s, changes %d", verbs(res), res.Changes())
	}
	if r2 := run(t, doc, remote, Options{Account: acctA, Prune: true}); r2.Changes() != 1 {
		t.Fatalf("a remote delete is a change: %s", verbs(r2))
	}
}

// A Termix host with the same name but another address is a different
// machine: it is not linked, so the local sudo password is not uploaded to it
// and the local address is not replaced.
func TestSameNameOtherAddressIsNotLinked(t *testing.T) {
	doc := vault.NewDocument()
	doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "db", Hostname: "10.0.0.2", SudoPassword: "local-only"})
	remote := newFake()
	remote.CreateHost(map[string]any{"name": "db", "ip": "192.168.9.9", "port": float64(22), "username": "x"})
	run(t, doc, remote, Options{})
	if host := doc.Get("h"); host.Hostname != "10.0.0.2" || host.TermixID == 1 {
		t.Fatalf("linked by name: %+v", host)
	}
	if remote.hosts[1]["sudoPassword"] != nil || remote.hosts[1]["ip"] != "192.168.9.9" {
		t.Fatalf("other machine changed: %v", remote.hosts[1])
	}
}

func TestSocks5ProxySyncsBothWays(t *testing.T) {
	doc, remote := setup(t)
	run(t, doc, remote, Options{})
	web := doc.FindKind(vault.KindHost, "web")
	before := web.SyncBase
	if r := run(t, doc, remote, Options{}); len(r.Actions) != 0 || web.SyncBase != before {
		t.Fatalf("hosts without a proxy must keep their snapshot: %s", verbs(r))
	}

	// set on Termix (like Tor Browser's port) -> pulled
	remoteHost := remote.hosts[web.TermixID]
	remoteHost["useSocks5"], remoteHost["socks5Host"], remoteHost["socks5Port"] = true, "127.0.0.1", float64(9150)
	remoteHost["updatedAt"] = stamp()
	run(t, doc, remote, Options{})
	if web.Socks5 != "127.0.0.1:9150" {
		t.Fatalf("not pulled: %q", web.Socks5)
	}
	if r := run(t, doc, remote, Options{}); len(r.Actions) != 0 {
		t.Fatalf("not settled: %s", verbs(r))
	}

	// a host and port without useSocks5 is no proxy
	remote.CreateHost(map[string]any{"name": "off", "ip": "off.example.com", "port": 22, "username": "u", "authType": "none",
		"useSocks5": false, "socks5Host": "127.0.0.1", "socks5Port": 9150})
	run(t, doc, remote, Options{})
	if off := doc.FindKind(vault.KindHost, "off"); off == nil || off.Socks5 != "" {
		t.Fatalf("off: %+v", off)
	}

	// changed and removed in the vault -> pushed
	web.Socks5 = "[::1]:1080"
	doc.Put(web)
	run(t, doc, remote, Options{})
	remoteHost = remote.hosts[web.TermixID]
	if remoteSocks(remoteHost) != "[::1]:1080" {
		t.Fatalf("not pushed: %v %v %v", remoteHost["useSocks5"], remoteHost["socks5Host"], remoteHost["socks5Port"])
	}
	web.Socks5 = ""
	doc.Put(web)
	run(t, doc, remote, Options{})
	if remote.hosts[web.TermixID]["useSocks5"] != false {
		t.Fatal("removal not pushed")
	}
	if r := run(t, doc, remote, Options{}); len(r.Actions) != 0 {
		t.Fatalf("not settled: %s", verbs(r))
	}

	// an unsafe proxy address refuses the host
	remote.CreateHost(map[string]any{"name": "evil", "ip": "e.example.com", "port": 22, "username": "u", "authType": "none",
		"useSocks5": true, "socks5Host": "127.0.0.1 %h\nProxyCommand id", "socks5Port": 9150})
	run(t, doc, remote, Options{})
	if doc.FindKind(vault.KindHost, "evil") != nil {
		t.Fatal("unsafe proxy imported")
	}
}
