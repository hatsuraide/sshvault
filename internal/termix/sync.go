package termix

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// Remote is the part of the Termix API the sync engine needs (*Client implements it).
type Remote interface {
	ListCredentials() ([]Obj, error)
	GetCredential(id int) (Obj, error)
	CreateCredential(body map[string]any) (Obj, error)
	UpdateCredential(id int, body map[string]any) error
	DeleteCredential(id int) error
	ListHosts() ([]Obj, error)
	CreateHost(body map[string]any) (Obj, error)
	UpdateHost(id int, h Obj) error
	DeleteHost(id int) error
	RevealHostSecret(id int, field string) (string, error)
}

type Options struct {
	DryRun    bool
	Prune     bool   // propagate deletions (tombstones <-> remote deletes)
	Force     bool   // apply local deletions even when Termix suddenly lacks most entries
	Direction string // two-way (default) | push | pull
	// Account identifies the Termix server and user (URL|user). Links made for
	// another account are ignored, so ids are never used on the wrong server.
	Account string
}

type Action struct{ Kind, Verb, Name, Detail string }

func (a Action) String() string {
	line := fmt.Sprintf("%-10s %-14s %s", a.Kind, a.Verb, a.Name)
	if a.Detail != "" {
		line += "  (" + a.Detail + ")"
	}
	return line
}

// Info reports whether the action only informs (skip, keep, note, warn):
// nothing is changed on either side.
func (a Action) Info() bool {
	switch a.Verb {
	case "keep remote", "skip", "note", "warn":
		return true
	}
	return false
}

// Changes counts the actions that change something.
func (r *Result) Changes() int {
	n := 0
	for _, a := range r.Actions {
		if !a.Info() {
			n++
		}
	}
	return n
}

// Failed summarizes the errors: the error itself when there is one,
// otherwise the count and the first one (nil when nothing failed).
func (r *Result) Failed() error {
	switch n := len(r.Errors); n {
	case 0:
		return nil
	case 1:
		return r.Errors[0]
	default:
		return fmt.Errorf("%d operations failed, first: %w", n, r.Errors[0])
	}
}

type Result struct {
	Actions []Action
	Errors  []error
	Changed bool // the vault document was modified
}

type syncer struct {
	doc    *vault.Document
	remote Remote
	opts   Options
	push   bool
	pull   bool
	res    *Result

	keepCreds, keepHosts bool // too many linked entries gone on Termix: no local deletes

	credRID     map[string]int // vault credential ID -> Termix credential id
	hostRID     map[string]int // vault host ID -> Termix host id
	remoteHosts map[int]Obj    // Termix host id -> host, including hosts created during this sync
}

// sshHosts keeps the Termix hosts that use SSH (other connection types are not synced).
func sshHosts(hosts []Obj) []Obj {
	var out []Obj
	for _, host := range hosts {
		if connType := host.Str("connectionType"); connType == "" || connType == "ssh" {
			out = append(out, host)
		}
	}
	return out
}

// Sync reconciles doc with the remote Termix account.
func Sync(doc *vault.Document, remote Remote, opts Options) (*Result, error) {
	s := &syncer{
		doc:         doc,
		remote:      remote,
		opts:        opts,
		push:        opts.Direction != "pull",
		pull:        opts.Direction != "push",
		res:         &Result{},
		credRID:     map[string]int{},
		hostRID:     map[string]int{},
		remoteHosts: map[int]Obj{},
	}
	creds, err := remote.ListCredentials()
	if err != nil {
		return nil, err
	}
	hosts, err := remote.ListHosts()
	if err != nil {
		return nil, err
	}
	remoteHosts := sshHosts(hosts)
	if !opts.DryRun && doc.DropDangling() {
		s.res.Changed = true // references to deleted entries were cleared
	}
	s.bindAccount()
	s.credentials(creds, remoteHosts)
	s.hosts(remoteHosts)
	if !opts.DryRun { // hosts created or edited above: look again so sudo passwords follow in the same run
		if fresh, err := remote.ListHosts(); err == nil {
			remoteHosts = sshHosts(fresh)
		}
	}
	s.sudo(remoteHosts)
	s.stampAccount()
	return s.res, nil
}

func (s *syncer) act(kind, verb, name, detail string, fn func() error) {
	s.res.Actions = append(s.res.Actions, Action{kind, verb, name, detail})
	if s.opts.DryRun || fn == nil {
		return
	}
	if err := fn(); err != nil {
		why := ""
		if detail != "" {
			why = " (" + detail + ")"
		}
		s.res.Errors = append(s.res.Errors, fmt.Errorf("%s %s %q%s: %w", verb, kind, name, why, err))
	}
}

func (s *syncer) local(fn func()) {
	if !s.opts.DryRun {
		fn()
		s.res.Changed = true
	}
}

// ---------- change tracking ----------

func snap(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

func sortedTags(tags []string) string {
	tags = append([]string{}, tags...)
	sort.Strings(tags)
	return strings.Join(tags, ",")
}

// decide says which side to take when content differs. The entry's SyncBase
// is the snapshot from the last time both sides agreed; whichever side's
// content moved away from it has changed. Only when both changed (a real
// conflict) does the newer timestamp decide.
func (s *syncer) decide(entry *vault.Entry, localSnap, remoteSnap string, remoteTime time.Time) (dir, why string) {
	if entry.SyncBase == "" {
		return "merge", "first sync of this entry: adopting Termix values, filling gaps"
	}
	localChanged, remoteChanged := localSnap != entry.SyncBase, remoteSnap != entry.SyncBase
	switch {
	case localChanged && !remoteChanged:
		return "push", "changed in the vault"
	case !localChanged && remoteChanged:
		return "pull", "changed on Termix"
	case localChanged && remoteChanged:
		if entry.UpdatedAt.After(remoteTime) {
			return "push", "changed on both sides: vault is newer"
		}
		return "pull", "changed on both sides: Termix is newer"
	}
	return "", ""
}

// mark records the content both sides now share.
func (s *syncer) mark(entry *vault.Entry, base string) {
	if entry.SyncBase != base {
		s.local(func() { entry.SyncBase = base })
	}
}

func sameSet(a, b []string) bool {
	a, b = append([]string{}, a...), append([]string{}, b...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

func nonNil(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// ---------- credentials ----------

func credAuth(cred *vault.Entry) string {
	if cred.CredType == vault.CredPassword {
		return "password"
	}
	return "key"
}

// revealKey reads a credential's private key through a host that uses it and
// accepts it only if it matches wantPub (so a transient error or a wrong key
// can never replace good local material).
func (s *syncer) revealKey(credID int, remoteHosts []Obj, wantPub, passphrase string) string {
	for _, host := range remoteHosts {
		if host.Str("authType") != "credential" || host.Int("credentialId") != credID {
			continue
		}
		key, err := s.remote.RevealHostSecret(host.ID(), "key")
		if err != nil || key == "" {
			continue
		}
		pub, err := vault.PublicFromPrivate([]byte(key), passphrase)
		if err == nil && (wantPub == "" || vault.SamePublic(pub, wantPub)) {
			return key
		}
	}
	return ""
}

func (s *syncer) credentials(remoteCreds, remoteHosts []Obj) {
	byID := map[int]Obj{}
	for _, remoteCred := range remoteCreds {
		byID[remoteCred.ID()] = remoteCred
	}
	s.keepCreds = s.guard(vault.KindCredential, "credentials", func(id int) bool { return byID[id] != nil })
	live := s.doc.Live(vault.KindCredential)
	taken := s.linkCredentials(live, remoteCreds, byID)
	s.credentialTombstones(byID, taken)
	for _, cred := range live {
		s.reconcileCredential(cred, byID, remoteHosts)
	}
	if s.pull {
		s.createLocalCredentials(remoteCreds, taken, remoteHosts)
	}
}

// linkCredentials pairs vault credentials with Termix ones, by stored id and
// then by exact name. It returns the Termix ids that are taken.
func (s *syncer) linkCredentials(live []*vault.Entry, remoteCreds []Obj, byID map[int]Obj) map[int]bool {
	taken := map[int]bool{}
	for _, cred := range live { // link by stored id
		if cred.TermixID != 0 && byID[cred.TermixID] != nil {
			s.credRID[cred.ID] = cred.TermixID
			taken[cred.TermixID] = true
		}
	}
	for _, cred := range live { // then by exact name
		if s.credRID[cred.ID] != 0 || cred.TermixID != 0 {
			continue
		}
		for _, remoteCred := range remoteCreds {
			if !taken[remoteCred.ID()] && remoteCred.Str("name") == cred.Name {
				id := remoteCred.ID()
				s.credRID[cred.ID] = id
				taken[id] = true
				s.local(func() { cred.TermixID = id })
				break
			}
		}
	}
	return taken
}

// credentialTombstones handles credentials deleted in the vault that still
// exist on Termix; their Termix ids are marked as taken.
func (s *syncer) credentialTombstones(byID map[int]Obj, taken map[int]bool) {
	for _, cred := range s.doc.Entries {
		if cred.Kind != vault.KindCredential || !cred.Deleted || cred.TermixID == 0 {
			continue
		}
		if byID[cred.TermixID] == nil {
			continue
		}
		taken[cred.TermixID] = true
		if s.opts.Prune && s.push {
			id := cred.TermixID
			s.act("credential", "delete remote", cred.Name, "deleted locally", func() error { return s.remote.DeleteCredential(id) })
		} else {
			s.act("credential", "keep remote", cred.Name, "deleted locally; deletion sync is off", nil)
		}
	}
}

// reconcileCredential brings a live vault credential and its Termix
// counterpart (if any) in line.
func (s *syncer) reconcileCredential(cred *vault.Entry, byID map[int]Obj, remoteHosts []Obj) {
	remoteID := s.credRID[cred.ID]
	if remoteID == 0 {
		s.credUnlinked(cred)
		return
	}
	remoteCred := byID[remoteID]
	var detail Obj
	if remoteID > 0 && (cred.CredType == vault.CredPassword || s.pull) {
		if fetched, err := s.remote.GetCredential(remoteID); err == nil {
			detail = fetched
		}
	}
	remoteTime := remoteCred.UpdatedAt()
	localSnap, remoteSnap := credSnapL(cred), credSnapR(cred, remoteCred, detail)
	if localSnap == remoteSnap {
		s.mark(cred, localSnap)
		return
	}
	_, secret := credDiff(cred, remoteCred, detail)
	dir, why := s.decide(cred, localSnap, remoteSnap, remoteTime)
	switch {
	case dir == "push" && s.push:
		s.act("credential", "update remote", cred.Name, why, func() error {
			if err := s.remote.UpdateCredential(remoteID, credBody(cred, secret, false)); err != nil {
				return err
			}
			s.mark(cred, credSnapL(cred))
			return nil
		})
	case dir == "pull" && s.pull:
		s.act("credential", "update local", cred.Name, why, nil)
		s.local(func() {
			s.pullCred(cred, remoteCred, detail, remoteID, remoteHosts, false)
			cred.UpdatedAt = vault.NotAfterNow(remoteTime)
			s.mark(cred, credSnapL(cred))
		})
	case dir == "merge":
		s.mergeCred(cred, remoteCred, detail, remoteID, remoteHosts, why)
	case dir != "":
		s.act("credential", "skip", cred.Name, why+" (direction forbids)", nil)
	}
}

// createLocalCredentials adds the Termix credentials no vault entry is linked to.
func (s *syncer) createLocalCredentials(remoteCreds []Obj, taken map[int]bool, remoteHosts []Obj) {
	for _, remoteCred := range remoteCreds {
		if taken[remoteCred.ID()] {
			continue
		}
		id := remoteCred.ID()
		s.act("credential", "create local", remoteCred.Str("name"), "", nil)
		s.local(func() {
			detail, _ := s.remote.GetCredential(id)
			cred := &vault.Entry{ID: uuid.NewString(), Kind: vault.KindCredential, TermixID: id}
			s.pullCred(cred, remoteCred, detail, id, remoteHosts, false)
			s.doc.PutAt(cred, remoteCred.UpdatedAt())
			s.credRID[cred.ID] = id
			s.mark(cred, credSnapL(cred))
			if cred.CredType == vault.CredKey && cred.PrivateKey == "" {
				s.res.Actions = append(s.res.Actions, Action{"credential", "note", cred.Name, "private key not readable (no host uses it): public only"})
			}
		})
	}
}

// bindAccount makes sure every Termix id in the vault belongs to the account
// being synced. Links from before accounts were recorded adopt this account;
// links to another account are dropped (in this copy of the document), so
// those entries are matched afresh instead of touching unrelated objects.
func (s *syncer) bindAccount() {
	if s.opts.Account == "" {
		return
	}
	for _, entry := range s.doc.Entries {
		switch {
		case entry.TermixID == 0 || entry.TermixAccount == s.opts.Account:
		case entry.TermixAccount == "":
			entry.TermixAccount = s.opts.Account
			s.res.Changed = !s.opts.DryRun || s.res.Changed
		default:
			entry.TermixID, entry.TermixAccount, entry.SyncBase, entry.SudoBase = 0, "", "", ""
			s.res.Changed = !s.opts.DryRun || s.res.Changed
		}
	}
}

// stampAccount records the account on links made during this sync.
func (s *syncer) stampAccount() {
	if s.opts.Account == "" || s.opts.DryRun {
		return
	}
	for _, entry := range s.doc.Entries {
		if entry.TermixID != 0 && entry.TermixAccount != s.opts.Account {
			entry.TermixAccount = s.opts.Account
			s.res.Changed = true
		}
	}
}

// massGone reports whether Termix lacks so many of the linked entries of a
// kind that deleting them locally is more likely a wiped or wrong server than
// real deletions. Then nothing is deleted unless Force (sync --prune).
func (s *syncer) massGone(kind vault.Kind, exists func(int) bool) (gone int, refuse bool) {
	linked := 0
	for _, entry := range s.doc.Live(kind) {
		if entry.TermixID != 0 {
			linked++
			if !exists(entry.TermixID) {
				gone++
			}
		}
	}
	return gone, !s.opts.Force && gone > 3 && gone*2 > linked
}

// guard applies massGone when deletions would be pulled, and says so.
func (s *syncer) guard(kind vault.Kind, plural string, exists func(int) bool) bool {
	if !s.opts.Prune || !s.pull {
		return false
	}
	gone, refuse := s.massGone(kind, exists)
	if refuse {
		s.res.Actions = append(s.res.Actions, Action{string(kind), "warn", "",
			fmt.Sprintf("%d linked %s are missing on Termix: not deleted here (sshvault sync --prune deletes them)", gone, plural)})
	}
	return refuse
}

// credUnlinked handles a vault credential with no counterpart on Termix.
func (s *syncer) credUnlinked(cred *vault.Entry) {
	if cred.TermixID != 0 { // was linked, remote gone
		if s.opts.Prune && s.pull && !s.keepCreds {
			s.act("credential", "delete local", cred.Name, "deleted on Termix", nil)
			s.local(func() { s.doc.Delete(cred.ID) })
		} else if !s.keepCreds {
			s.act("credential", "skip", cred.Name, "deleted on Termix; deletion sync is off", nil)
		}
		return
	}
	if !s.push || cred.NoSync {
		return
	}
	if cred.CredType == vault.CredKey && cred.PrivateKey == "" {
		s.act("credential", "skip", cred.Name, "public key only: add the private half first", nil)
		return
	}
	if cred.CredType == vault.CredPassword && cred.Password == "" {
		return
	}
	s.act("credential", "create remote", cred.Name, "", func() error {
		created, err := s.remote.CreateCredential(credBody(cred, true, false))
		if err != nil {
			return err
		}
		s.credRID[cred.ID] = created.ID()
		cred.TermixID = created.ID()
		s.res.Changed = true
		s.mark(cred, credSnapL(cred))
		return nil
	})
	if s.opts.DryRun {
		s.credRID[cred.ID] = -1
	}
}

// mergeCred reconciles a credential seen for the first time on both sides
// without destroying anything: Termix values win where present, and the
// vault only fills fields Termix has empty.
func (s *syncer) mergeCred(cred *vault.Entry, remoteCred, detail Obj, remoteID int, remoteHosts []Obj, why string) {
	if s.pull {
		s.act("credential", "update local", cred.Name, why, nil)
		s.local(func() { s.pullCred(cred, remoteCred, detail, remoteID, remoteHosts, true) })
	}
	if !s.push || s.opts.DryRun {
		s.local(func() { s.mark(cred, credSnapL(cred)) })
		return
	}
	if credSnapL(cred) != credSnapR(cred, remoteCred, detail) {
		_, secret := credDiff(cred, remoteCred, detail)
		s.act("credential", "update remote", cred.Name, "fill fields empty on Termix", func() error {
			if err := s.remote.UpdateCredential(remoteID, credBody(cred, secret, true)); err != nil {
				return err
			}
			s.mark(cred, credSnapL(cred))
			return nil
		})
		return
	}
	s.mark(cred, credSnapL(cred))
}

func credSnapL(cred *vault.Entry) string {
	pub, _ := vault.CanonicalPublicKey(cred.PublicKey)
	if cred.CredType == vault.CredPassword {
		pub = ""
	}
	return snap(cred.Name, cred.Folder, cred.Username, cred.Notes, sortedTags(cred.Tags), credAuth(cred), pub, cred.Password, cred.Passphrase)
}

// credSnapR is the remote view; secrets are only visible when detail was
// fetched, otherwise the local value stands in so they never look changed.
func credSnapR(cred *vault.Entry, remoteCred, detail Obj) string {
	pub, _ := vault.CanonicalPublicKey(remoteCred.Str("publicKey"))
	if remoteCred.Str("authType") == "password" {
		pub = "" // Termix keeps the old public key when a key becomes a password
	}
	password, keyPassphrase := cred.Password, cred.Passphrase
	if detail != nil {
		password, keyPassphrase = detail.Str("password"), detail.Str("keyPassword")
		if remoteCred.Str("authType") == "password" {
			keyPassphrase = cred.Passphrase
		} else {
			password = cred.Password
		}
	}
	return snap(remoteCred.Str("name"), remoteCred.Str("folder"), remoteCred.Str("username"), remoteCred.Str("description"),
		sortedTags(remoteCred.Tags()), remoteCred.Str("authType"), pub, password, keyPassphrase)
}

// credBody builds a credential write. fill omits empty values so a partial
// update never blanks something that is set on the server.
func credBody(cred *vault.Entry, withSecret, fill bool) map[string]any {
	body := map[string]any{"authType": credAuth(cred), "tags": nonNil(cred.Tags)}
	put := func(key, value string) {
		if value != "" || !fill {
			body[key] = value
		}
	}
	put("name", cred.Name)
	put("description", cred.Notes)
	put("folder", cred.Folder)
	put("username", cred.Username)
	if fill && len(cred.Tags) == 0 {
		delete(body, "tags")
	}
	if withSecret {
		if cred.CredType == vault.CredPassword {
			put("password", cred.Password)
		} else if cred.PrivateKey != "" {
			body["key"] = cred.PrivateKey
			if cred.Passphrase != "" {
				body["keyPassword"] = cred.Passphrase
			}
		}
	}
	return body
}

// credDiff compares everything we can see on both sides. secret reports a
// difference in key material or password (never printed).
func credDiff(cred *vault.Entry, remoteCred, detail Obj) (meta, secret bool) {
	meta = cred.Name != remoteCred.Str("name") || cred.Folder != remoteCred.Str("folder") ||
		cred.Username != remoteCred.Str("username") || cred.Notes != remoteCred.Str("description") ||
		!sameSet(cred.Tags, remoteCred.Tags()) || credAuth(cred) != remoteCred.Str("authType")
	if credAuth(cred) != remoteCred.Str("authType") {
		return meta, true // the type changed: the new secret must go along
	}
	switch cred.CredType {
	case vault.CredPassword:
		secret = detail != nil && detail.Str("password") != cred.Password
	default:
		if remotePub, ok := vault.CanonicalPublicKey(remoteCred.Str("publicKey")); ok && cred.PublicKey != "" {
			secret = !vault.SamePublic(remotePub, cred.PublicKey)
		}
		if detail != nil && cred.PrivateKey != "" && detail.Str("keyPassword") != cred.Passphrase {
			secret = true
		}
	}
	return
}

// pullCred copies Termix values into cred. It never discards local secret
// material: a private key is replaced only by a revealed key that matches the
// new remote public key. With fill, empty remote fields keep local values.
func (s *syncer) pullCred(cred *vault.Entry, remoteCred, detail Obj, remoteID int, remoteHosts []Obj, fill bool) {
	set := func(dst *string, value string) {
		if value != "" || !fill {
			*dst = value
		}
	}
	set(&cred.Name, remoteCred.Str("name"))
	set(&cred.Folder, remoteCred.Str("folder"))
	set(&cred.Username, remoteCred.Str("username"))
	set(&cred.Notes, remoteCred.Str("description"))
	if tags := remoteCred.Tags(); len(tags) > 0 || !fill {
		cred.Tags = tags
	}
	wasPassword := cred.CredType == vault.CredPassword
	if remoteCred.Str("authType") == "password" {
		if detail != nil && detail.Str("password") != "" {
			cred.SetType(vault.CredPassword) // the type changed on Termix and the password came along: drop the old key
		} else {
			cred.CredType = vault.CredPassword
		}
		if detail != nil {
			set(&cred.Password, detail.Str("password"))
		}
		return
	}
	defer func() { // turned into a key on Termix: drop the old password once the key is here
		if wasPassword && cred.PrivateKey != "" && vault.SamePublic(cred.PublicKey, remoteCred.Str("publicKey")) {
			cred.Password = ""
		}
	}()
	cred.CredType = vault.CredKey
	remotePassphrase := ""
	if detail != nil {
		remotePassphrase = detail.Str("keyPassword")
	}
	remotePub, remotePubOK := vault.CanonicalPublicKey(remoteCred.Str("publicKey"))
	switch {
	case !remotePubOK:
		// unusable remote key: keep whatever we have
	case cred.PublicKey == "" || !vault.SamePublic(cred.PublicKey, remotePub):
		passphrase := remotePassphrase
		if passphrase == "" {
			passphrase = cred.Passphrase
		}
		if key := s.revealKey(remoteID, remoteHosts, remotePub, passphrase); key != "" {
			cred.PrivateKey, cred.PublicKey, cred.Passphrase = key, remotePub, passphrase
		} else if cred.PrivateKey == "" {
			cred.PublicKey = remotePub // nothing to lose: public-only credential
		} else {
			s.res.Actions = append(s.res.Actions, Action{"credential", "warn", cred.Name, "key changed on Termix but its private half is not readable: kept the local key"})
		}
	default:
		if remotePassphrase != "" {
			cred.Passphrase = remotePassphrase
		}
	}
}

// ---------- hosts ----------

func (s *syncer) effUser(host *vault.Entry) string {
	if host.User != "" {
		return host.User
	}
	if cred := s.doc.Get(host.CredentialID); cred != nil && !cred.Deleted {
		return cred.Username
	}
	return ""
}

func port(p int) int {
	if p == 0 {
		return 22
	}
	return p
}

// safeRemoteHost reports whether a Termix host may be imported: its address
// and user end up in the ssh config, so anything unusual is refused.
func safeRemoteHost(remoteHost Obj) (bool, string) {
	if !vault.ValidHostname(remoteHost.Str("ip")) {
		return false, "unsafe or empty address"
	}
	if user := remoteHost.Str("username"); user != "" && !vault.ValidUser(user) {
		return false, "unsafe user name"
	}
	if proxy := remoteSocks(remoteHost); proxy != "" && !vault.ValidSocks5(proxy) {
		return false, "unsafe SOCKS5 proxy"
	}
	return true, ""
}

func (s *syncer) hosts(remoteHosts []Obj) {
	byID := map[int]Obj{}
	for _, remoteHost := range remoteHosts {
		byID[remoteHost.ID()] = remoteHost
		s.remoteHosts[remoteHost.ID()] = remoteHost
	}
	s.keepHosts = s.guard(vault.KindHost, "hosts", func(id int) bool { return byID[id] != nil })
	live := s.doc.Live(vault.KindHost)
	taken := s.linkHosts(live, remoteHosts, byID)
	s.hostTombstones(byID, taken)

	// A1: create whatever is missing on either side (jump hosts come later).
	for _, host := range live {
		s.hostUnlinked(host)
	}
	if s.pull {
		s.createLocalHosts(remoteHosts, taken)
	}

	// A2: reconcile every linked pair, jump hosts included.
	for _, host := range s.doc.Live(vault.KindHost) {
		s.reconcileHost(host)
	}
}

// linkHosts pairs vault hosts with Termix ones: by stored id, then by exact
// name and address, then by address, port and user. It returns the Termix
// ids that are taken.
func (s *syncer) linkHosts(live []*vault.Entry, remoteHosts []Obj, byID map[int]Obj) map[int]bool {
	taken := map[int]bool{}
	for _, host := range live {
		if host.TermixID != 0 && byID[host.TermixID] != nil {
			s.hostRID[host.ID] = host.TermixID
			taken[host.TermixID] = true
		}
	}
	link := func(host *vault.Entry, remoteHost Obj) {
		id := remoteHost.ID()
		s.hostRID[host.ID] = id
		taken[id] = true
		s.local(func() { host.TermixID = id })
	}
	linkable := func(host *vault.Entry) bool {
		return s.hostRID[host.ID] == 0 && host.TermixID == 0 && host.Hostname != ""
	}
	// exact name and address first: a name alone is not enough, since the
	// first sync adopts the Termix address and uploads the local sudo
	// password, which must not go to a different machine of the same name
	for _, host := range live {
		if !linkable(host) {
			continue
		}
		for _, remoteHost := range remoteHosts {
			if taken[remoteHost.ID()] || remoteHost.Str("name") != host.Name {
				continue
			}
			if !strings.EqualFold(remoteHost.Str("ip"), host.Hostname) {
				s.act("host", "note", host.Name, "a Termix host has this name but another address: not linked", nil)
				continue
			}
			link(host, remoteHost)
			break
		}
	}
	for _, host := range live { // ... then same address/port/user
		if !linkable(host) {
			continue
		}
		for _, remoteHost := range remoteHosts {
			sameTarget := remoteHost.Str("ip") == host.Hostname && remoteHost.Int("port") == port(host.Port) &&
				remoteHost.Str("username") == s.effUser(host)
			if !taken[remoteHost.ID()] && sameTarget {
				link(host, remoteHost)
				break
			}
		}
	}
	return taken
}

// hostTombstones handles hosts deleted in the vault that still exist on
// Termix; their Termix ids are marked as taken.
func (s *syncer) hostTombstones(byID map[int]Obj, taken map[int]bool) {
	for _, host := range s.doc.Entries {
		if host.Kind != vault.KindHost || !host.Deleted || host.TermixID == 0 || byID[host.TermixID] == nil {
			continue
		}
		taken[host.TermixID] = true
		if s.opts.Prune && s.push {
			id := host.TermixID
			s.act("host", "delete remote", host.Name, "deleted locally", func() error { return s.remote.DeleteHost(id) })
		} else {
			s.act("host", "keep remote", host.Name, "deleted locally; deletion sync is off", nil)
		}
	}
}

// hostUnlinked handles a live vault host with no counterpart on Termix: it
// was deleted there, or it is created there.
func (s *syncer) hostUnlinked(host *vault.Entry) {
	if s.hostRID[host.ID] != 0 {
		return
	}
	if host.TermixID != 0 { // was linked, remote gone
		if s.opts.Prune && s.pull && !s.keepHosts {
			s.act("host", "delete local", host.Name, "deleted on Termix", nil)
			s.local(func() { s.doc.Delete(host.ID) })
		} else if !s.keepHosts {
			s.act("host", "skip", host.Name, "deleted on Termix; deletion sync is off", nil)
		}
		return
	}
	if !s.push || host.Hostname == "" {
		return // pattern-only entries are ssh-config only
	}
	user := s.effUser(host)
	if user == "" {
		s.act("host", "skip", host.Name, "no user: set one on the host or its credential", nil)
		return
	}
	s.act("host", "create remote", host.Name, "", func() error {
		created, err := s.remote.CreateHost(s.newHostBody(host, user))
		if err != nil {
			return err
		}
		s.hostRID[host.ID] = created.ID()
		host.TermixID = created.ID()
		s.remoteHosts[created.ID()] = created
		s.res.Changed = true
		return nil
	})
	if s.opts.DryRun {
		s.hostRID[host.ID] = -1
	}
}

// createLocalHosts adds the Termix hosts no vault entry is linked to.
func (s *syncer) createLocalHosts(remoteHosts []Obj, taken map[int]bool) {
	credByRemote := s.revMap(s.credRID)
	for _, remoteHost := range remoteHosts {
		if taken[remoteHost.ID()] {
			continue
		}
		if ok, why := safeRemoteHost(remoteHost); !ok {
			s.act("host", "skip", remoteHost.Str("name"), "Termix host refused: "+why, nil)
			continue
		}
		id := remoteHost.ID()
		s.act("host", "create local", remoteHost.Str("name"), "", nil)
		s.local(func() {
			host := &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, TermixID: id}
			s.applyHost(host, remoteHost, credByRemote, false)
			s.doc.PutAt(host, remoteHost.UpdatedAt())
			s.hostRID[host.ID] = id
		})
	}
}

// reconcileHost brings a linked vault host and its Termix host in line.
func (s *syncer) reconcileHost(host *vault.Entry) {
	remoteID := s.hostRID[host.ID]
	remoteHost := s.remoteHosts[remoteID]
	if remoteID <= 0 || remoteHost == nil {
		return
	}
	remoteTime := remoteHost.UpdatedAt()
	localSnap, remoteSnap := s.hostSnapL(host), s.hostSnapR(remoteHost)
	if localSnap == remoteSnap {
		s.mark(host, localSnap)
		return
	}
	dir, why := s.decide(host, localSnap, remoteSnap, remoteTime)
	switch {
	case dir == "push" && s.push:
		s.act("host", "update remote", host.Name, why, func() error { return s.pushHost(host, remoteHost, remoteID, false) })
	case dir == "pull" && s.pull:
		if ok, reason := safeRemoteHost(remoteHost); !ok {
			s.act("host", "skip", host.Name, "Termix host refused: "+reason, nil)
			return
		}
		s.act("host", "update local", host.Name, why, nil)
		s.local(func() {
			s.applyHost(host, remoteHost, s.revMap(s.credRID), false)
			host.UpdatedAt = vault.NotAfterNow(remoteTime)
			s.mark(host, s.hostSnapL(host))
		})
	case dir == "merge":
		s.mergeHost(host, remoteHost, remoteID, why)
	case dir != "":
		s.act("host", "skip", host.Name, why+" (direction forbids)", nil)
	}
}

// revMap inverts a vault ID -> Termix id map to Termix id -> live entry.
func (s *syncer) revMap(remoteIDs map[string]int) map[int]*vault.Entry {
	out := map[int]*vault.Entry{}
	for vaultID, remoteID := range remoteIDs {
		if entry := s.doc.Get(vaultID); entry != nil && !entry.Deleted && remoteID > 0 {
			out[remoteID] = entry
		}
	}
	return out
}

func (s *syncer) pushHost(host *vault.Entry, remoteHost Obj, remoteID int, fill bool) error {
	s.fillHost(remoteHost, host, fill)
	if err := s.remote.UpdateHost(remoteID, remoteHost); err != nil {
		return err
	}
	s.mark(host, s.hostSnapL(host))
	return nil
}

func (s *syncer) mergeHost(host *vault.Entry, remoteHost Obj, remoteID int, why string) {
	if s.pull {
		if ok, reason := safeRemoteHost(remoteHost); !ok {
			s.act("host", "skip", host.Name, "Termix host refused: "+reason, nil)
			return
		}
		s.act("host", "update local", host.Name, why, nil)
		s.local(func() { s.applyHost(host, remoteHost, s.revMap(s.credRID), true) })
	}
	if !s.push || s.opts.DryRun {
		s.local(func() { s.mark(host, s.hostSnapL(host)) })
		return
	}
	if s.hostSnapL(host) != s.hostSnapR(remoteHost) {
		s.act("host", "update remote", host.Name, "fill fields empty on Termix", func() error {
			return s.pushHost(host, remoteHost, remoteID, true)
		})
		return
	}
	s.mark(host, s.hostSnapL(host))
}

func (s *syncer) credRemoteID(host *vault.Entry) int {
	if host.CredentialID == "" {
		return 0
	}
	return s.credRID[host.CredentialID]
}

func (s *syncer) jumpWant(host *vault.Entry) int {
	if host.JumpHost == "" {
		return 0
	}
	return s.hostRID[host.JumpHost]
}

// The SOCKS5 proxy only joins a snapshot when set, so hosts without one keep
// the snapshots stored before proxies were synced.
func (s *syncer) hostSnapL(host *vault.Entry) string {
	parts := []string{host.Name, host.Hostname, strconv.Itoa(port(host.Port)), s.effUser(host), host.Folder, host.Notes,
		sortedTags(host.Tags), strconv.Itoa(s.credRemoteID(host)), strconv.Itoa(s.jumpWant(host))}
	if host.Socks5 != "" {
		parts = append(parts, host.Socks5)
	}
	return snap(parts...)
}

func (s *syncer) hostSnapR(remoteHost Obj) string {
	cred := 0
	if remoteHost.Str("authType") == "credential" {
		cred = remoteHost.Int("credentialId")
	}
	jump := remoteHost.JumpHostID()
	if jump != 0 && s.hostByRemote(jump) == nil {
		jump = 0 // a jump through a host we do not track is not ours to manage
	}
	parts := []string{remoteHost.Str("name"), remoteHost.Str("ip"), strconv.Itoa(remoteHost.Int("port")), remoteHost.Str("username"),
		remoteHost.Str("folder"), remoteHost.Str("notes"), sortedTags(remoteHost.Tags()), strconv.Itoa(cred), strconv.Itoa(jump)}
	if proxy := remoteSocks(remoteHost); proxy != "" {
		parts = append(parts, proxy)
	}
	return snap(parts...)
}

// remoteSocks is a Termix host's SOCKS5 proxy as "host:port", or "" when it
// does not use one. (Proxy chains and proxy logins are not synced.)
func remoteSocks(remoteHost Obj) string {
	on, _ := remoteHost["useSocks5"].(bool)
	if num(remoteHost["useSocks5"]) == 1 {
		on = true
	}
	proxyHost := remoteHost.Str("socks5Host")
	if !on || proxyHost == "" {
		return ""
	}
	proxyPort := remoteHost.Int("socks5Port")
	if proxyPort == 0 {
		proxyPort = 1080
	}
	return net.JoinHostPort(proxyHost, strconv.Itoa(proxyPort))
}

// setSocks writes a vault host's SOCKS5 proxy onto a Termix host body.
func setSocks(body map[string]any, proxy string) {
	proxyHost, proxyPort, _ := net.SplitHostPort(proxy)
	portNum, _ := strconv.Atoi(proxyPort)
	body["useSocks5"], body["socks5Host"], body["socks5Port"] = true, proxyHost, portNum
}

func (s *syncer) hostByRemote(remoteID int) *vault.Entry { return s.revMap(s.hostRID)[remoteID] }

func (s *syncer) newHostBody(host *vault.Entry, user string) map[string]any {
	body := map[string]any{"name": host.Name, "ip": host.Hostname, "port": port(host.Port), "username": user,
		"folder": host.Folder, "tags": nonNil(host.Tags), "notes": host.Notes, "authType": "none"}
	if id := s.credRemoteID(host); id > 0 {
		body["authType"], body["credentialId"] = "credential", id
	}
	if host.Socks5 != "" {
		setSocks(body, host.Socks5)
	}
	return body
}

// fillHost writes the vault's view onto the full remote object. With fill,
// empty vault values never overwrite what is on the server.
func (s *syncer) fillHost(remoteHost Obj, host *vault.Entry, fill bool) {
	set := func(key, value string) {
		if value != "" || !fill {
			remoteHost[key] = value
		}
	}
	set("name", host.Name)
	set("ip", host.Hostname)
	remoteHost["port"] = port(host.Port)
	set("username", s.effUser(host))
	set("folder", host.Folder)
	set("notes", host.Notes)
	if len(host.Tags) > 0 || !fill {
		remoteHost["tags"] = nonNil(host.Tags)
	}
	if id := s.credRemoteID(host); id > 0 {
		remoteHost["authType"], remoteHost["credentialId"] = "credential", id
	} else if remoteHost.Str("authType") == "credential" && !fill {
		remoteHost["authType"] = "none"
		delete(remoteHost, "credentialId")
	}
	if want := s.jumpWant(host); want > 0 {
		remoteHost["jumpHosts"] = []any{map[string]any{"hostId": want}}
	} else if !fill && remoteHost.JumpHostID() != 0 {
		remoteHost["jumpHosts"] = []any{}
	}
	if host.Socks5 != "" && host.Socks5 != remoteSocks(remoteHost) {
		setSocks(remoteHost, host.Socks5)
		remoteHost.MarkOwned("socks5")
	} else if host.Socks5 == "" && !fill && remoteSocks(remoteHost) != "" {
		remoteHost["useSocks5"] = false
		remoteHost.MarkOwned("socks5")
	}
}

func (s *syncer) applyHost(host *vault.Entry, remoteHost Obj, credByRemote map[int]*vault.Entry, fill bool) {
	set := func(dst *string, value string) {
		if value != "" || !fill {
			*dst = value
		}
	}
	set(&host.Name, remoteHost.Str("name"))
	set(&host.Hostname, remoteHost.Str("ip"))
	set(&host.User, remoteHost.Str("username"))
	set(&host.Folder, remoteHost.Str("folder"))
	set(&host.Notes, remoteHost.Str("notes"))
	set(&host.Socks5, remoteSocks(remoteHost))
	if remotePort := remoteHost.Int("port"); remotePort != 0 {
		host.Port = remotePort
		if remotePort == 22 {
			host.Port = 0
		}
	}
	if tags := remoteHost.Tags(); len(tags) > 0 || !fill {
		host.Tags = tags
	}
	hostByRemote := s.revMap(s.hostRID)
	if remoteJump := remoteHost.JumpHostID(); remoteJump != 0 {
		if jump := hostByRemote[remoteJump]; jump != nil && jump.ID != host.ID && !s.jumpCycle(host, jump) {
			host.JumpHost = jump.ID
		}
	} else if !fill {
		host.JumpHost = ""
	}
	switch remoteHost.Str("authType") {
	case "credential":
		if cred := credByRemote[remoteHost.Int("credentialId")]; cred != nil {
			host.CredentialID = cred.ID
		}
	case "password", "key":
		if host.CredentialID != "" {
			return // inline auth was already imported
		}
		s.importInlineAuth(host, remoteHost)
	}
}

// importInlineAuth stores the auth a Termix host carries itself (not through
// a credential) as a vault credential that is never synced back.
func (s *syncer) importInlineAuth(host *vault.Entry, remoteHost Obj) {
	cred := &vault.Entry{ID: uuid.NewString(), Kind: vault.KindCredential, Name: host.Name + " (termix inline)",
		Username: host.User, NoSync: true, CredType: vault.CredPassword}
	if remoteHost.Str("authType") == "key" {
		cred.CredType = vault.CredKey
		cred.PrivateKey, _ = s.remote.RevealHostSecret(remoteHost.ID(), "key")
		cred.Passphrase, _ = s.remote.RevealHostSecret(remoteHost.ID(), "keyPassword")
		if cred.PrivateKey != "" {
			cred.PublicKey, _ = vault.PublicFromPrivate([]byte(cred.PrivateKey), cred.Passphrase)
		}
	} else {
		cred.Password, _ = s.remote.RevealHostSecret(remoteHost.ID(), "password")
	}
	s.doc.Put(cred)
	host.CredentialID = cred.ID
}

// jumpCycle reports whether making host jump through jump would create a loop.
func (s *syncer) jumpCycle(host, jump *vault.Entry) bool {
	for i, hop := 0, jump; hop != nil && i < 32; i++ {
		if hop.ID == host.ID {
			return true
		}
		hop = s.doc.Get(hop.JumpHost)
	}
	return false
}

// sudo syncs each linked host's sudo password with the Termix host's
// sudoPassword. The value is only read from Termix for linked hosts, and an
// empty local value never clears a remote one.
func (s *syncer) sudo(remoteHosts []Obj) {
	byID := map[int]Obj{}
	for _, remoteHost := range remoteHosts {
		byID[remoteHost.ID()] = remoteHost
	}
	for _, host := range s.doc.Live(vault.KindHost) {
		remoteID := s.hostRID[host.ID]
		if remoteHost := byID[remoteID]; remoteHost != nil {
			s.sudoHost(host, remoteHost, remoteID)
		}
	}
}

func sudoHash(password string) string {
	if password == "" {
		return ""
	}
	return snap(password)
}

// sudoHost syncs the sudo password of one linked host.
func (s *syncer) sudoHost(host *vault.Entry, remoteHost Obj, remoteID int) {
	remotePassword := ""
	if has, _ := remoteHost["hasSudoPassword"].(bool); has {
		revealed, err := s.remote.RevealHostSecret(remoteID, "sudoPassword")
		if err != nil {
			return
		}
		remotePassword = revealed
	}
	localHash, remoteHash := sudoHash(host.SudoPassword), sudoHash(remotePassword)
	if localHash == remoteHash {
		if host.SudoBase != localHash {
			s.local(func() { host.SudoBase = localHash })
		}
		return
	}
	var dir, why string
	localChanged, remoteChanged := localHash != host.SudoBase, remoteHash != host.SudoBase
	switch {
	case host.SudoBase == "" && host.SudoPassword != "" && remotePassword == "":
		dir, why = "push", "sudo password only in the vault"
	case host.SudoBase == "":
		dir, why = "pull", "sudo password found on Termix"
	case localChanged && !remoteChanged:
		dir, why = "push", "changed in the vault"
	case !localChanged && remoteChanged:
		dir, why = "pull", "changed on Termix"
	default:
		dir, why = "push", "changed on both sides: vault wins"
	}
	switch {
	case dir == "push" && s.push && host.SudoPassword != "":
		s.act("sudo password", "update remote", host.Name, why, func() error {
			remoteHost["sudoPassword"] = host.SudoPassword
			if err := s.remote.UpdateHost(remoteID, remoteHost); err != nil {
				return err
			}
			host.SudoBase = localHash
			s.res.Changed = true
			return nil
		})
	case dir == "pull" && s.pull && remotePassword != "":
		s.act("sudo password", "update local", host.Name, why, nil)
		s.local(func() { host.SudoPassword, host.SudoBase = remotePassword, remoteHash })
	}
}
