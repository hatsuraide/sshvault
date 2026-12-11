package termix

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
	s := fmt.Sprintf("%-10s %-14s %s", a.Kind, a.Verb, a.Name)
	if a.Detail != "" {
		s += "  (" + a.Detail + ")"
	}
	return s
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
	doc  *vault.Document
	r    Remote
	o    Options
	push bool
	pull bool
	res  *Result

	keepCreds, keepHosts bool // too many linked entries gone on Termix: no local deletes

	credRID map[string]int // vault credential ID -> Termix credential id
	hostRID map[string]int // vault host ID -> Termix host id
	rhosts  map[int]Obj
}

// Sync reconciles doc with the remote Termix account.
func Sync(doc *vault.Document, r Remote, o Options) (*Result, error) {
	s := &syncer{doc: doc, r: r, o: o, res: &Result{}, credRID: map[string]int{}, hostRID: map[string]int{},
		rhosts: map[int]Obj{}}
	s.push, s.pull = o.Direction != "pull", o.Direction != "push"
	creds, err := r.ListCredentials()
	if err != nil {
		return nil, err
	}
	hosts, err := r.ListHosts()
	if err != nil {
		return nil, err
	}
	var ssh []Obj
	for _, h := range hosts {
		if ct := h.Str("connectionType"); ct == "" || ct == "ssh" {
			ssh = append(ssh, h)
		}
	}
	if !o.DryRun && doc.DropDangling() {
		s.res.Changed = true // references to deleted entries were cleared
	}
	s.bindAccount()
	s.credentials(creds, ssh)
	s.hosts(ssh)
	if !o.DryRun { // hosts created or edited above: look again so sudo passwords follow in the same run
		if fresh, err := r.ListHosts(); err == nil {
			ssh = ssh[:0]
			for _, h := range fresh {
				if ct := h.Str("connectionType"); ct == "" || ct == "ssh" {
					ssh = append(ssh, h)
				}
			}
		}
	}
	s.sudo(ssh)
	s.stampAccount()
	return s.res, nil
}

func (s *syncer) act(kind, verb, name, detail string, fn func() error) {
	s.res.Actions = append(s.res.Actions, Action{kind, verb, name, detail})
	if s.o.DryRun || fn == nil {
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
	if !s.o.DryRun {
		fn()
		s.res.Changed = true
	}
}

// ---------- change tracking ----------

func snap(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:8])
}

func sortedTags(t []string) string {
	t = append([]string{}, t...)
	sort.Strings(t)
	return strings.Join(t, ",")
}

// decide says which side to take when content differs. base is the snapshot
// from the last time both sides agreed; whichever side's content moved away
// from it has changed. Only when both changed (a real conflict) does the newer
// timestamp decide.
func (s *syncer) decide(e *vault.Entry, ls, rs string, remoteT time.Time) (dir, why string) {
	if e.SyncBase == "" {
		return "merge", "first sync of this entry: adopting Termix values, filling gaps"
	}
	lc, rc := ls != e.SyncBase, rs != e.SyncBase
	switch {
	case lc && !rc:
		return "push", "changed in the vault"
	case !lc && rc:
		return "pull", "changed on Termix"
	case lc && rc:
		if e.UpdatedAt.After(remoteT) {
			return "push", "changed on both sides: vault is newer"
		}
		return "pull", "changed on both sides: Termix is newer"
	}
	return "", ""
}

// mark records the content both sides now share.
func (s *syncer) mark(e *vault.Entry, base string) {
	if e.SyncBase != base {
		s.local(func() { e.SyncBase = base })
	}
}

func sameSet(a, b []string) bool {
	a, b = append([]string{}, a...), append([]string{}, b...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

func nonNil(t []string) []string {
	if t == nil {
		return []string{}
	}
	return t
}

// ---------- credentials ----------

func credAuth(e *vault.Entry) string {
	if e.CredType == vault.CredPassword {
		return "password"
	}
	return "key"
}

// revealKey reads a credential's private key through a host that uses it and
// accepts it only if it matches wantPub (so a transient error or a wrong key
// can never replace good local material).
func (s *syncer) revealKey(credID int, rhosts []Obj, wantPub, passphrase string) string {
	for _, h := range rhosts {
		if h.Str("authType") != "credential" || h.Int("credentialId") != credID {
			continue
		}
		k, err := s.r.RevealHostSecret(h.ID(), "key")
		if err != nil || k == "" {
			continue
		}
		pub, err := vault.PublicFromPrivate([]byte(k), passphrase)
		if err == nil && (wantPub == "" || vault.SamePublic(pub, wantPub)) {
			return k
		}
	}
	return ""
}

func (s *syncer) credentials(rcreds, rhosts []Obj) {
	byID := map[int]Obj{}
	for _, c := range rcreds {
		byID[c.ID()] = c
	}
	s.keepCreds = s.guard(vault.KindCredential, "credentials", func(id int) bool { return byID[id] != nil })
	taken := map[int]bool{}
	live := s.doc.Live(vault.KindCredential)
	for _, e := range live { // link by stored id
		if e.TermixID != 0 && byID[e.TermixID] != nil {
			s.credRID[e.ID] = e.TermixID
			taken[e.TermixID] = true
		}
	}
	for _, e := range live { // then by exact name
		if s.credRID[e.ID] != 0 || e.TermixID != 0 {
			continue
		}
		for _, c := range rcreds {
			if !taken[c.ID()] && c.Str("name") == e.Name {
				s.credRID[e.ID] = c.ID()
				taken[c.ID()] = true
				id := c.ID()
				s.local(func() { e.TermixID = id })
				break
			}
		}
	}
	for _, e := range s.doc.Entries { // tombstones
		if e.Kind != vault.KindCredential || !e.Deleted || e.TermixID == 0 {
			continue
		}
		if byID[e.TermixID] != nil {
			taken[e.TermixID] = true
			if s.o.Prune && s.push {
				id := e.TermixID
				s.act("credential", "delete remote", e.Name, "deleted locally", func() error { return s.r.DeleteCredential(id) })
			} else {
				s.act("credential", "keep remote", e.Name, "deleted locally; deletion sync is off", nil)
			}
		}
	}

	for _, e := range live {
		rid := s.credRID[e.ID]
		if rid == 0 {
			s.credUnlinked(e)
			continue
		}
		rc := byID[rid]
		var detail Obj
		if rid > 0 && (e.CredType == vault.CredPassword || s.pull) {
			if d, err := s.r.GetCredential(rid); err == nil {
				detail = d
			}
		}
		remoteT := rc.UpdatedAt()
		ls, rs := credSnapL(e), credSnapR(e, rc, detail)
		if ls == rs {
			s.mark(e, ls)
			continue
		}
		_, secret := credDiff(e, rc, detail)
		dir, why := s.decide(e, ls, rs, remoteT)
		ent := e
		switch {
		case dir == "push" && s.push:
			s.act("credential", "update remote", e.Name, why, func() error {
				if err := s.r.UpdateCredential(rid, credBody(ent, secret, false)); err != nil {
					return err
				}
				s.mark(ent, credSnapL(ent))
				return nil
			})
		case dir == "pull" && s.pull:
			s.act("credential", "update local", e.Name, why, nil)
			s.local(func() {
				s.pullCred(ent, rc, detail, rid, rhosts, false)
				ent.UpdatedAt = vault.NotAfterNow(remoteT)
				s.mark(ent, credSnapL(ent))
			})
		case dir == "merge":
			s.mergeCred(e, rc, detail, rid, rhosts, why)
		case dir != "":
			s.act("credential", "skip", e.Name, why+" (direction forbids)", nil)
		}
	}

	if !s.pull {
		return
	}
	for _, c := range rcreds { // remote-only credentials
		if taken[c.ID()] {
			continue
		}
		rc, id := c, c.ID()
		s.act("credential", "create local", rc.Str("name"), "", nil)
		s.local(func() {
			detail, _ := s.r.GetCredential(id)
			e := &vault.Entry{ID: uuid.NewString(), Kind: vault.KindCredential, TermixID: id}
			s.pullCred(e, rc, detail, id, rhosts, false)
			s.doc.PutAt(e, rc.UpdatedAt())
			s.credRID[e.ID] = id
			s.mark(e, credSnapL(e))
			if e.CredType == vault.CredKey && e.PrivateKey == "" {
				s.res.Actions = append(s.res.Actions, Action{"credential", "note", e.Name, "private key not readable (no host uses it): public only"})
			}
		})
	}
}

// bindAccount makes sure every Termix id in the vault belongs to the account
// being synced. Links from before accounts were recorded adopt this account;
// links to another account are dropped (in this copy of the document), so
// those entries are matched afresh instead of touching unrelated objects.
func (s *syncer) bindAccount() {
	if s.o.Account == "" {
		return
	}
	for _, e := range s.doc.Entries {
		switch {
		case e.TermixID == 0 || e.TermixAccount == s.o.Account:
		case e.TermixAccount == "":
			e.TermixAccount = s.o.Account
			s.res.Changed = !s.o.DryRun || s.res.Changed
		default:
			e.TermixID, e.TermixAccount, e.SyncBase, e.SudoBase = 0, "", "", ""
			s.res.Changed = !s.o.DryRun || s.res.Changed
		}
	}
}

// stampAccount records the account on links made during this sync.
func (s *syncer) stampAccount() {
	if s.o.Account == "" || s.o.DryRun {
		return
	}
	for _, e := range s.doc.Entries {
		if e.TermixID != 0 && e.TermixAccount != s.o.Account {
			e.TermixAccount = s.o.Account
			s.res.Changed = true
		}
	}
}

// massGone reports whether Termix lacks so many of the linked entries of a
// kind that deleting them locally is more likely a wiped or wrong server than
// real deletions. Then nothing is deleted unless Force (sync --prune).
func (s *syncer) massGone(kind vault.Kind, exists func(int) bool) (gone int, refuse bool) {
	linked := 0
	for _, e := range s.doc.Live(kind) {
		if e.TermixID != 0 {
			linked++
			if !exists(e.TermixID) {
				gone++
			}
		}
	}
	return gone, !s.o.Force && gone > 3 && gone*2 > linked
}

// guard applies massGone when deletions would be pulled, and says so.
func (s *syncer) guard(kind vault.Kind, plural string, exists func(int) bool) bool {
	if !s.o.Prune || !s.pull {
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
func (s *syncer) credUnlinked(e *vault.Entry) {
	if e.TermixID != 0 { // was linked, remote gone
		if s.o.Prune && s.pull && !s.keepCreds {
			s.act("credential", "delete local", e.Name, "deleted on Termix", nil)
			s.local(func() { s.doc.Delete(e.ID) })
		} else if !s.keepCreds {
			s.act("credential", "skip", e.Name, "deleted on Termix; deletion sync is off", nil)
		}
		return
	}
	if !s.push || e.NoSync {
		return
	}
	if e.CredType == vault.CredKey && e.PrivateKey == "" {
		s.act("credential", "skip", e.Name, "public key only: add the private half first", nil)
		return
	}
	if e.CredType == vault.CredPassword && e.Password == "" {
		return
	}
	ent := e
	s.act("credential", "create remote", e.Name, "", func() error {
		c, err := s.r.CreateCredential(credBody(ent, true, false))
		if err != nil {
			return err
		}
		s.credRID[ent.ID] = c.ID()
		ent.TermixID = c.ID()
		s.res.Changed = true
		s.mark(ent, credSnapL(ent))
		return nil
	})
	if s.o.DryRun {
		s.credRID[e.ID] = -1
	}
}

// mergeCred reconciles a credential seen for the first time on both sides
// without destroying anything: Termix values win where present, and the
// vault only fills fields Termix has empty.
func (s *syncer) mergeCred(e *vault.Entry, rc, detail Obj, rid int, rhosts []Obj, why string) {
	if s.pull {
		s.act("credential", "update local", e.Name, why, nil)
		s.local(func() { s.pullCred(e, rc, detail, rid, rhosts, true) })
	}
	if !s.push || s.o.DryRun {
		s.local(func() { s.mark(e, credSnapL(e)) })
		return
	}
	if credSnapL(e) != credSnapR(e, rc, detail) {
		ent := e
		_, secret := credDiff(e, rc, detail)
		s.act("credential", "update remote", e.Name, "fill fields empty on Termix", func() error {
			if err := s.r.UpdateCredential(rid, credBody(ent, secret, true)); err != nil {
				return err
			}
			s.mark(ent, credSnapL(ent))
			return nil
		})
		return
	}
	s.mark(e, credSnapL(e))
}

func credSnapL(e *vault.Entry) string {
	pub, _ := vault.CanonicalPublicKey(e.PublicKey)
	if e.CredType == vault.CredPassword {
		pub = ""
	}
	return snap(e.Name, e.Folder, e.Username, e.Notes, sortedTags(e.Tags), credAuth(e), pub, e.Password, e.Passphrase)
}

// credSnapR is the remote view; secrets are only visible when detail was
// fetched, otherwise the local value stands in so they never look changed.
func credSnapR(e *vault.Entry, rc, detail Obj) string {
	pub, _ := vault.CanonicalPublicKey(rc.Str("publicKey"))
	if rc.Str("authType") == "password" {
		pub = "" // Termix keeps the old public key when a key becomes a password
	}
	pw, pp := e.Password, e.Passphrase
	if detail != nil {
		pw, pp = detail.Str("password"), detail.Str("keyPassword")
		if rc.Str("authType") == "password" {
			pp = e.Passphrase
		} else {
			pw = e.Password
		}
	}
	return snap(rc.Str("name"), rc.Str("folder"), rc.Str("username"), rc.Str("description"), sortedTags(rc.Tags()), rc.Str("authType"), pub, pw, pp)
}

// credBody builds a credential write. fill omits empty values so a partial
// update never blanks something that is set on the server.
func credBody(e *vault.Entry, withSecret, fill bool) map[string]any {
	b := map[string]any{"authType": credAuth(e), "tags": nonNil(e.Tags)}
	put := func(k, v string) {
		if v != "" || !fill {
			b[k] = v
		}
	}
	put("name", e.Name)
	put("description", e.Notes)
	put("folder", e.Folder)
	put("username", e.Username)
	if fill && len(e.Tags) == 0 {
		delete(b, "tags")
	}
	if withSecret {
		if e.CredType == vault.CredPassword {
			put("password", e.Password)
		} else if e.PrivateKey != "" {
			b["key"] = e.PrivateKey
			if e.Passphrase != "" {
				b["keyPassword"] = e.Passphrase
			}
		}
	}
	return b
}

// credDiff compares everything we can see on both sides. secret reports a
// difference in key material or password (never printed).
func credDiff(e *vault.Entry, rc, detail Obj) (meta, secret bool) {
	meta = e.Name != rc.Str("name") || e.Folder != rc.Str("folder") || e.Username != rc.Str("username") ||
		e.Notes != rc.Str("description") || !sameSet(e.Tags, rc.Tags()) || credAuth(e) != rc.Str("authType")
	if credAuth(e) != rc.Str("authType") {
		return meta, true // the type changed: the new secret must go along
	}
	switch e.CredType {
	case vault.CredPassword:
		secret = detail != nil && detail.Str("password") != e.Password
	default:
		if rp, ok := vault.CanonicalPublicKey(rc.Str("publicKey")); ok && e.PublicKey != "" {
			secret = !vault.SamePublic(rp, e.PublicKey)
		}
		if detail != nil && e.PrivateKey != "" && detail.Str("keyPassword") != e.Passphrase {
			secret = true
		}
	}
	return
}

// pullCred copies Termix values into e. It never discards local secret
// material: a private key is replaced only by a revealed key that matches the
// new remote public key. With fill, empty remote fields keep local values.
func (s *syncer) pullCred(e *vault.Entry, rc, detail Obj, rid int, rhosts []Obj, fill bool) {
	set := func(dst *string, v string) {
		if v != "" || !fill {
			*dst = v
		}
	}
	set(&e.Name, rc.Str("name"))
	set(&e.Folder, rc.Str("folder"))
	set(&e.Username, rc.Str("username"))
	set(&e.Notes, rc.Str("description"))
	if t := rc.Tags(); len(t) > 0 || !fill {
		e.Tags = t
	}
	wasPassword := e.CredType == vault.CredPassword
	if rc.Str("authType") == "password" {
		if detail != nil && detail.Str("password") != "" {
			e.SetType(vault.CredPassword) // the type changed on Termix and the password came along: drop the old key
		} else {
			e.CredType = vault.CredPassword
		}
		if detail != nil {
			set(&e.Password, detail.Str("password"))
		}
		return
	}
	defer func() { // turned into a key on Termix: drop the old password once the key is here
		if wasPassword && e.PrivateKey != "" && vault.SamePublic(e.PublicKey, rc.Str("publicKey")) {
			e.Password = ""
		}
	}()
	e.CredType = vault.CredKey
	remotePass := ""
	if detail != nil {
		remotePass = detail.Str("keyPassword")
	}
	rpub, rok := vault.CanonicalPublicKey(rc.Str("publicKey"))
	switch {
	case !rok:
		// unusable remote key: keep whatever we have
	case e.PublicKey == "" || !vault.SamePublic(e.PublicKey, rpub):
		pass := remotePass
		if pass == "" {
			pass = e.Passphrase
		}
		if k := s.revealKey(rid, rhosts, rpub, pass); k != "" {
			e.PrivateKey, e.PublicKey, e.Passphrase = k, rpub, pass
		} else if e.PrivateKey == "" {
			e.PublicKey = rpub // nothing to lose: public-only credential
		} else {
			s.res.Actions = append(s.res.Actions, Action{"credential", "warn", e.Name, "key changed on Termix but its private half is not readable: kept the local key"})
		}
	default:
		if remotePass != "" {
			e.Passphrase = remotePass
		}
	}
}

// ---------- hosts ----------

func (s *syncer) effUser(h *vault.Entry) string {
	if h.User != "" {
		return h.User
	}
	if c := s.doc.Get(h.CredentialID); c != nil && !c.Deleted {
		return c.Username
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
func safeRemoteHost(h Obj) (bool, string) {
	if !vault.ValidHostname(h.Str("ip")) {
		return false, "unsafe or empty address"
	}
	if u := h.Str("username"); u != "" && !vault.ValidUser(u) {
		return false, "unsafe user name"
	}
	return true, ""
}

func (s *syncer) hosts(rhosts []Obj) {
	byID := map[int]Obj{}
	for _, h := range rhosts {
		byID[h.ID()] = h
		s.rhosts[h.ID()] = h
	}
	s.keepHosts = s.guard(vault.KindHost, "hosts", func(id int) bool { return byID[id] != nil })
	taken := map[int]bool{}
	live := s.doc.Live(vault.KindHost)
	for _, e := range live {
		if e.TermixID != 0 && byID[e.TermixID] != nil {
			s.hostRID[e.ID] = e.TermixID
			taken[e.TermixID] = true
		}
	}
	link := func(e *vault.Entry, h Obj) {
		s.hostRID[e.ID] = h.ID()
		taken[h.ID()] = true
		id := h.ID()
		s.local(func() { e.TermixID = id })
	}
	// exact name and address first: a name alone is not enough, since the
	// first sync adopts the Termix address and uploads the local sudo
	// password, which must not go to a different machine of the same name
	for _, e := range live {
		if s.hostRID[e.ID] != 0 || e.TermixID != 0 || e.Hostname == "" {
			continue
		}
		for _, h := range rhosts {
			if taken[h.ID()] || h.Str("name") != e.Name {
				continue
			}
			if !strings.EqualFold(h.Str("ip"), e.Hostname) {
				s.act("host", "note", e.Name, "a Termix host has this name but another address: not linked", nil)
				continue
			}
			link(e, h)
			break
		}
	}
	for _, e := range live { // ... then same address/port/user
		if s.hostRID[e.ID] != 0 || e.TermixID != 0 || e.Hostname == "" {
			continue
		}
		for _, h := range rhosts {
			if !taken[h.ID()] && h.Str("ip") == e.Hostname && h.Int("port") == port(e.Port) && h.Str("username") == s.effUser(e) {
				link(e, h)
				break
			}
		}
	}
	for _, e := range s.doc.Entries {
		if e.Kind != vault.KindHost || !e.Deleted || e.TermixID == 0 || byID[e.TermixID] == nil {
			continue
		}
		taken[e.TermixID] = true
		if s.o.Prune && s.push {
			id := e.TermixID
			s.act("host", "delete remote", e.Name, "deleted locally", func() error { return s.r.DeleteHost(id) })
		} else {
			s.act("host", "keep remote", e.Name, "deleted locally; deletion sync is off", nil)
		}
	}

	// A1: create whatever is missing on either side (jump hosts come later).
	for _, e := range live {
		if s.hostRID[e.ID] != 0 {
			continue
		}
		if e.TermixID != 0 { // was linked, remote gone
			if s.o.Prune && s.pull && !s.keepHosts {
				s.act("host", "delete local", e.Name, "deleted on Termix", nil)
				s.local(func() { s.doc.Delete(e.ID) })
			} else if !s.keepHosts {
				s.act("host", "skip", e.Name, "deleted on Termix; deletion sync is off", nil)
			}
			continue
		}
		if !s.push || e.Hostname == "" {
			continue // pattern-only entries are ssh-config only
		}
		user := s.effUser(e)
		if user == "" {
			s.act("host", "skip", e.Name, "no user: set one on the host or its credential", nil)
			continue
		}
		ent := e
		s.act("host", "create remote", e.Name, "", func() error {
			h, err := s.r.CreateHost(s.newHostBody(ent, user))
			if err != nil {
				return err
			}
			s.hostRID[ent.ID] = h.ID()
			ent.TermixID = h.ID()
			s.rhosts[h.ID()] = h
			s.res.Changed = true
			return nil
		})
		if s.o.DryRun {
			s.hostRID[e.ID] = -1
		}
	}
	if s.pull {
		credRev := s.revMap(s.credRID)
		for _, h := range rhosts {
			if taken[h.ID()] {
				continue
			}
			if ok, why := safeRemoteHost(h); !ok {
				s.act("host", "skip", h.Str("name"), "Termix host refused: "+why, nil)
				continue
			}
			rh, id := h, h.ID()
			s.act("host", "create local", rh.Str("name"), "", nil)
			s.local(func() {
				e := &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, TermixID: id}
				s.applyHost(e, rh, credRev, false)
				s.doc.PutAt(e, rh.UpdatedAt())
				s.hostRID[e.ID] = id
			})
		}
	}

	// A2: reconcile every linked pair, jump hosts included.
	for _, e := range s.doc.Live(vault.KindHost) {
		rid := s.hostRID[e.ID]
		rh := s.rhosts[rid]
		if rid <= 0 || rh == nil {
			continue
		}
		remoteT := rh.UpdatedAt()
		ls, rs := s.hostSnapL(e), s.hostSnapR(rh)
		if ls == rs {
			s.mark(e, ls)
			continue
		}
		dir, why := s.decide(e, ls, rs, remoteT)
		ent := e
		switch {
		case dir == "push" && s.push:
			s.act("host", "update remote", e.Name, why, func() error { return s.pushHost(ent, rh, rid, false) })
		case dir == "pull" && s.pull:
			if ok, bad := safeRemoteHost(rh); !ok {
				s.act("host", "skip", e.Name, "Termix host refused: "+bad, nil)
				continue
			}
			s.act("host", "update local", e.Name, why, nil)
			s.local(func() {
				s.applyHost(ent, rh, s.revMap(s.credRID), false)
				ent.UpdatedAt = vault.NotAfterNow(remoteT)
				s.mark(ent, s.hostSnapL(ent))
			})
		case dir == "merge":
			s.mergeHost(e, rh, rid, why)
		case dir != "":
			s.act("host", "skip", e.Name, why+" (direction forbids)", nil)
		}
	}
}

func (s *syncer) revMap(m map[string]int) map[int]*vault.Entry {
	out := map[int]*vault.Entry{}
	for vid, rid := range m {
		if e := s.doc.Get(vid); e != nil && !e.Deleted && rid > 0 {
			out[rid] = e
		}
	}
	return out
}

func (s *syncer) pushHost(e *vault.Entry, rh Obj, rid int, fill bool) error {
	s.fillHost(rh, e, fill)
	if err := s.r.UpdateHost(rid, rh); err != nil {
		return err
	}
	s.mark(e, s.hostSnapL(e))
	return nil
}

func (s *syncer) mergeHost(e *vault.Entry, rh Obj, rid int, why string) {
	if s.pull {
		if ok, bad := safeRemoteHost(rh); !ok {
			s.act("host", "skip", e.Name, "Termix host refused: "+bad, nil)
			return
		}
		s.act("host", "update local", e.Name, why, nil)
		s.local(func() { s.applyHost(e, rh, s.revMap(s.credRID), true) })
	}
	if !s.push || s.o.DryRun {
		s.local(func() { s.mark(e, s.hostSnapL(e)) })
		return
	}
	if s.hostSnapL(e) != s.hostSnapR(rh) {
		ent := e
		s.act("host", "update remote", e.Name, "fill fields empty on Termix", func() error { return s.pushHost(ent, rh, rid, true) })
		return
	}
	s.mark(e, s.hostSnapL(e))
}

func (s *syncer) credRemoteID(h *vault.Entry) int {
	if h.CredentialID == "" {
		return 0
	}
	return s.credRID[h.CredentialID]
}

func (s *syncer) jumpWant(e *vault.Entry) int {
	if e.JumpHost == "" {
		return 0
	}
	return s.hostRID[e.JumpHost]
}

func (s *syncer) hostSnapL(e *vault.Entry) string {
	return snap(e.Name, e.Hostname, strconv.Itoa(port(e.Port)), s.effUser(e), e.Folder, e.Notes, sortedTags(e.Tags),
		strconv.Itoa(s.credRemoteID(e)), strconv.Itoa(s.jumpWant(e)))
}

func (s *syncer) hostSnapR(rh Obj) string {
	cred := 0
	if rh.Str("authType") == "credential" {
		cred = rh.Int("credentialId")
	}
	jump := rh.JumpHostID()
	if jump != 0 && s.hostByRemote(jump) == nil {
		jump = 0 // a jump through a host we do not track is not ours to manage
	}
	return snap(rh.Str("name"), rh.Str("ip"), strconv.Itoa(rh.Int("port")), rh.Str("username"), rh.Str("folder"), rh.Str("notes"),
		sortedTags(rh.Tags()), strconv.Itoa(cred), strconv.Itoa(jump))
}

func (s *syncer) hostByRemote(rid int) *vault.Entry { return s.revMap(s.hostRID)[rid] }

func (s *syncer) newHostBody(e *vault.Entry, user string) map[string]any {
	b := map[string]any{"name": e.Name, "ip": e.Hostname, "port": port(e.Port), "username": user,
		"folder": e.Folder, "tags": nonNil(e.Tags), "notes": e.Notes, "authType": "none"}
	if id := s.credRemoteID(e); id > 0 {
		b["authType"], b["credentialId"] = "credential", id
	}
	return b
}

// fillHost writes the vault's view onto the full remote object. With fill,
// empty vault values never overwrite what is on the server.
func (s *syncer) fillHost(rh Obj, e *vault.Entry, fill bool) {
	set := func(k, v string) {
		if v != "" || !fill {
			rh[k] = v
		}
	}
	set("name", e.Name)
	set("ip", e.Hostname)
	rh["port"] = port(e.Port)
	set("username", s.effUser(e))
	set("folder", e.Folder)
	set("notes", e.Notes)
	if len(e.Tags) > 0 || !fill {
		rh["tags"] = nonNil(e.Tags)
	}
	if id := s.credRemoteID(e); id > 0 {
		rh["authType"], rh["credentialId"] = "credential", id
	} else if rh.Str("authType") == "credential" && !fill {
		rh["authType"] = "none"
		delete(rh, "credentialId")
	}
	if want := s.jumpWant(e); want > 0 {
		rh["jumpHosts"] = []any{map[string]any{"hostId": want}}
	} else if !fill && rh.JumpHostID() != 0 {
		rh["jumpHosts"] = []any{}
	}
}

func (s *syncer) applyHost(e *vault.Entry, rh Obj, credRev map[int]*vault.Entry, fill bool) {
	set := func(dst *string, v string) {
		if v != "" || !fill {
			*dst = v
		}
	}
	set(&e.Name, rh.Str("name"))
	set(&e.Hostname, rh.Str("ip"))
	set(&e.User, rh.Str("username"))
	set(&e.Folder, rh.Str("folder"))
	set(&e.Notes, rh.Str("notes"))
	if p := rh.Int("port"); p != 0 {
		e.Port = p
		if p == 22 {
			e.Port = 0
		}
	}
	if t := rh.Tags(); len(t) > 0 || !fill {
		e.Tags = t
	}
	hostRev := s.revMap(s.hostRID)
	if have := rh.JumpHostID(); have != 0 {
		if j := hostRev[have]; j != nil && j.ID != e.ID && !s.jumpCycle(e, j) {
			e.JumpHost = j.ID
		}
	} else if !fill {
		e.JumpHost = ""
	}
	switch rh.Str("authType") {
	case "credential":
		if c := credRev[rh.Int("credentialId")]; c != nil {
			e.CredentialID = c.ID
		}
	case "password", "key":
		if e.CredentialID != "" {
			return // inline auth was already imported
		}
		c := &vault.Entry{ID: uuid.NewString(), Kind: vault.KindCredential, Name: e.Name + " (termix inline)",
			Username: e.User, NoSync: true, CredType: vault.CredPassword}
		if rh.Str("authType") == "key" {
			c.CredType = vault.CredKey
			c.PrivateKey, _ = s.r.RevealHostSecret(rh.ID(), "key")
			c.Passphrase, _ = s.r.RevealHostSecret(rh.ID(), "keyPassword")
			if c.PrivateKey != "" {
				c.PublicKey, _ = vault.PublicFromPrivate([]byte(c.PrivateKey), c.Passphrase)
			}
		} else {
			c.Password, _ = s.r.RevealHostSecret(rh.ID(), "password")
		}
		s.doc.Put(c)
		e.CredentialID = c.ID
	}
}

// jumpCycle reports whether making e jump through j would create a loop.
func (s *syncer) jumpCycle(e, j *vault.Entry) bool {
	for i, cur := 0, j; cur != nil && i < 32; i++ {
		if cur.ID == e.ID {
			return true
		}
		cur = s.doc.Get(cur.JumpHost)
	}
	return false
}

// sudo syncs each linked host's sudo password with the Termix host's
// sudoPassword. The value is only read from Termix for linked hosts, and an
// empty local value never clears a remote one.
func (s *syncer) sudo(rhosts []Obj) {
	byID := map[int]Obj{}
	for _, h := range rhosts {
		byID[h.ID()] = h
	}
	hash := func(v string) string {
		if v == "" {
			return ""
		}
		return snap(v)
	}
	for _, h := range s.doc.Live(vault.KindHost) {
		rid := s.hostRID[h.ID]
		rh := byID[rid]
		if rh == nil {
			continue
		}
		rv := ""
		if has, _ := rh["hasSudoPassword"].(bool); has {
			v, err := s.r.RevealHostSecret(rid, "sudoPassword")
			if err != nil {
				continue
			}
			rv = v
		}
		l, r := hash(h.SudoPassword), hash(rv)
		if l == r {
			if h.SudoBase != l {
				ent := h
				s.local(func() { ent.SudoBase = l })
			}
			continue
		}
		var dir, why string
		switch lc, rc := l != h.SudoBase, r != h.SudoBase; {
		case h.SudoBase == "" && h.SudoPassword != "" && rv == "":
			dir, why = "push", "sudo password only in the vault"
		case h.SudoBase == "":
			dir, why = "pull", "sudo password found on Termix"
		case lc && !rc:
			dir, why = "push", "changed in the vault"
		case !lc && rc:
			dir, why = "pull", "changed on Termix"
		default:
			dir, why = "push", "changed on both sides: vault wins"
		}
		ent := h
		switch {
		case dir == "push" && s.push && ent.SudoPassword != "":
			s.act("sudo password", "update remote", ent.Name, why, func() error {
				rh["sudoPassword"] = ent.SudoPassword
				if err := s.r.UpdateHost(rid, rh); err != nil {
					return err
				}
				ent.SudoBase = l
				s.res.Changed = true
				return nil
			})
		case dir == "pull" && s.pull && rv != "":
			s.act("sudo password", "update local", ent.Name, why, nil)
			s.local(func() { ent.SudoPassword, ent.SudoBase = rv, r })
		}
	}
}
