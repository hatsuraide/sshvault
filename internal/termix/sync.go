package termix

import (
	"fmt"
	"sort"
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
	Direction string // two-way (default) | push | pull
}

type Action struct{ Kind, Verb, Name, Detail string }

func (a Action) String() string {
	s := fmt.Sprintf("%-10s %-14s %s", a.Kind, a.Verb, a.Name)
	if a.Detail != "" {
		s += "  (" + a.Detail + ")"
	}
	return s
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

	credRID  map[string]int // vault credential ID -> Termix credential id
	hostRID  map[string]int // vault host ID -> Termix host id
	rhosts   map[int]Obj
	hostOrig map[int]time.Time
}

// Sync reconciles doc with the remote Termix account.
func Sync(doc *vault.Document, r Remote, o Options) (*Result, error) {
	s := &syncer{doc: doc, r: r, o: o, res: &Result{}, credRID: map[string]int{}, hostRID: map[string]int{},
		rhosts: map[int]Obj{}, hostOrig: map[int]time.Time{}}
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
	s.credentials(creds, ssh)
	s.hosts(ssh)
	return s.res, nil
}

func (s *syncer) act(kind, verb, name, detail string, fn func() error) {
	s.res.Actions = append(s.res.Actions, Action{kind, verb, name, detail})
	if s.o.DryRun || fn == nil {
		return
	}
	if err := fn(); err != nil {
		s.res.Errors = append(s.res.Errors, fmt.Errorf("%s %s %q: %w", verb, kind, name, err))
	}
}

func (s *syncer) local(fn func()) {
	if !s.o.DryRun {
		fn()
		s.res.Changed = true
	}
}

func sameSet(a, b []string) bool {
	a, b = append([]string{}, a...), append([]string{}, b...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

// ---------- credentials ----------

func credAuth(e *vault.Entry) string {
	if e.CredType == vault.CredPassword {
		return "password"
	}
	return "key"
}

func (s *syncer) credentials(rcreds, rhosts []Obj) {
	byID := map[int]Obj{}
	for _, c := range rcreds {
		byID[c.ID()] = c
	}
	taken := map[int]bool{}
	live := s.doc.Live(vault.KindCredential)
	for _, e := range live { // link by id, then by name
		if e.TermixID != 0 && byID[e.TermixID] != nil {
			s.credRID[e.ID] = e.TermixID
			taken[e.TermixID] = true
		}
	}
	for _, e := range live {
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
		if rc := byID[e.TermixID]; rc != nil {
			taken[e.TermixID] = true
			if s.o.Prune && s.push {
				id := e.TermixID
				s.act("credential", "delete remote", e.Name, "deleted locally", func() error { return s.r.DeleteCredential(id) })
			} else {
				s.act("credential", "keep remote", e.Name, "deleted locally; use --prune to delete on Termix", nil)
			}
		}
	}
	keyOf := func(credID int) string { // find a host that lets us read this credential's key
		for _, h := range rhosts {
			if h.Str("authType") == "credential" && h.Int("credentialId") == credID {
				if k, err := s.r.RevealHostSecret(h.ID(), "key"); err == nil {
					return k
				}
			}
		}
		return ""
	}

	for _, e := range live {
		rid := s.credRID[e.ID]
		if rid == 0 {
			if e.TermixID != 0 { // was linked, remote gone
				if s.o.Prune && s.pull {
					s.act("credential", "delete local", e.Name, "deleted on Termix", nil)
					s.local(func() { s.doc.Delete(e.ID) })
				} else {
					s.act("credential", "skip", e.Name, "deleted on Termix; use --prune to delete here", nil)
				}
				continue
			}
			if !s.push || e.NoSync {
				continue
			}
			if e.CredType == vault.CredKey && e.PrivateKey == "" {
				s.act("credential", "skip", e.Name, "public key only: add the private half first", nil)
				continue
			}
			if e.CredType == vault.CredPassword && e.Password == "" {
				continue
			}
			ent := e
			s.act("credential", "create remote", e.Name, "", func() error {
				c, err := s.r.CreateCredential(credBody(ent, true))
				if err != nil {
					return err
				}
				s.credRID[ent.ID] = c.ID()
				ent.TermixID = c.ID()
				s.res.Changed = true
				return nil
			})
			if s.o.DryRun {
				s.credRID[e.ID] = -1
			}
			continue
		}
		rc := byID[rid]
		var detail Obj
		if rid > 0 && (e.CredType == vault.CredPassword || s.pull) {
			if d, err := s.r.GetCredential(rid); err == nil {
				detail = d
			}
		}
		meta, secret := credDiff(e, rc, detail)
		if !meta && !secret {
			continue
		}
		remoteT := rc.UpdatedAt()
		ent := e
		switch {
		case s.push && e.UpdatedAt.After(remoteT):
			s.act("credential", "update remote", e.Name, "vault is newer", func() error {
				return s.r.UpdateCredential(rid, credBody(ent, secret))
			})
		case s.pull && !e.UpdatedAt.After(remoteT):
			s.act("credential", "update local", e.Name, "Termix is newer", nil)
			s.local(func() {
				applyCred(ent, rc, detail)
				if secret && ent.CredType == vault.CredKey {
					ent.PrivateKey = keyOf(rid)
				}
				ent.UpdatedAt = remoteT
			})
		default:
			s.act("credential", "skip", e.Name, "changed on one side, direction forbids", nil)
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
			applyCred(e, rc, detail)
			if e.CredType == vault.CredKey {
				e.PrivateKey = keyOf(id)
			}
			s.doc.PutAt(e, rc.UpdatedAt())
			s.credRID[e.ID] = id
		})
		if s.o.DryRun {
			continue
		}
		if e := s.doc.FindKind(vault.KindCredential, rc.Str("name")); e != nil && e.PrivateKey == "" && e.CredType == vault.CredKey {
			s.res.Actions = append(s.res.Actions, Action{"credential", "note", e.Name, "private key not readable (no host uses it): public only"})
		}
	}
}

func credBody(e *vault.Entry, withSecret bool) map[string]any {
	b := map[string]any{"name": e.Name, "description": e.Notes, "folder": e.Folder, "tags": nonNil(e.Tags),
		"authType": credAuth(e), "username": e.Username}
	if withSecret {
		if e.CredType == vault.CredPassword {
			b["password"] = e.Password
		} else if e.PrivateKey != "" {
			b["key"] = e.PrivateKey
			if e.Passphrase != "" {
				b["keyPassword"] = e.Passphrase
			}
		}
	}
	return b
}

func nonNil(t []string) []string {
	if t == nil {
		return []string{}
	}
	return t
}

// credDiff compares everything we can see on both sides. secret reports a
// difference in key material or password (not shown in dry-run output).
func credDiff(e *vault.Entry, rc, detail Obj) (meta, secret bool) {
	meta = e.Name != rc.Str("name") || e.Folder != rc.Str("folder") || e.Username != rc.Str("username") ||
		e.Notes != rc.Str("description") || !sameSet(e.Tags, rc.Tags()) || credAuth(e) != rc.Str("authType")
	switch e.CredType {
	case vault.CredPassword:
		secret = detail != nil && detail.Str("password") != e.Password
	default:
		if rp := rc.Str("publicKey"); rp != "" && e.PublicKey != "" {
			secret = !vault.SamePublic(rp, e.PublicKey)
		}
		if detail != nil && detail.Str("keyPassword") != e.Passphrase && e.PrivateKey != "" {
			secret = true
		}
	}
	return
}

func applyCred(e *vault.Entry, rc, detail Obj) {
	e.Name, e.Folder, e.Tags, e.Username, e.Notes = rc.Str("name"), rc.Str("folder"), rc.Tags(), rc.Str("username"), rc.Str("description")
	if rc.Str("authType") == "password" {
		e.CredType = vault.CredPassword
		if detail != nil {
			e.Password = detail.Str("password")
		}
		return
	}
	e.CredType = vault.CredKey
	if pub := rc.Str("publicKey"); pub != "" && (e.PublicKey == "" || !vault.SamePublic(e.PublicKey, pub)) {
		e.PublicKey, e.PrivateKey = strings.TrimSpace(pub), ""
	}
	if detail != nil {
		e.Passphrase = detail.Str("keyPassword")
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

func (s *syncer) hosts(rhosts []Obj) {
	byID := map[int]Obj{}
	for _, h := range rhosts {
		byID[h.ID()] = h
		s.rhosts[h.ID()] = h
		s.hostOrig[h.ID()] = h.UpdatedAt()
	}
	taken := map[int]bool{}
	live := s.doc.Live(vault.KindHost)
	for _, e := range live {
		if e.TermixID != 0 && byID[e.TermixID] != nil {
			s.hostRID[e.ID] = e.TermixID
			taken[e.TermixID] = true
		}
	}
	for _, e := range live {
		if s.hostRID[e.ID] != 0 || e.TermixID != 0 || e.Hostname == "" {
			continue
		}
		for _, h := range rhosts {
			if taken[h.ID()] {
				continue
			}
			if h.Str("name") == e.Name || (h.Str("ip") == e.Hostname && h.Int("port") == port(e.Port) && h.Str("username") == s.effUser(e)) {
				s.hostRID[e.ID] = h.ID()
				taken[h.ID()] = true
				id := h.ID()
				s.local(func() { e.TermixID = id })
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
			s.act("host", "keep remote", e.Name, "deleted locally; use --prune to delete on Termix", nil)
		}
	}

	rev := func(m map[string]int) map[int]*vault.Entry { // remote id -> vault entry
		out := map[int]*vault.Entry{}
		for vid, rid := range m {
			if e := s.doc.Get(vid); e != nil {
				out[rid] = e
			}
		}
		return out
	}

	for _, e := range live {
		rid := s.hostRID[e.ID]
		if rid == 0 {
			if e.TermixID != 0 {
				if s.o.Prune && s.pull {
					s.act("host", "delete local", e.Name, "deleted on Termix", nil)
					s.local(func() { s.doc.Delete(e.ID) })
				} else {
					s.act("host", "skip", e.Name, "deleted on Termix; use --prune to delete here", nil)
				}
				continue
			}
			if !s.push {
				continue
			}
			if e.Hostname == "" {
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
				s.hostOrig[h.ID()] = time.Time{} // new: jump pass pushes
				s.res.Changed = true
				return nil
			})
			if s.o.DryRun {
				s.hostRID[e.ID] = -1
			}
			continue
		}
		rh := byID[rid]
		if rh == nil || !s.hostDiffers(e, rh) {
			continue
		}
		remoteT := rh.UpdatedAt()
		ent := e
		switch {
		case s.push && e.UpdatedAt.After(remoteT):
			s.act("host", "update remote", e.Name, "vault is newer", func() error {
				s.fillHost(rh, ent)
				return s.r.UpdateHost(rid, rh)
			})
		case s.pull && !e.UpdatedAt.After(remoteT):
			s.act("host", "update local", e.Name, "Termix is newer", nil)
			s.local(func() {
				s.applyHost(ent, rh, rev(s.credRID))
				ent.UpdatedAt = remoteT
			})
		default:
			s.act("host", "skip", e.Name, "changed on one side, direction forbids", nil)
		}
	}

	if s.pull {
		credRev := rev(s.credRID)
		for _, h := range rhosts {
			if taken[h.ID()] {
				continue
			}
			rh, id := h, h.ID()
			s.act("host", "create local", rh.Str("name"), "", nil)
			s.local(func() {
				e := &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, TermixID: id}
				s.applyHost(e, rh, credRev)
				s.doc.PutAt(e, rh.UpdatedAt())
				s.hostRID[e.ID] = id
			})
		}
	}
	s.jumps(rev)
}

// jumps reconciles first-hop jump hosts once every host has an id on both sides.
func (s *syncer) jumps(rev func(map[string]int) map[int]*vault.Entry) {
	if s.o.DryRun {
		return
	}
	byRemote := rev(s.hostRID)
	for rid, e := range byRemote {
		rh := s.rhosts[rid]
		if rh == nil || e.Deleted {
			continue
		}
		want := 0
		if e.JumpHost != "" {
			want = s.hostRID[e.JumpHost]
		}
		have := rh.JumpHostID()
		if want == have {
			continue
		}
		if s.push && (e.UpdatedAt.After(s.hostOrig[rid]) || s.hostOrig[rid].IsZero()) {
			s.act("host", "update remote", e.Name, "jump host", func() error {
				if want > 0 {
					rh["jumpHosts"] = []any{map[string]any{"hostId": want}}
				} else {
					rh["jumpHosts"] = []any{}
				}
				return s.r.UpdateHost(rid, rh)
			})
		} else if s.pull {
			if j := byRemote[have]; have != 0 && j != nil {
				e.JumpHost = j.ID
			} else if have == 0 {
				e.JumpHost = ""
			}
			s.res.Changed = true
		}
	}
}

func (s *syncer) credRemoteID(h *vault.Entry) int {
	if h.CredentialID == "" {
		return 0
	}
	return s.credRID[h.CredentialID]
}

func (s *syncer) hostDiffers(e *vault.Entry, rh Obj) bool {
	if e.Name != rh.Str("name") || e.Hostname != rh.Str("ip") || port(e.Port) != rh.Int("port") ||
		s.effUser(e) != rh.Str("username") || e.Folder != rh.Str("folder") || e.Notes != rh.Str("notes") ||
		!sameSet(e.Tags, rh.Tags()) {
		return true
	}
	if rh.Str("authType") == "credential" {
		return s.credRemoteID(e) != rh.Int("credentialId")
	}
	return false
}

func (s *syncer) newHostBody(e *vault.Entry, user string) map[string]any {
	b := map[string]any{"name": e.Name, "ip": e.Hostname, "port": port(e.Port), "username": user,
		"folder": e.Folder, "tags": nonNil(e.Tags), "notes": e.Notes, "authType": "none"}
	if id := s.credRemoteID(e); id > 0 {
		b["authType"], b["credentialId"] = "credential", id
	}
	return b
}

// fillHost writes the vault's view onto the full remote object.
func (s *syncer) fillHost(rh Obj, e *vault.Entry) {
	rh["name"], rh["ip"], rh["port"], rh["username"] = e.Name, e.Hostname, port(e.Port), s.effUser(e)
	rh["folder"], rh["tags"], rh["notes"] = e.Folder, nonNil(e.Tags), e.Notes
	if id := s.credRemoteID(e); id > 0 {
		rh["authType"], rh["credentialId"] = "credential", id
	} else if rh.Str("authType") == "credential" {
		rh["authType"] = "none"
		delete(rh, "credentialId")
	}
}

func (s *syncer) applyHost(e *vault.Entry, rh Obj, credRev map[int]*vault.Entry) {
	e.Name, e.Hostname, e.Port, e.User = rh.Str("name"), rh.Str("ip"), rh.Int("port"), rh.Str("username")
	e.Folder, e.Tags, e.Notes = rh.Str("folder"), rh.Tags(), rh.Str("notes")
	if e.Port == 22 {
		e.Port = 0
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
