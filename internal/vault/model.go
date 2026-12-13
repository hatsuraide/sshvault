// Package vault implements the sshvault document model, its encrypted
// single-file storage and entry-level merging.
package vault

import (
	"sort"
	"time"
)

const FormatVersion = 1

type Kind string

const (
	KindCredential Kind = "credential"
	KindHost       Kind = "host"
)

type CredType string

const (
	CredKey      CredType = "key"
	CredPassword CredType = "password"
)

// Entry is a credential or a host. Fields not relevant to a kind stay empty.
// Every entry carries UpdatedAt so two copies of the vault can be merged
// per entry; deletions are kept as tombstones (Deleted = true).
type Entry struct {
	ID       string   `json:"id"`
	Kind     Kind     `json:"kind"`
	Name     string   `json:"name"`
	Folder   string   `json:"folder,omitempty"` // environment / Termix folder
	Tags     []string `json:"tags,omitempty"`
	Notes    string   `json:"notes,omitempty"`
	TermixID int      `json:"termixId,omitempty"`
	// TermixAccount is the Termix account (URL|user) TermixID belongs to: an
	// id is only meaningful on the server and account it came from.
	TermixAccount string `json:"termixAccount,omitempty"`
	NoSync        bool   `json:"noSync,omitempty"` // never push to Termix (e.g. inline host auth)

	// SyncBase is a hash of the synced fields as they were when the vault and
	// Termix last agreed. Comparing each side's current content with it tells
	// which side changed, without trusting two unsynchronised clocks.
	SyncBase  string    `json:"syncBase,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
	Deleted   bool      `json:"deleted,omitempty"`

	// credential
	CredType   CredType `json:"credType,omitempty"`
	Username   string   `json:"username,omitempty"`
	PrivateKey string   `json:"privateKey,omitempty"`
	PublicKey  string   `json:"publicKey,omitempty"`
	Passphrase string   `json:"passphrase,omitempty"`
	Password   string   `json:"password,omitempty"`
	// SudoPassword is a host's sudo password (like Termix, it belongs to the
	// host, not to the credential). It is never offered to ssh.
	SudoPassword string `json:"sudoPassword,omitempty"`
	// SudoBase is a hash of the sudo password as last agreed with Termix.
	SudoBase string `json:"sudoBase,omitempty"`

	// host
	Hostname     string   `json:"hostname,omitempty"`
	Port         int      `json:"port,omitempty"`
	User         string   `json:"user,omitempty"`
	CredentialID string   `json:"credentialId,omitempty"`
	JumpHost     string   `json:"jumpHost,omitempty"` // entry ID of another host
	Patterns     []string `json:"patterns,omitempty"` // extra ssh Host patterns
	// Socks5 is a SOCKS5 proxy ("host:port", e.g. Tor's 127.0.0.1:9150) that
	// ssh connects through. It is synced with Termix.
	Socks5 string `json:"socks5,omitempty"`
	// ProxyCommand is a command ssh runs to reach the host. It is a command
	// line run on this machine, so it only ever comes from the user (CLI,
	// TUI); Termix sync and imports never set it.
	ProxyCommand string `json:"proxyCommand,omitempty"`
}

// Document is the decrypted content of a vault file.
type Document struct {
	Version int      `json:"version"`
	Entries []*Entry `json:"entries"`
}

func NewDocument() *Document { return &Document{Version: FormatVersion} }

// Live returns non-deleted entries of the given kind ("" = all), sorted by name.
func (d *Document) Live(kind Kind) []*Entry {
	var out []*Entry
	for _, e := range d.Entries {
		if e.Deleted || (kind != "" && e.Kind != kind) {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get returns an entry by ID (including tombstones).
func (d *Document) Get(id string) *Entry {
	for _, e := range d.Entries {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// Find returns a live entry by ID or exact name.
func (d *Document) Find(ref string) *Entry {
	for _, e := range d.Entries {
		if !e.Deleted && (e.ID == ref || e.Name == ref) {
			return e
		}
	}
	return nil
}

// nextStamp is the time for a change to an entry last stamped prev: now, or
// just after prev if that is later. A copy stamped in the future (a device or
// server with a fast clock) must not win over the edit that replaces it, or
// edits and deletes would be undone by the next merge.
func nextStamp(prev time.Time) time.Time {
	now := time.Now().UTC()
	if !now.After(prev) {
		return prev.Add(time.Microsecond).UTC()
	}
	return now
}

// NotAfterNow clamps a timestamp from elsewhere (a Termix server) to now.
func NotAfterNow(t time.Time) time.Time {
	if now := time.Now().UTC(); t.After(now) {
		return now
	}
	return t.UTC()
}

// Put inserts or replaces an entry and stamps UpdatedAt.
func (d *Document) Put(entry *Entry) {
	prev := entry.UpdatedAt
	for i, old := range d.Entries {
		if old.ID == entry.ID {
			if old.UpdatedAt.After(prev) {
				prev = old.UpdatedAt
			}
			entry.UpdatedAt = nextStamp(prev)
			d.Entries[i] = entry
			return
		}
	}
	entry.UpdatedAt = nextStamp(prev)
	d.Entries = append(d.Entries, entry)
}

// PutAt is Put with an explicit timestamp (used when adopting remote state);
// a time in the future is clamped to now.
func (d *Document) PutAt(entry *Entry, stamp time.Time) {
	d.Put(entry)
	entry.UpdatedAt = NotAfterNow(stamp)
}

// Delete turns an entry into a tombstone, dropping its secrets, and clears
// references to it (a host's credential or jump host).
func (d *Document) Delete(id string) bool {
	entry := d.Get(id)
	if entry == nil || entry.Deleted {
		return false
	}
	*entry = Entry{
		ID:            entry.ID,
		Kind:          entry.Kind,
		Name:          entry.Name,
		TermixID:      entry.TermixID,
		TermixAccount: entry.TermixAccount,
		Deleted:       true,
		UpdatedAt:     nextStamp(entry.UpdatedAt),
	}
	for _, other := range d.Entries {
		if other.Deleted {
			continue
		}
		changed := false
		if other.CredentialID == id {
			other.CredentialID, changed = "", true
		}
		if other.JumpHost == id {
			other.JumpHost, changed = "", true
		}
		if changed {
			other.UpdatedAt = nextStamp(other.UpdatedAt)
		}
	}
	return true
}

// Clone returns a deep copy, so long operations can work without sharing
// memory with goroutines that read the original.
func (d *Document) Clone() *Document {
	clone := &Document{Version: d.Version, Entries: make([]*Entry, len(d.Entries))}
	for i, entry := range d.Entries {
		copied := *entry
		copied.Tags = append([]string(nil), entry.Tags...)
		copied.Patterns = append([]string(nil), entry.Patterns...)
		clone.Entries[i] = &copied
	}
	return clone
}

// DropDangling clears references to missing or deleted entries; it reports
// whether anything changed.
func (d *Document) DropDangling() bool {
	changed := false
	isLive := func(id string) bool { entry := d.Get(id); return entry != nil && !entry.Deleted }
	for _, entry := range d.Entries {
		if entry.Deleted {
			continue
		}
		if entry.CredentialID != "" && !isLive(entry.CredentialID) {
			entry.CredentialID, changed = "", true
		}
		if entry.JumpHost != "" && (!isLive(entry.JumpHost) || entry.JumpHost == entry.ID) {
			entry.JumpHost, changed = "", true
		}
	}
	return changed
}

// Merge folds other into d: per entry the newest UpdatedAt wins; on an exact
// tie a tombstone wins. It reports whether d changed.
func (d *Document) Merge(other *Document) bool {
	changed := false
	for _, theirs := range other.Entries {
		mine := d.Get(theirs.ID)
		if mine == nil {
			copied := *theirs
			d.Entries = append(d.Entries, &copied)
			changed = true
			continue
		}
		newer := theirs.UpdatedAt.After(mine.UpdatedAt)
		tombstoneWinsTie := theirs.UpdatedAt.Equal(mine.UpdatedAt) && theirs.Deleted && !mine.Deleted
		if newer || tombstoneWinsTie {
			*mine = *theirs
			changed = true
		}
	}
	return changed
}
