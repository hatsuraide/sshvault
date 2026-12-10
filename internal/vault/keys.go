package vault

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

// PublicFromPrivate returns the authorized_keys line for a private key.
func PublicFromPrivate(raw []byte, passphrase string) (string, error) {
	var signer ssh.Signer
	var err error
	if passphrase != "" {
		signer, err = ssh.ParsePrivateKeyWithPassphrase(raw, []byte(passphrase))
	} else {
		signer, err = ssh.ParsePrivateKey(raw)
	}
	if err != nil {
		return "", fmt.Errorf("parse private key: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

// ParseRawKey parses a private key for use, applying passphrase only when the
// key is actually encrypted. A stored passphrase on an unencrypted key (Termix
// can hand one back with a plain key) is ignored instead of failing with
// "ssh: key is not password protected".
func ParseRawKey(raw []byte, passphrase string) (any, error) {
	key, err := ssh.ParseRawPrivateKey(raw)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) && passphrase != "" {
		return ssh.ParseRawPrivateKeyWithPassphrase(raw, []byte(passphrase))
	}
	return key, err
}

// SamePublic reports whether two authorized_keys lines hold the same key.
func SamePublic(a, b string) bool {
	ka, _, _, _, e1 := ssh.ParseAuthorizedKey([]byte(a))
	kb, _, _, _, e2 := ssh.ParseAuthorizedKey([]byte(b))
	return e1 == nil && e2 == nil && bytes.Equal(ka.Marshal(), kb.Marshal())
}

// FindKind returns a live entry of a kind by exact name.
func (d *Document) FindKind(kind Kind, name string) *Entry {
	for _, e := range d.Entries {
		if !e.Deleted && e.Kind == kind && e.Name == name {
			return e
		}
	}
	return nil
}

// FindCredentialByPublic returns a live credential holding the given public key.
func (d *Document) FindCredentialByPublic(pub string) *Entry {
	for _, e := range d.Live(KindCredential) {
		if e.PublicKey != "" && SamePublic(e.PublicKey, pub) {
			return e
		}
	}
	return nil
}

// UpsertKey stores a private key under name, creating or updating the
// credential. If the entry already has a public key that differs from the new
// private key it refuses, unless force is set.
func (d *Document) UpsertKey(name string, raw []byte, passphrase string, force bool) (*Entry, error) {
	pub, err := PublicFromPrivate(raw, passphrase)
	if err != nil {
		return nil, err
	}
	e := d.FindKind(KindCredential, name)
	if e == nil {
		e = &Entry{ID: uuid.NewString(), Kind: KindCredential, Name: name}
	} else if e.PublicKey != "" && !SamePublic(e.PublicKey, pub) && !force {
		return nil, fmt.Errorf("%q already holds a different key (use --force to replace)", name)
	} else if e.CredType == CredPassword && e.Password != "" && !force {
		return nil, fmt.Errorf("%q is a password credential (use --force to turn it into a key; its password is removed)", name)
	}
	e.SetType(CredKey)
	e.PrivateKey, e.PublicKey, e.Passphrase = string(raw), pub, passphrase
	d.Put(e)
	return e, nil
}

// SetType changes a credential's type and drops the secrets of the old type
// (a credential is either a key or a password). Everything else stays: name,
// user, folder, notes, tags, the Termix link and the hosts that use it.
func (e *Entry) SetType(t CredType) {
	if e.CredType == t || (t == CredKey && e.CredType == "") {
		e.CredType = t
		return
	}
	switch t {
	case CredPassword:
		e.PrivateKey, e.PublicKey, e.Passphrase = "", "", ""
	case CredKey:
		e.Password = ""
	}
	e.CredType = t
}

// UpsertPublic records a public-only key credential (private half added later).
func (d *Document) UpsertPublic(name, pub string) *Entry {
	e := d.FindKind(KindCredential, name)
	if e == nil {
		e = &Entry{ID: uuid.NewString(), Kind: KindCredential, Name: name, CredType: CredKey}
	}
	if e.PrivateKey == "" {
		e.PublicKey = strings.TrimSpace(pub)
	}
	d.Put(e)
	return e
}
