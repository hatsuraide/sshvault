package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"filippo.io/age"
)

// WorkFactor is the age scrypt log2(N); tests lower it.
var WorkFactor = 18

var ErrWrongPassphrase = errors.New("wrong passphrase or corrupt vault")

// Encrypt serialises and encrypts a document with an age scrypt passphrase.
func Encrypt(doc *Document, passphrase string) ([]byte, error) {
	recipient, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, err
	}
	recipient.SetWorkFactor(WorkFactor)
	plain, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	encrypter, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return nil, err
	}
	if _, err := encrypter.Write(plain); err != nil {
		return nil, err
	}
	if err := encrypter.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Decrypt reverses Encrypt.
func Decrypt(data []byte, passphrase string) (*Document, error) {
	identity, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, err
	}
	identity.SetMaxWorkFactor(WorkFactor + 1) // refuse planted files that would cost GiBs of RAM
	decrypted, err := age.Decrypt(bytes.NewReader(data), identity)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	plain, err := io.ReadAll(decrypted)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	doc := NewDocument()
	if err := json.Unmarshal(plain, doc); err != nil {
		return nil, fmt.Errorf("vault content: %w", err)
	}
	if doc.Version > FormatVersion {
		return nil, fmt.Errorf("vault format v%d is newer than this sshvault (v%d)", doc.Version, FormatVersion)
	}
	return doc, nil
}

// Store is a vault bound to a file path and an unlocked passphrase.
type Store struct {
	Path       string
	Passphrase string
	Doc        *Document
}

// Create writes a new, empty vault. It refuses to overwrite an existing file.
func Create(path, passphrase string) (*Store, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("vault already exists: %s", path)
	}
	store := &Store{Path: path, Passphrase: passphrase, Doc: NewDocument()}
	return store, store.Save()
}

// Open decrypts the vault at path and merges any sync-conflict
// copies sitting next to it (merged copies are removed after a successful save).
func Open(path, passphrase string) (*Store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	doc, err := Decrypt(data, passphrase)
	if err != nil {
		return nil, err
	}
	store := &Store{Path: path, Passphrase: passphrase, Doc: doc}

	var merged []string
	for _, copyPath := range ConflictedCopies(path) {
		copyData, err := os.ReadFile(copyPath)
		if err != nil {
			continue
		}
		other, err := Decrypt(copyData, passphrase)
		if err != nil {
			continue // different passphrase or garbage: leave it alone
		}
		store.Doc.Merge(other)
		merged = append(merged, copyPath)
	}
	if len(merged) > 0 {
		if err := store.Save(); err != nil {
			return nil, err
		}
		for _, copyPath := range merged {
			os.Remove(copyPath)
		}
	}
	return store, nil
}

var conflictInfix = regexp.MustCompile(`^( \(.*conflicted copy.*\)|\.sync-conflict-[0-9A-Za-z-]+)$`)

// ConflictedCopies finds sibling files that are sync-conflict copies of this
// vault: "vault (conflicted copy 2026-12-10).svlt" (Nextcloud, Dropbox) or
// "vault.sync-conflict-20261210-101010-ABCDEFG.svlt" (Syncthing). Anything
// else, such as another vault that merely starts with the same name, is left alone.
func ConflictedCopies(path string) []string {
	dir, base := filepath.Split(path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	dirEntries, err := os.ReadDir(filepath.Clean(dir + "."))
	if err != nil {
		return nil
	}
	var out []string
	for _, dirEntry := range dirEntries {
		name := dirEntry.Name()
		if name == base || !dirEntry.Type().IsRegular() || !strings.HasPrefix(name, stem) || !strings.HasSuffix(name, ext) {
			continue
		}
		if conflictInfix.MatchString(name[len(stem) : len(name)-len(ext)]) {
			out = append(out, filepath.Join(filepath.Dir(path), name))
		}
	}
	return out
}

// Refresh merges the file currently on disk into the in-memory document, so a
// long operation (Termix sync) does not discard edits made meanwhile (for
// example a file-sync update of the vault file).
func (s *Store) Refresh() error {
	data, err := os.ReadFile(s.Path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	doc, err := Decrypt(data, s.Passphrase)
	if err != nil {
		return err
	}
	s.Doc.Merge(doc)
	return nil
}

// SaveMerged is kept for callers that want to be explicit; Save always merges.
func (s *Store) SaveMerged() error { return s.Save() }

// lockFile takes an exclusive advisory lock so concurrent writers (CLI, TUI,
// daemon sync) cannot lose each other's changes.
func lockFile(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		file.Close()
		return nil, err
	}
	return func() { syscall.Flock(int(file.Fd()), syscall.LOCK_UN); file.Close() }, nil
}

// Save merges whatever is on disk into the in-memory document (so edits made
// meanwhile by another process or device are kept), then re-encrypts and
// atomically replaces the vault file (mode 600), all under a file lock.
func (s *Store) Save() error {
	unlock, err := lockFile(s.Path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.Refresh(); err != nil {
		return err
	}
	data, err := Encrypt(s.Doc, s.Passphrase)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.Path), ".svlt-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.Path)
}
