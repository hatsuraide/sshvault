package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func init() { WorkFactor = 10 }

func TestRoundTripAndWrongPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.svlt")
	store, err := Create(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	store.Doc.Put(&Entry{ID: "1", Kind: KindCredential, Name: "k", CredType: CredKey, PrivateKey: "SECRET"})
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if len(raw) == 0 || bytes.Contains(raw, []byte("SECRET")) {
		t.Fatal("vault file must be encrypted")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	o, err := Open(path, "pw")
	if err != nil || o.Doc.Find("k").PrivateKey != "SECRET" {
		t.Fatalf("open: %v", err)
	}
	if _, err := Open(path, "bad"); err != ErrWrongPassphrase {
		t.Fatalf("want ErrWrongPassphrase, got %v", err)
	}
	if _, err := Create(path, "pw"); err == nil {
		t.Fatal("Create must not overwrite")
	}
}

func TestMergeNewestWinsAndTombstones(t *testing.T) {
	t0 := time.Now().UTC()
	a := &Document{Entries: []*Entry{
		{ID: "x", Name: "old", UpdatedAt: t0},
		{ID: "y", Name: "keep", UpdatedAt: t0},
	}}
	b := &Document{Entries: []*Entry{
		{ID: "x", Name: "new", UpdatedAt: t0.Add(time.Second)},
		{ID: "y", Deleted: true, UpdatedAt: t0.Add(time.Second)},
		{ID: "z", Name: "added", UpdatedAt: t0},
	}}
	if !a.Merge(b) {
		t.Fatal("expected change")
	}
	if a.Get("x").Name != "new" || !a.Get("y").Deleted || a.Get("z") == nil {
		t.Fatalf("bad merge: %+v", a.Entries)
	}
	// older copy must not resurrect the deleted entry
	a.Merge(&Document{Entries: []*Entry{{ID: "y", Name: "keep", UpdatedAt: t0}}})
	if !a.Get("y").Deleted {
		t.Fatal("tombstone lost")
	}
	if a.Merge(b) {
		t.Fatal("merge must be idempotent")
	}
}

func TestDeleteDropsSecrets(t *testing.T) {
	doc := NewDocument()
	doc.Put(&Entry{ID: "1", Kind: KindCredential, Name: "k", PrivateKey: "S", Password: "P"})
	doc.Delete("1")
	entry := doc.Get("1")
	if !entry.Deleted || entry.PrivateKey != "" || entry.Password != "" || len(doc.Live("")) != 0 {
		t.Fatalf("%+v", entry)
	}
}

func TestOpenMergesConflictedCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.svlt")
	store, _ := Create(path, "pw")
	store.Doc.Put(&Entry{ID: "a", Kind: KindHost, Name: "a"})
	store.Save()
	data, _ := os.ReadFile(path)
	copyPath := filepath.Join(dir, "vault (conflicted copy 2026-12-10).svlt")
	os.WriteFile(copyPath, data, 0o600)

	// edit the conflicted copy on "another device"
	other, _ := Decrypt(data, "pw")
	other.Put(&Entry{ID: "b", Kind: KindHost, Name: "b"})
	enc, _ := Encrypt(other, "pw")
	os.WriteFile(copyPath, enc, 0o600)

	m, err := Open(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if m.Doc.Find("a") == nil || m.Doc.Find("b") == nil {
		t.Fatal("entries lost in merge")
	}
	if _, err := os.Stat(copyPath); !os.IsNotExist(err) {
		t.Fatal("merged conflicted copy should be removed")
	}
}

func TestSaveMergedKeepsConcurrentEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.svlt")
	a, _ := Create(path, "pw")
	a.Doc.Put(&Entry{ID: "1", Kind: KindHost, Name: "one"})
	a.Save()
	// another device/process writes entry 2 while "a" works on entry 3
	b, _ := Open(path, "pw")
	b.Doc.Put(&Entry{ID: "2", Kind: KindHost, Name: "two"})
	b.Save()
	a.Doc.Put(&Entry{ID: "3", Kind: KindHost, Name: "three"})
	if err := a.SaveMerged(); err != nil {
		t.Fatal(err)
	}
	c, _ := Open(path, "pw")
	if len(c.Doc.Live("")) != 3 {
		t.Fatalf("lost an edit: %d entries", len(c.Doc.Live("")))
	}
}

// Several writers that each loaded the vault earlier must not lose each other's entries.
func TestConcurrentWritersKeepEverything(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.svlt")
	if _, err := Create(path, "pw"); err != nil {
		t.Fatal(err)
	}
	const n = 8
	stores := make([]*Store, n)
	for i := range stores {
		store, err := Open(path, "pw")
		if err != nil {
			t.Fatal(err)
		}
		stores[i] = store
	}
	done := make(chan error, n)
	for i, store := range stores {
		go func() {
			store.Doc.Put(&Entry{ID: string(rune('a' + i)), Kind: KindHost, Name: string(rune('a' + i))})
			done <- store.Save()
		}()
	}
	for range stores {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	final, _ := Open(path, "pw")
	if got := len(final.Doc.Live("")); got != n {
		t.Fatalf("lost writes: %d of %d entries survived", got, n)
	}
}

func TestSavingOverGarbageOrWrongPassphraseRefuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.svlt")
	store, _ := Create(path, "pw")
	os.WriteFile(path, []byte("not a vault"), 0o600)
	if err := store.Save(); err == nil {
		t.Fatal("must not overwrite a file it cannot decrypt")
	}
	if b, _ := os.ReadFile(path); string(b) != "not a vault" {
		t.Fatal("file was overwritten")
	}
}

func TestDeleteClearsReferences(t *testing.T) {
	doc := NewDocument()
	doc.Put(&Entry{ID: "c", Kind: KindCredential, Name: "c"})
	doc.Put(&Entry{ID: "j", Kind: KindHost, Name: "j", Hostname: "j"})
	doc.Put(&Entry{ID: "h", Kind: KindHost, Name: "h", Hostname: "h", CredentialID: "c", JumpHost: "j"})
	doc.Delete("c")
	doc.Delete("j")
	if host := doc.Get("h"); host.CredentialID != "" || host.JumpHost != "" {
		t.Fatalf("dangling references: %+v", host)
	}
}

func TestValidators(t *testing.T) {
	for _, bad := range []string{"", "a b", "a\nb", "-oProxyCommand=x", "h%h", `a"b`, "a;b", "a$(id)", "x\x00y"} {
		if ValidHostname(bad) {
			t.Errorf("hostname %q accepted", bad)
		}
	}
	for _, good := range []string{"example.com", "10.0.0.1", "fe80::1", "[::1]", "host_1.lan"} {
		if !ValidHostname(good) {
			t.Errorf("hostname %q rejected", good)
		}
	}
	if !ValidUser("alice") || !ValidUser("alice@corp") || ValidUser("a b") || ValidUser("-x") {
		t.Error("user validation wrong")
	}
	if !ValidPattern("*.lan") || !ValidPattern("!bad.lan") || !ValidPattern("10.3.0.?") || ValidPattern("*.lan\nMatch all") {
		t.Error("pattern validation wrong")
	}
	if _, ok := CanonicalPublicKey("ARBITRARY CONTENT"); ok {
		t.Error("garbage accepted as public key")
	}
}
