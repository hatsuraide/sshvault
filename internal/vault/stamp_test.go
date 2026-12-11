package vault

import (
	"path/filepath"
	"testing"
	"time"
)

// An entry stamped in the future (a vault copy from a device with a fast
// clock) must still be deletable and editable: the next save must not bring
// the old copy back.
func TestFutureStampedEntryCanBeChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.svlt")
	s, err := Create(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	entry := &Entry{ID: "x", Kind: KindCredential, Name: "leaked", CredType: CredPassword, Password: "secret"}
	s.Doc.Put(entry)
	entry.UpdatedAt = time.Now().Add(10 * time.Minute)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	s2, _ := Open(path, "pw")
	got := s2.Doc.Get("x")
	got.Password = "rotated"
	s2.Doc.Put(got)
	if err := s2.Save(); err != nil {
		t.Fatal(err)
	}
	s3, _ := Open(path, "pw")
	if password := s3.Doc.Get("x").Password; password != "rotated" {
		t.Fatalf("edit undone: %q", password)
	}
	s3.Doc.Delete("x")
	if err := s3.Save(); err != nil {
		t.Fatal(err)
	}
	s4, _ := Open(path, "pw")
	if other := s4.Doc.Get("x"); !other.Deleted || other.Password != "" {
		t.Fatalf("delete undone: %+v", other)
	}
}

func TestPutAtClampsFutureTimes(t *testing.T) {
	doc := NewDocument()
	entry := &Entry{ID: "y", Kind: KindHost, Name: "h"}
	doc.PutAt(entry, time.Now().Add(time.Hour))
	if entry.UpdatedAt.After(time.Now()) {
		t.Fatalf("future time kept: %v", entry.UpdatedAt)
	}
}
