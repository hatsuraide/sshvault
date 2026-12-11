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
	p := filepath.Join(t.TempDir(), "v.svlt")
	s, err := Create(p, "pw")
	if err != nil {
		t.Fatal(err)
	}
	e := &Entry{ID: "x", Kind: KindCredential, Name: "leaked", CredType: CredPassword, Password: "secret"}
	s.Doc.Put(e)
	e.UpdatedAt = time.Now().Add(10 * time.Minute)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	s2, _ := Open(p, "pw")
	got := s2.Doc.Get("x")
	got.Password = "rotated"
	s2.Doc.Put(got)
	if err := s2.Save(); err != nil {
		t.Fatal(err)
	}
	s3, _ := Open(p, "pw")
	if pw := s3.Doc.Get("x").Password; pw != "rotated" {
		t.Fatalf("edit undone: %q", pw)
	}
	s3.Doc.Delete("x")
	if err := s3.Save(); err != nil {
		t.Fatal(err)
	}
	s4, _ := Open(p, "pw")
	if x := s4.Doc.Get("x"); !x.Deleted || x.Password != "" {
		t.Fatalf("delete undone: %+v", x)
	}
}

func TestPutAtClampsFutureTimes(t *testing.T) {
	d := NewDocument()
	e := &Entry{ID: "y", Kind: KindHost, Name: "h"}
	d.PutAt(e, time.Now().Add(time.Hour))
	if e.UpdatedAt.After(time.Now()) {
		t.Fatalf("future time kept: %v", e.UpdatedAt)
	}
}
