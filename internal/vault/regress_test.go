package vault

import (
	"os"
	"path/filepath"
	"testing"
)

// ConflictedCopies matches siblings of OTHER vaults that share the stem
// prefix; Open then merges them (same passphrase) and deletes them.
func TestReviewConflictedCopiesTooBroad(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"vault.svlt", "vault-work (conflicted copy 2026-12-10).svlt", "vault.conflict-backup-before-upgrade.svlt"} {
		os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600)
	}
	got := ConflictedCopies(filepath.Join(dir, "vault.svlt"))
	if len(got) != 0 {
		t.Fatalf("BUG: treated as conflicted copies of vault.svlt (would be merged+deleted): %v", got)
	}
}
