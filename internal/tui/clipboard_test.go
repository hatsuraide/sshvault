package tui

import (
	"strings"
	"testing"

	"github.com/hatsuraide/sshvault/internal/vault"
)

func fakeClipboard(t *testing.T) *[]string {
	var got []string
	old := clipboardWrite
	clipboardWrite = func(s string) error { got = append(got, s); return nil }
	t.Cleanup(func() { clipboardWrite = old })
	return &got
}

func TestCopyFromCredentialAndHost(t *testing.T) {
	clip := fakeClipboard(t)
	m, _ := unlocked(t)
	m.st.Doc.Put(&vault.Entry{ID: "c", Kind: vault.KindCredential, Name: "k", CredType: vault.CredKey,
		PrivateKey: "PRIV", PublicKey: "ssh-ed25519 AAAA", Passphrase: "PP"})
	m.st.Doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "x", SudoPassword: "SUDO"})
	m.tab = tabCreds
	m = send(m, typ("c"))
	if !m.copyMenu || !strings.Contains(m.footer(), "k private key") || strings.Contains(m.footer(), "password") {
		t.Fatalf("copy menu: %q", m.footer())
	}
	m = send(m, typ("p"))
	if len(*clip) != 1 || (*clip)[0] != "ssh-ed25519 AAAA" || m.copyMenu {
		t.Fatalf("public key not copied: %q", *clip)
	}
	if strings.Contains(m.notice, "cleared") {
		t.Fatal("a public key is not a secret: no clearing")
	}
	m, _ = send(m, typ("c"), typ("k")), 0
	if (*clip)[1] != "PRIV" || !strings.Contains(m.notice, "cleared in 30 s") {
		t.Fatalf("private key: %q %q", *clip, m.notice)
	}
	first := m.clipSeq
	m = send(m, typ("c"), typ("s"))
	if (*clip)[2] != "PP" {
		t.Fatal("passphrase not copied")
	}
	// the timer of an older copy must not clear the newer one
	m = send(m, clipClearMsg(first))
	if len(*clip) != 3 {
		t.Fatal("stale timer cleared the clipboard")
	}
	m = send(m, clipClearMsg(m.clipSeq))
	if len(*clip) != 4 || (*clip)[3] != "" {
		t.Fatalf("clipboard not cleared: %q", *clip)
	}
	// any other key cancels the menu without copying
	m = send(m, typ("c"), typ("z"))
	if m.copyMenu || len(*clip) != 4 {
		t.Fatal("cancel copied something")
	}
	// a host copies its sudo password directly
	m = send(m, typ("2"), typ("c"))
	if (*clip)[4] != "SUDO" || m.copyMenu {
		t.Fatalf("sudo password: %q", *clip)
	}
}

// l locks the daemon on the Status tab; it is no longer a tab key.
func TestLDoesNotSwitchTab(t *testing.T) {
	m, _ := unlocked(t)
	m = send(m, typ("l"))
	if m.tab != tabStatus {
		t.Fatalf("l switched to tab %d", m.tab)
	}
	m = send(m, typ("2"), typ("h"))
	if m.tab != tabHosts {
		t.Fatal("h switched the tab")
	}
}

// The footer only offers copy, reveal and export when the entry has something for them.
func TestFooterOnlyOffersWhatApplies(t *testing.T) {
	m, _ := unlocked(t)
	m.st.Doc.Put(&vault.Entry{ID: "h", Kind: vault.KindHost, Name: "web", Hostname: "x"})
	m.st.Doc.Put(&vault.Entry{ID: "c", Kind: vault.KindCredential, Name: "pw", CredType: vault.CredPassword, Password: "x"})
	m.tab = tabHosts
	if f := m.footer(); strings.Contains(f, "c copy") || strings.Contains(f, "reveal") {
		t.Fatalf("host without sudo password: %q", f)
	}
	m.st.Doc.Get("h").SudoPassword = "s"
	if f := m.footer(); !strings.Contains(f, "c copy") {
		t.Fatalf("host with sudo password: %q", f)
	}
	m.tab = tabCreds
	if f := m.footer(); !strings.Contains(f, "c copy") || strings.Contains(f, "export") {
		t.Fatalf("password credential: %q", f)
	}
	fakeClipboard(t)
	m = send(m, typ("c"))
	if m.copyMenu || !strings.Contains(m.notice, "password copied") {
		t.Fatal("a single item is copied right away, without a menu")
	}
}
