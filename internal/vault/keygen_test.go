package vault

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateKeyAllTypes(t *testing.T) {
	for _, typ := range KeyTypes {
		raw, err := GenerateKey(typ, "me@box", "")
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		pub, err := PublicFromPrivate(raw, "")
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		want := map[string]string{"ed": "ssh-ed25519", "rs": "ssh-rsa", "ec": "ecdsa-sha2-"}[typ[:2]]
		if !strings.HasPrefix(pub, want) {
			t.Fatalf("%s: public key %q", typ, pub)
		}
	}
}

func TestGenerateKeyPassphraseAndComment(t *testing.T) {
	raw, err := GenerateKey("ed25519", "", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PublicFromPrivate(raw, ""); err == nil {
		t.Fatal("a key generated with a passphrase must be encrypted")
	}
	if _, err := PublicFromPrivate(raw, "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		return
	}
	// ssh-keygen reads the key and sees the default comment user@host
	path := filepath.Join(t.TempDir(), "k")
	plain, _ := GenerateKey("ed25519", "", "")
	os.WriteFile(path, plain, 0o600)
	out, err := exec.Command("ssh-keygen", "-l", "-f", path).CombinedOutput()
	if err != nil || !strings.Contains(string(out), DefaultComment()) {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
}

func TestNormalizeKeyType(t *testing.T) {
	for in, want := range map[string]string{"rsa": "rsa 4096", "RSA-3072": "rsa 3072", "rsa4096": "rsa 4096",
		"ecdsa": "ecdsa 256", "ecdsa-521": "ecdsa 521", "ed25519": "ed25519", "": ""} {
		if got := normalizeKeyType(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if _, err := GenerateKey("dsa", "", ""); err == nil {
		t.Fatal("unknown type accepted")
	}
}

// ParseRawKey uses a stored passphrase only when the key needs one: Termix can
// hand back a keyPassword together with an unencrypted key.
func TestParseRawKeyIgnoresStalePassphrase(t *testing.T) {
	plain, _ := GenerateKey("ed25519", "", "")
	enc, _ := GenerateKey("ed25519", "", "right")
	for _, tc := range []struct {
		name  string
		raw   []byte
		pass  string
		valid bool
	}{
		{"plain key, no passphrase", plain, "", true},
		{"plain key, stale passphrase", plain, "bogus", true},
		{"encrypted key, right passphrase", enc, "right", true},
		{"encrypted key, wrong passphrase", enc, "wrong", false},
		{"encrypted key, no passphrase", enc, "", false},
	} {
		if _, err := ParseRawKey(tc.raw, tc.pass); (err == nil) != tc.valid {
			t.Errorf("%s: err %v", tc.name, err)
		}
	}
	// PublicFromPrivate stays strict: the TUI uses it to reject a wrong passphrase
	if _, err := PublicFromPrivate(plain, "bogus"); err == nil {
		t.Error("PublicFromPrivate must reject a passphrase on a plain key")
	}
}
