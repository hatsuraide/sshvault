package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testKey signs the fake releases; ReleaseKeys trusts it during tests.
var testPub, testKey, _ = ed25519.GenerateKey(rand.Reader)

func init() { ReleaseKeys = []string{base64.StdEncoding.EncodeToString(testPub)} }

// fakeGitHub serves /releases/latest for tag with a binary that reports
// "sshvault <reports>". sig: "ok", "bad" (signed by another key), "old"
// (signed for another version) or "" (none published).
func fakeGitHub(t *testing.T, tag, reports, sig string, withAsset bool) {
	t.Helper()
	bin := []byte("#!/bin/sh\necho 'sshvault " + reports + "'\n")
	h := sha256.Sum256(bin)
	key, ver := testKey, strings.TrimPrefix(tag, "v")
	switch sig {
	case "bad":
		_, key, _ = ed25519.GenerateKey(rand.Reader)
	case "old":
		ver = "0.0.1"
	}
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(key, SignedMessage(ver, AssetName(), h[:])))
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			assets := ""
			if withAsset {
				assets = fmt.Sprintf(`{"name":%q,"browser_download_url":%q}`, AssetName(), srv.URL+"/bin")
				if sig != "" {
					assets += fmt.Sprintf(`,{"name":%q,"browser_download_url":%q}`, AssetName()+".sig", srv.URL+"/sig")
				}
			}
			fmt.Fprintf(w, `{"tag_name":%q,"assets":[%s]}`, tag, assets)
		case "/bin":
			w.Write(bin)
		case "/sig":
			fmt.Fprintln(w, signature)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	old := APIBase
	APIBase = srv.URL
	t.Cleanup(func() { APIBase = old })
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.1.6", "0.1.5", true}, {"v0.2.0", "0.1.9", true}, {"1.0.0", "0.9.9", true}, {"0.1.10", "0.1.9", true},
		{"0.1.5", "0.1.5", false}, {"0.1.4", "0.1.5", false}, {"0.1.6", "0.1.0-dev", false}, {"junk", "0.1.0", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	fakeGitHub(t, "v0.2.0", "0.2.0", "ok", true)
	if r, ok, err := Check(ctx, "0.1.5"); err != nil || !ok || r.Version != "0.2.0" || r.SigURL == "" {
		t.Fatalf("newer release: %+v %v %v", r, ok, err)
	}
	if _, ok, _ := Check(ctx, "0.2.0"); ok {
		t.Fatal("same version offered as update")
	}
	if _, ok, _ := Check(ctx, "0.1.0-dev"); ok {
		t.Fatal("development builds must never update")
	}
	fakeGitHub(t, "v0.3.0", "0.3.0", "", false)
	if _, ok, err := Check(ctx, "0.1.5"); ok || err != nil {
		t.Fatalf("release without binaries yet: ok %v err %v", ok, err)
	}
}

func TestApply(t *testing.T) {
	ctx := context.Background()
	exe := filepath.Join(t.TempDir(), "sshvault")
	os.WriteFile(exe, []byte("old"), 0o755)
	read := func() string { b, _ := os.ReadFile(exe); return string(b) }

	for _, bad := range []string{"bad", "old"} {
		fakeGitHub(t, "v0.2.0", "0.2.0", bad, true)
		r, _, _ := Check(ctx, "0.1.5")
		if err := Apply(ctx, r, exe, "0.1.5"); err == nil || !strings.Contains(err.Error(), "signature") || read() != "old" {
			t.Fatalf("%s signature: %v", bad, err)
		}
	}
	fakeGitHub(t, "v0.2.0", "0.2.0", "", true) // unsigned: not offered, and refused if forced
	if _, ok, _ := Check(ctx, "0.1.5"); ok {
		t.Fatal("unsigned release offered")
	}
	r, _ := Latest(ctx, "0.1.5")
	if err := Apply(ctx, r, exe, "0.1.5"); err == nil || read() != "old" {
		t.Fatalf("unsigned release installed: %v", err)
	}
	fakeGitHub(t, "v0.2.0", "0.1.9", "ok", true) // binary reports the wrong version
	r, _, _ = Check(ctx, "0.1.5")
	if err := Apply(ctx, r, exe, "0.1.5"); err == nil || read() != "old" {
		t.Fatalf("broken binary installed: %v", err)
	}
	fakeGitHub(t, "v0.2.0", "0.2.0", "ok", true)
	r, _, _ = Check(ctx, "0.1.5")
	if err := Apply(ctx, r, exe, "0.1.5"); err != nil || !strings.Contains(read(), "sshvault 0.2.0") {
		t.Fatalf("update: %v", err)
	}
	if fi, _ := os.Stat(exe); fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".sshvault-update-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}
