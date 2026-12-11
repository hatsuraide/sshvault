package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGitHub serves /releases/latest for tag with a binary that reports
// "sshvault <reports>". sum: "ok", "bad" or "" (none published).
func fakeGitHub(t *testing.T, tag, reports, sum string, withAsset bool) {
	t.Helper()
	bin := []byte("#!/bin/sh\necho 'sshvault " + reports + "'\n")
	digest := sha256.Sum256(bin)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			assets := ""
			if withAsset {
				assets = fmt.Sprintf(`{"name":%q,"browser_download_url":%q}`, AssetName(), srv.URL+"/bin")
				if sum != "" {
					assets += fmt.Sprintf(`,{"name":%q,"browser_download_url":%q}`, AssetName()+".sha256", srv.URL+"/sum")
				}
			}
			fmt.Fprintf(w, `{"tag_name":%q,"assets":[%s]}`, tag, assets)
		case "/bin":
			w.Write(bin)
		case "/sum":
			s := hex.EncodeToString(digest[:])
			if sum == "bad" {
				s = strings.Repeat("0", 64)
			}
			fmt.Fprintf(w, "%s  %s\n", s, AssetName())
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
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"0.1.6", "0.1.5", true}, {"v0.2.0", "0.1.9", true}, {"1.0.0", "0.9.9", true}, {"0.1.10", "0.1.9", true},
		{"0.1.5", "0.1.5", false}, {"0.1.4", "0.1.5", false}, {"0.1.6", "0.1.0-dev", false}, {"junk", "0.1.0", false},
	} {
		if got := Newer(tc.a, tc.b); got != tc.want {
			t.Errorf("Newer(%s, %s) = %v", tc.a, tc.b, got)
		}
	}
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	fakeGitHub(t, "v0.2.0", "0.2.0", "ok", true)
	if r, ok, err := Check(ctx, "0.1.5"); err != nil || !ok || r.Version != "0.2.0" || r.SumURL == "" {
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

	fakeGitHub(t, "v0.2.0", "0.2.0", "bad", true)
	r, _, _ := Check(ctx, "0.1.5")
	if err := Apply(ctx, r, exe, "0.1.5"); err == nil || !strings.Contains(err.Error(), "checksum") || read() != "old" {
		t.Fatalf("bad checksum: %v", err)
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
	fakeGitHub(t, "v0.2.1", "0.2.1", "", true) // older releases had no checksum file
	r, _, _ = Check(ctx, "0.2.0")
	if err := Apply(ctx, r, exe, "0.2.0"); err != nil {
		t.Fatalf("release without checksum: %v", err)
	}
}

// When the API refuses (rate limit), the release is found through the web
// redirect and the fixed download URLs.
func TestWebFallback(t *testing.T) {
	ctx := context.Background()
	bin := []byte("#!/bin/sh\necho 'sshvault 0.3.0'\n")
	digest := sha256.Sum256(bin)
	built := false
	var web *httptest.Server
	web = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloadPath := "/releases/download/v0.3.0/" + AssetName()
		switch {
		case r.URL.Path == "/releases/latest":
			http.Redirect(w, r, web.URL+"/releases/tag/v0.3.0", http.StatusFound)
		case built && r.URL.Path == downloadPath:
			w.Write(bin)
		case built && r.URL.Path == downloadPath+".sha256":
			fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(digest[:]), AssetName())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(web.Close)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusForbidden)
	}))
	t.Cleanup(api.Close)
	oldA, oldW := APIBase, WebBase
	APIBase, WebBase = api.URL, web.URL
	t.Cleanup(func() { APIBase, WebBase = oldA, oldW })

	if _, ok, err := Check(ctx, "0.2.0"); ok || err != nil {
		t.Fatalf("release still building: ok %v err %v", ok, err)
	}
	built = true
	r, ok, err := Check(ctx, "0.2.0")
	if err != nil || !ok || r.Version != "0.3.0" || r.SumURL == "" {
		t.Fatalf("fallback: %+v %v %v", r, ok, err)
	}
	exe := filepath.Join(t.TempDir(), "sshvault")
	os.WriteFile(exe, []byte("old"), 0o755)
	if err := Apply(ctx, r, exe, "0.2.0"); err != nil {
		t.Fatal(err)
	}
	web.Close()
	if _, _, err := Check(ctx, "0.2.0"); err == nil || !strings.Contains(err.Error(), "fallback") {
		t.Fatalf("both failing: %v", err)
	}
}
