// Package update checks GitHub for a newer sshvault release and replaces the
// running binary with it.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// APIBase is the GitHub API URL of the repository (replaced in tests).
var APIBase = "https://api.github.com/repos/hatsuraide/sshvault"

// WebBase is the repository's web URL, used when the API fails (it allows
// only 60 unauthenticated requests per hour and address). Replaced in tests.
var WebBase = "https://github.com/hatsuraide/sshvault"

// Release is the newest published release.
type Release struct {
	Version  string // without the leading v
	AssetURL string // binary for this OS/architecture ("" if none)
	SumURL   string // its .sha256 file ("" for older releases)
}

var client = &http.Client{Timeout: 2 * time.Minute}

// parse turns "v1.2.3" / "1.2.3" into numbers; ok is false for anything else
// (development builds like "0.1.0-dev" never update).
func parse(v string) (n [3]int, ok bool) {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return n, false
	}
	for i, p := range parts {
		x, err := strconv.Atoi(p)
		if err != nil || x < 0 {
			return n, false
		}
		n[i] = x
	}
	return n, true
}

// Released reports whether v is a release version (not a development build).
func Released(v string) bool { _, ok := parse(v); return ok }

// Newer reports whether candidate is a higher release than current.
func Newer(candidate, current string) bool {
	a, ok1 := parse(candidate)
	b, ok2 := parse(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func get(ctx context.Context, url, ua string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp, nil
}

// AssetName is the release binary for this machine.
func AssetName() string { return "sshvault-" + runtime.GOOS + "-" + runtime.GOARCH }

// Latest asks GitHub for the newest release: through the API, or when that
// fails (rate limit), through the web pages.
func Latest(ctx context.Context, current string) (Release, error) {
	r, err := latestAPI(ctx, current)
	if err == nil {
		return r, nil
	}
	r, werr := latestWeb(ctx, current)
	if werr != nil {
		return Release{}, fmt.Errorf("%v; fallback: %v", err, werr)
	}
	return r, nil
}

// noRedirect is client without following redirects (to read Location).
var noRedirect = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// latestWeb reads the newest tag from the redirect of /releases/latest and
// looks for the assets at their fixed download URLs.
func latestWeb(ctx context.Context, current string) (Release, error) {
	ua := "sshvault/" + current
	req, err := http.NewRequestWithContext(ctx, "GET", WebBase+"/releases/latest", nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := noRedirect.Do(req)
	if err != nil {
		return Release{}, err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	i := strings.LastIndex(loc, "/tag/")
	if resp.StatusCode/100 != 3 || i < 0 {
		return Release{}, fmt.Errorf("GET %s/releases/latest: %s, no release tag", WebBase, resp.Status)
	}
	tag := loc[i+len("/tag/"):]
	if !Released(tag) {
		return Release{}, fmt.Errorf("unexpected release tag %q", tag)
	}
	r := Release{Version: strings.TrimPrefix(tag, "v")}
	exists := func(url string) bool {
		req, err := http.NewRequestWithContext(ctx, "HEAD", url, nil)
		if err != nil {
			return false
		}
		req.Header.Set("User-Agent", ua)
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	}
	base := WebBase + "/releases/download/" + tag + "/" + AssetName()
	if exists(base) { // missing while the release is still being built
		r.AssetURL = base
		if exists(base + ".sha256") {
			r.SumURL = base + ".sha256"
		}
	}
	return r, nil
}

func latestAPI(ctx context.Context, current string) (Release, error) {
	resp, err := get(ctx, APIBase+"/releases/latest", "sshvault/"+current)
	if err != nil {
		return Release{}, err
	}
	defer resp.Body.Close()
	var body struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return Release{}, err
	}
	r := Release{Version: strings.TrimPrefix(body.Tag, "v")}
	for _, a := range body.Assets {
		switch a.Name {
		case AssetName():
			r.AssetURL = a.URL
		case AssetName() + ".sha256":
			r.SumURL = a.URL
		}
	}
	return r, nil
}

// Apply downloads the release binary, verifies it (checksum when published,
// and the new binary must report the expected version) and atomically
// replaces exe with it.
func Apply(ctx context.Context, r Release, exe, current string) error {
	if r.AssetURL == "" {
		return fmt.Errorf("release %s has no %s", r.Version, AssetName())
	}
	ua := "sshvault/" + current
	tmp, err := os.CreateTemp(filepath.Dir(exe), ".sshvault-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	resp, err := get(ctx, r.AssetURL, ua)
	if err != nil {
		tmp.Close()
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, 200<<20))
	resp.Body.Close()
	if err == nil {
		err = tmp.Chmod(0o755)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if r.SumURL != "" {
		sr, err := get(ctx, r.SumURL, ua)
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(io.LimitReader(sr.Body, 4096))
		sr.Body.Close()
		want := strings.Fields(string(b))
		if len(want) == 0 || !strings.EqualFold(want[0], hex.EncodeToString(h.Sum(nil))) {
			return fmt.Errorf("checksum mismatch for %s", AssetName())
		}
	}
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	vc := exec.CommandContext(vctx, tmp.Name(), "version")
	vc.Env = []string{"PATH=/usr/bin:/bin"} // none of our secrets (SSHVAULT_PASSPHRASE)
	out, err := vc.Output()
	if err != nil || strings.TrimSpace(string(out)) != "sshvault "+r.Version {
		return fmt.Errorf("the downloaded binary does not work (reports %q)", strings.TrimSpace(string(out)))
	}
	return os.Rename(tmp.Name(), exe)
}

// Check returns the newer release, or ok=false when current is the newest
// (or a development build).
func Check(ctx context.Context, current string) (r Release, ok bool, err error) {
	if !Released(current) {
		return r, false, nil
	}
	r, err = Latest(ctx, current)
	if err != nil {
		return r, false, err
	}
	// a release whose binaries are still being built is not available yet
	return r, r.AssetURL != "" && Newer(r.Version, current), nil
}
