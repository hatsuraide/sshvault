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
func parse(version string) (numbers [3]int, ok bool) {
	parts := strings.Split(strings.TrimPrefix(version, "v"), ".")
	if len(parts) != 3 {
		return numbers, false
	}
	for i, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 {
			return numbers, false
		}
		numbers[i] = number
	}
	return numbers, true
}

// Released reports whether version is a release version (not a development build).
func Released(version string) bool { _, ok := parse(version); return ok }

// Newer reports whether candidate is a higher release than current.
func Newer(candidate, current string) bool {
	candidateNumbers, candidateOK := parse(candidate)
	currentNumbers, currentOK := parse(current)
	if !candidateOK || !currentOK {
		return false
	}
	for i := range candidateNumbers {
		if candidateNumbers[i] != currentNumbers[i] {
			return candidateNumbers[i] > currentNumbers[i]
		}
	}
	return false
}

func get(ctx context.Context, url, userAgent string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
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
	release, err := latestAPI(ctx, current)
	if err == nil {
		return release, nil
	}
	release, webErr := latestWeb(ctx, current)
	if webErr != nil {
		return Release{}, fmt.Errorf("%v; fallback: %v", err, webErr)
	}
	return release, nil
}

// noRedirect is client without following redirects (to read Location).
var noRedirect = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// latestWeb reads the newest tag from the redirect of /releases/latest and
// looks for the assets at their fixed download URLs.
func latestWeb(ctx context.Context, current string) (Release, error) {
	userAgent := "sshvault/" + current
	req, err := http.NewRequestWithContext(ctx, "GET", WebBase+"/releases/latest", nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := noRedirect.Do(req)
	if err != nil {
		return Release{}, err
	}
	resp.Body.Close()
	location := resp.Header.Get("Location")
	tagStart := strings.LastIndex(location, "/tag/")
	if resp.StatusCode/100 != 3 || tagStart < 0 {
		return Release{}, fmt.Errorf("GET %s/releases/latest: %s, no release tag", WebBase, resp.Status)
	}
	tag := location[tagStart+len("/tag/"):]
	if !Released(tag) {
		return Release{}, fmt.Errorf("unexpected release tag %q", tag)
	}
	release := Release{Version: strings.TrimPrefix(tag, "v")}
	exists := func(url string) bool {
		req, err := http.NewRequestWithContext(ctx, "HEAD", url, nil)
		if err != nil {
			return false
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	}
	base := WebBase + "/releases/download/" + tag + "/" + AssetName()
	if exists(base) { // missing while the release is still being built
		release.AssetURL = base
		if exists(base + ".sha256") {
			release.SumURL = base + ".sha256"
		}
	}
	return release, nil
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
	release := Release{Version: strings.TrimPrefix(body.Tag, "v")}
	for _, asset := range body.Assets {
		switch asset.Name {
		case AssetName():
			release.AssetURL = asset.URL
		case AssetName() + ".sha256":
			release.SumURL = asset.URL
		}
	}
	return release, nil
}

// Apply downloads the release binary, verifies it (checksum when published,
// and the new binary must report the expected version) and atomically
// replaces exe with it.
func Apply(ctx context.Context, release Release, exe, current string) error {
	if release.AssetURL == "" {
		return fmt.Errorf("release %s has no %s", release.Version, AssetName())
	}
	userAgent := "sshvault/" + current
	tmp, err := os.CreateTemp(filepath.Dir(exe), ".sshvault-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	resp, err := get(ctx, release.AssetURL, userAgent)
	if err != nil {
		tmp.Close()
		return err
	}
	hash := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(resp.Body, 200<<20))
	resp.Body.Close()
	if err == nil {
		err = tmp.Chmod(0o755)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if release.SumURL != "" {
		sumResp, err := get(ctx, release.SumURL, userAgent)
		if err != nil {
			return err
		}
		sumFile, _ := io.ReadAll(io.LimitReader(sumResp.Body, 4096))
		sumResp.Body.Close()
		want := strings.Fields(string(sumFile))
		if len(want) == 0 || !strings.EqualFold(want[0], hex.EncodeToString(hash.Sum(nil))) {
			return fmt.Errorf("checksum mismatch for %s", AssetName())
		}
	}
	versionCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	versionCmd := exec.CommandContext(versionCtx, tmp.Name(), "version")
	versionCmd.Env = []string{"PATH=/usr/bin:/bin"} // none of our secrets (SSHVAULT_PASSPHRASE)
	out, err := versionCmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != "sshvault "+release.Version {
		return fmt.Errorf("the downloaded binary does not work (reports %q)", strings.TrimSpace(string(out)))
	}
	return os.Rename(tmp.Name(), exe)
}

// Check returns the newer release, or ok=false when current is the newest
// (or a development build).
func Check(ctx context.Context, current string) (release Release, ok bool, err error) {
	if !Released(current) {
		return release, false, nil
	}
	release, err = Latest(ctx, current)
	if err != nil {
		return release, false, err
	}
	// a release whose binaries are still being built is not available yet
	return release, release.AssetURL != "" && Newer(release.Version, current), nil
}
