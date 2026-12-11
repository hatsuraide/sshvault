// Package update checks GitHub for a newer sshvault release and replaces the
// running binary with it.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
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

// Release is the newest published release.
type Release struct {
	Version  string // without the leading v
	AssetURL string // binary for this OS/architecture ("" if none)
	SigURL   string // its .sig file ("" if none: such a release is not installed)
}

// ReleaseKeys are the Ed25519 public keys (base64) whose signatures a
// downloaded release must carry. The private key is only in the release
// workflow's secrets, so taking over the GitHub releases alone cannot push a
// binary to installed daemons. Replaced in tests.
var ReleaseKeys = []string{releaseKey}

// SignedMessage is what a release signature covers: the version (so an old
// signed binary cannot be passed off as a newer release), the asset name and
// the binary's SHA-256.
func SignedMessage(version, asset string, sum []byte) []byte {
	return []byte(fmt.Sprintf("sshvault release v1\n%s\n%s\n%x\n", version, asset, sum))
}

// verify checks sig (base64) over the message against ReleaseKeys.
func verify(version, asset string, sum []byte, sig string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("malformed signature for %s", asset)
	}
	msg := SignedMessage(version, asset, sum)
	for _, k := range ReleaseKeys {
		pub, err := base64.StdEncoding.DecodeString(k)
		if err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, raw) {
			return nil
		}
	}
	return fmt.Errorf("bad signature for %s %s: not installed", asset, version)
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

// Latest asks GitHub for the newest release.
func Latest(ctx context.Context, current string) (Release, error) {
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
		case AssetName() + ".sig":
			r.SigURL = a.URL
		}
	}
	return r, nil
}

// Apply downloads the release binary, verifies its signature before running
// anything, checks that it reports the expected version and atomically
// replaces exe with it.
func Apply(ctx context.Context, r Release, exe, current string) error {
	if r.AssetURL == "" {
		return fmt.Errorf("release %s has no %s", r.Version, AssetName())
	}
	if r.SigURL == "" {
		return fmt.Errorf("release %s has no signature for %s: not installed", r.Version, AssetName())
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
	sr, err := get(ctx, r.SigURL, ua)
	if err != nil {
		return err
	}
	sig, _ := io.ReadAll(io.LimitReader(sr.Body, 4096))
	sr.Body.Close()
	if err := verify(r.Version, AssetName(), h.Sum(nil), string(sig)); err != nil {
		return err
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
	// a release whose binaries are still being built (or signed) is not
	// available yet
	return r, r.AssetURL != "" && r.SigURL != "" && Newer(r.Version, current), nil
}
