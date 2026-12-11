package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

// A release built without a valid public key could never update again.
func TestReleaseKeyIsSet(t *testing.T) {
	b, err := base64.StdEncoding.DecodeString(releaseKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		t.Fatalf("releaseKey in key.go is not a base64 Ed25519 public key: %q", releaseKey)
	}
}
