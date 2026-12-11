// Command sign signs release binaries for sshvault's updater.
//
//	sign -gen                      new key: private seed (base64) on stdout,
//	                               public key (base64) on stderr
//	sign <version> <file>...       writes <file>.sig for each file; the key
//	                               (base64 seed) comes from SSHVAULT_SIGNING_KEY
//
// The signed message is update.SignedMessage(version, file name, sha256).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hatsuraide/sshvault/internal/update"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "-gen" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(priv.Seed()))
		fmt.Fprintln(os.Stderr, base64.StdEncoding.EncodeToString(pub))
		return nil
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: sign -gen | sign <version> <file>...")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("SSHVAULT_SIGNING_KEY")))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("SSHVAULT_SIGNING_KEY is missing or not a base64 Ed25519 seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	known := false
	for _, k := range update.ReleaseKeys {
		known = known || k == pub
	}
	if !known {
		return fmt.Errorf("the signing key does not match the public key built into sshvault (internal/update/key.go)")
	}
	version := strings.TrimPrefix(args[0], "v")
	for _, f := range args[1:] {
		fh, err := os.Open(f)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, fh)
		fh.Close()
		if err != nil {
			return err
		}
		sig := ed25519.Sign(key, update.SignedMessage(version, filepath.Base(f), h.Sum(nil)))
		if err := os.WriteFile(f+".sig", []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}
