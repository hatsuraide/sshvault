// Command sign writes the .sig files that sshvault 0.1.14 requires before it
// installs an update. Newer versions do not check signatures; the release
// workflow keeps signing only so 0.1.14 installs can still update. Remove this
// tool and the workflow step once no 0.1.14 is left.
//
//	sign <version> <file>...   writes <file>.sig for each file; the key
//	                           (base64 Ed25519 seed) comes from SSHVAULT_SIGNING_KEY
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// releaseKey is the public key built into sshvault 0.1.14.
const releaseKey = "K3CaBienhYkcdeC1PQFcFa0BKmukvn2ebBbzVSOksrw="

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: sign <version> <file>...")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("SSHVAULT_SIGNING_KEY")))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("SSHVAULT_SIGNING_KEY is missing or not a base64 Ed25519 seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	if base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != releaseKey {
		return fmt.Errorf("the signing key does not match the key built into sshvault 0.1.14")
	}
	version := strings.TrimPrefix(args[0], "v")
	for _, path := range args[1:] {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		hash := sha256.New()
		_, err = io.Copy(hash, file)
		file.Close()
		if err != nil {
			return err
		}
		msg := fmt.Sprintf("sshvault release v1\n%s\n%s\n%x\n", version, filepath.Base(path), hash.Sum(nil))
		sig := ed25519.Sign(key, []byte(msg))
		if err := os.WriteFile(path+".sig", []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}
