package vault

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"os"
	"os/user"
	"strings"

	"golang.org/x/crypto/ssh"
)

// KeyTypes are the key types GenerateKey accepts, the default first.
var KeyTypes = []string{"ed25519", "rsa 4096", "rsa 3072", "ecdsa 256", "ecdsa 384", "ecdsa 521"}

// DefaultComment is what ssh-keygen puts into a key: user@hostname.
func DefaultComment() string {
	name := os.Getenv("USER")
	if current, err := user.Current(); err == nil && current.Username != "" {
		name = current.Username
	}
	host, _ := os.Hostname()
	return name + "@" + host
}

// GenerateKey creates a new private key in OpenSSH format, encrypted with
// passphrase if it is not empty. An empty comment means DefaultComment.
func GenerateKey(typ, comment, passphrase string) ([]byte, error) {
	if comment == "" {
		comment = DefaultComment()
	}
	var key crypto.PrivateKey
	var err error
	switch typ = normalizeKeyType(typ); typ {
	case "ed25519", "":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "rsa 4096":
		key, err = rsa.GenerateKey(rand.Reader, 4096)
	case "rsa 3072":
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	case "ecdsa 256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa 384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ecdsa 521":
		key, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default:
		return nil, fmt.Errorf("unknown key type %q (one of: ed25519, rsa 4096, rsa 3072, ecdsa 256, ecdsa 384, ecdsa 521)", typ)
	}
	if err != nil {
		return nil, err
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, comment, []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(key, comment)
	}
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(block), nil
}

// normalizeKeyType accepts "rsa-4096", "rsa4096", "RSA" (= rsa 4096), "ecdsa" (= ecdsa 256).
func normalizeKeyType(keyType string) string {
	keyType = strings.ToLower(strings.TrimSpace(keyType))
	keyType = strings.NewReplacer("-", " ", "_", " ").Replace(keyType)
	for _, family := range []string{"rsa", "ecdsa"} {
		if strings.HasPrefix(keyType, family) && len(keyType) > len(family) && keyType[len(family)] != ' ' {
			keyType = family + " " + keyType[len(family):]
		}
	}
	switch keyType {
	case "rsa":
		return "rsa 4096"
	case "ecdsa":
		return "ecdsa 256"
	}
	return keyType
}
