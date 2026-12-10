// Package keyring caches the vault passphrase in the Secret Service keyring
// (gnome-keyring / KWallet / KeePassXC) so the daemon can unlock at login.
package keyring

import gk "github.com/zalando/go-keyring"

const service = "sshvault"

// Get returns the cached passphrase for the vault at path.
func Get(vaultPath string) (string, error) { return gk.Get(service, vaultPath) }

func Set(vaultPath, passphrase string) error { return gk.Set(service, vaultPath, passphrase) }

func Delete(vaultPath string) error { return gk.Delete(service, vaultPath) }

const termixService = "sshvault-termix"

// TermixGet/Set/Delete cache the Termix password or API key per "url|user".
func TermixGet(account string) (string, error) { return gk.Get(termixService, account) }
func TermixSet(account, secret string) error   { return gk.Set(termixService, account, secret) }
func TermixDelete(account string) error        { return gk.Delete(termixService, account) }
