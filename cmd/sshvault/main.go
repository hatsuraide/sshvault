// sshvault: single-file SSH credential vault, agent and Termix sync.
package main

import (
	"fmt"
	"os"

	"golang.org/x/term"

	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/tui"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "0.1.0-dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sshvault:", err)
		os.Exit(1)
	}
}

func runTUI() error {
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	return tui.Run(cfg)
}

const usage = `sshvault %s

Usage: sshvault [command] [args]      (no command: open the interactive TUI)

  tui                       open the interactive TUI (same as no command)
  init                      create a new vault
  list [hosts|credentials]  list entries
  show <name> [--secrets]   show one entry (secrets hidden unless --secrets)
  add-key <name> <keyfile> [--passphrase P | $SSHVAULT_KEY_PASSPHRASE] [--user U] [--folder F] [--force]
  add-password <name> [--user U] [--folder F]   (password read from prompt)
  sudo-password <host> [--clear]                set the sudo password of a host (prompted)
  add-host <name> <hostname> [--port N] [--user U] [--cred NAME] [--jump HOST] [--folder F] [--pattern P]...
  import keys <file|dir>...      import private key files
  import ssh-config [file...]    import Host blocks (+ their keys) from ssh config
  import envs [--env-dir D] [--key-dir D]   import the legacy ~/.config/ssh-envs setup
  sshconfig [--print]       (re)generate ~/.ssh/config.d/sshvault.conf
  termix setup --url U --user N [--api-key] [--direction D] [--interval S]   log in and store the secret in the keyring
  sync [--dry-run] [--prune] [--direction two-way|push|pull]   sync with Termix
  move-vault <path|dir>     move the vault file (settings, keyring and daemon follow)
  rm <name>                 delete an entry (leaves a tombstone)
  export-key <name>         print a private key to stdout
  unlock                    unlock the daemon (caches passphrase in keyring)
  lock [--forget]           lock the daemon (--forget also clears the keyring)
  daemon                    run the agent daemon in the foreground
  install [--keep-old-agent]    install to ~/.local/bin + systemd user service
  uninstall [--restore-agent]   remove the service and binary (vault is kept)
  status                    show settings and vault state
  version

Passphrase: prompted, or taken from $SSHVAULT_PASSPHRASE.
`

func run(args []string) error {
	if len(args) == 0 {
		if term.IsTerminal(int(os.Stdout.Fd())) {
			return runTUI()
		}
		fmt.Printf(usage, version)
		return nil
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Println("sshvault", version)
		return nil
	case "tui":
		return runTUI()
	case "help", "--help", "-h":
		fmt.Printf(usage, version)
		return nil
	}
	return dispatch(args[0], args[1:])
}
