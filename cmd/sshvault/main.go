// sshvault: single-file SSH credential vault, agent and Termix sync.
package main

import (
	"fmt"
	"os"

	"golang.org/x/term"

	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/socks"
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
	tui.Version = version
	return tui.Run(cfg)
}

func run(args []string) error {
	if os.Getenv(agent.AskpassEnv) != "" && len(args) <= 1 { // ssh started us as SSH_ASKPASS for sshvault sudo
		prompt := ""
		if len(args) == 1 {
			prompt = args[0]
		}
		return agent.AskpassHelper(prompt)
	}
	if len(args) == 4 && args[0] == "proxy" { // ssh's ProxyCommand for a SOCKS5 proxy
		return socks.Pipe(args[1], args[2], args[3], os.Stdin, os.Stdout)
	}
	if len(args) == 0 {
		if term.IsTerminal(int(os.Stdout.Fd())) {
			return runTUI()
		}
		printOverview(os.Stdout)
		return nil
	}
	opts := args[1:]
	if (args[0] == "sudo" || args[0] == "ssh") && len(opts) > 1 {
		opts = nil // the remote command's own flags are not ours
	}
	for _, arg := range opts {
		if arg == "--help" || arg == "-h" {
			return runHelp(os.Stdout, args[:1])
		}
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Println("sshvault", version)
		return nil
	case "update":
		return runUpdate(args[1:])
	case "tui":
		return runTUI()
	case tui.ClipClearCommand: // started by the TUI on exit; not for users
		return tui.ClipClearHelper()
	case "help", "--help", "-h":
		return runHelp(os.Stdout, args[1:])
	}
	return dispatch(args[0], args[1:])
}
