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
	tui.Version = version
	return tui.Run(cfg)
}

func run(args []string) error {
	if len(args) == 0 {
		if term.IsTerminal(int(os.Stdout.Fd())) {
			return runTUI()
		}
		printOverview(os.Stdout)
		return nil
	}
	for _, a := range args[1:] {
		if a == "--help" || a == "-h" {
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
	case "help", "--help", "-h":
		return runHelp(os.Stdout, args[1:])
	}
	return dispatch(args[0], args[1:])
}
