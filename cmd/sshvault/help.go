package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// cmdHelp documents one command. It drives `sshvault help`, `help <cmd>`,
// `<cmd> --help` and the usage line of argument errors.
type cmdHelp struct {
	name, group, summary string
	usage                []string    // without the leading "sshvault "
	about                string      // optional longer explanation
	opts                 [][2]string // flag, meaning
	example              []string
}

var groups = []string{"Run on hosts", "Entries", "Import and export", "Vault and daemon", "Termix", "Setup"}

var commands = []cmdHelp{
	{name: "ssh", group: "Run on hosts", summary: "Log in to a host, entering its stored password for you",
		usage: []string{"ssh <host> [command...]"},
		about: "For a host whose credential is a password (for example a Termix host with password auth), " +
			"the running daemon starts ssh on your terminal and enters the password itself; it is never shown. " +
			"Other prompts (an unknown host key, a second factor, a retry) are asked on the terminal. " +
			"<host> is the host name, its address, or user@address. For hosts with a key, hosts not in the vault " +
			"and other users this is plain ssh. ssh options are not accepted; use plain ssh for those.",
		example: []string{
			"sshvault ssh nas",
			"sshvault ssh admin@10.0.0.5 uptime",
		}},
	{name: "proxy", group: "Run on hosts", summary: "Connect stdin/stdout to a host through a SOCKS5 proxy",
		usage: []string{"proxy <proxyhost:port> <host> <port>"},
		about: "The ProxyCommand the generated ssh config uses for hosts with a SOCKS5 proxy (--socks5, or Termix's " +
			"SOCKS5 setting). The host name is resolved by the proxy, so .onion addresses work through Tor. " +
			"Proxies that ask for a login are not supported.",
		example: []string{"ssh -o 'ProxyCommand sshvault proxy 127.0.0.1:9150 %h %p' user@example.onion"}},
	{name: "sudo", group: "Run on hosts", summary: "Run a command as root on a host (password entered for you)",
		usage: []string{"sudo <host> -- <command> [args...]"},
		about: "Runs the command over ssh with sudo. The running daemon enters the host's stored sudo password " +
			"itself: it is never printed or passed to you, so AI agents and scripts can use sudo without being handed it. " +
			"stdin is passed through, there is no terminal, and the exit code is the command's (255: ssh failed). " +
			"<host> is the host name (as in sshvault list hosts and the ssh config) or its address. " +
			"For pipes or redirects on the host use sh -c. ssh uses only the generated config and needs the host key " +
			"in known_hosts already (connect once with plain ssh). A host with a password credential logs in with " +
			"that password, which is also used for sudo if the host has no sudo password. Turned off with the sudoCommand setting.",
		example: []string{
			"sshvault sudo web -- systemctl restart nginx",
			"sshvault sudo web -- sh -c 'journalctl -u nginx -n 50 --no-pager | grep error'",
			"cat nginx.conf | sshvault sudo web -- tee /etc/nginx/nginx.conf",
		}},
	{name: "list", group: "Entries", summary: "List hosts and credentials",
		usage: []string{"list [hosts|credentials]"}},
	{name: "show", group: "Entries", summary: "Show one entry",
		usage: []string{"show <name> [--secrets]"},
		opts:  [][2]string{{"--secrets", "also print keys and passwords in plain text"}}},
	{name: "add-host", group: "Entries", summary: "Add or update a host",
		usage: []string{"add-host <name> <hostname> [options]"},
		about: "Using an existing name updates that host.",
		opts: [][2]string{
			{"--port N", "ssh port (default 22)"},
			{"--user U", "login user (default: the credential's username)"},
			{"--cred NAME", "key or password to use"},
			{"--jump HOST", "connect through another host (ProxyJump)"},
			{"--socks5 H:P", "SOCKS5 proxy, e.g. Tor 127.0.0.1:9150 (none removes)"},
			{"--proxy-command C", "ProxyCommand with %h %p (none removes)"},
			{"--folder F", "group, also the Termix folder"},
			{"--pattern P", "extra Host pattern like *.lan, repeatable"},
		},
		example: []string{"sshvault add-host web 10.0.0.5 --port 2222 --cred deploy",
			"sshvault add-host hidden abcdefgh.onion --socks5 127.0.0.1:9150"}},
	{name: "add-key", group: "Entries", summary: "Store a private key file",
		usage: []string{"add-key <name> <keyfile> [options]"},
		opts: [][2]string{
			{"--passphrase P", "passphrase of an encrypted key (or $SSHVAULT_KEY_PASSPHRASE)"},
			{"--user U", "default username"},
			{"--folder F", "group"},
			{"--force", "replace the key under that name, or turn a password into a key"},
		},
		example: []string{"sshvault add-key deploy ~/.ssh/id_ed25519 --user root"}},
	{name: "gen-key", group: "Entries", summary: "Generate a new key",
		usage: []string{"gen-key <name> [options]"},
		about: "Prints the public key, ready for authorized_keys. rsa means 4096 bits, ecdsa 256.",
		opts: [][2]string{
			{"--type T", "ed25519 (default), rsa, rsa-3072, ecdsa, ecdsa-384, ecdsa-521"},
			{"--comment C", "key comment (default: user@host)"},
			{"--passphrase P", "encrypt the key (or $SSHVAULT_KEY_PASSPHRASE)"},
			{"--user U", "default username"},
			{"--folder F", "group"},
			{"--force", "replace the key of an existing credential"},
		},
		example: []string{"sshvault gen-key deploy --user root"}},
	{name: "add-password", group: "Entries", summary: "Store a password",
		usage: []string{"add-password <name> [--user U] [--folder F] [--force]"},
		about: "The password is prompted (or read from stdin).",
		opts:  [][2]string{{"--force", "turn a key credential into a password (removes the key)"}}},
	{name: "sudo-password", group: "Entries", summary: "Set a host's sudo password",
		usage: []string{"sudo-password <host> [--clear]"},
		about: "The password is prompted. It is never offered to ssh and syncs with the Termix host.",
		opts:  [][2]string{{"--clear", "remove it (does not clear it on Termix)"}}},
	{name: "rm", group: "Entries", summary: "Delete an entry",
		usage: []string{"rm <name>"}},

	{name: "import", group: "Import and export", summary: "Import keys, ssh config or ssh-envs",
		usage: []string{
			"import keys <file|dir>... [--passphrase P]",
			"import ssh-config [file...]",
			"import envs [--env-dir D] [--key-dir D]",
		},
		about: "ssh-config reads ~/.ssh/config and ~/.ssh/config.d/*.conf by default, with the keys they use. " +
			"envs imports the old ~/.config/ssh-envs setup.",
		example: []string{"sshvault import ssh-config", "sshvault import keys ~/.ssh"}},
	{name: "export-key", group: "Import and export", summary: "Print a private key",
		usage:   []string{"export-key <name>"},
		example: []string{"sshvault export-key deploy > id_deploy"}},
	{name: "sshconfig", group: "Import and export", summary: "Regenerate the ssh config",
		usage: []string{"sshconfig [--print]"},
		opts:  [][2]string{{"--print", "print it instead of writing ~/.ssh/config.d/sshvault.conf"}}},

	{name: "init", group: "Vault and daemon", summary: "Create a new vault",
		usage: []string{"init"}},
	{name: "unlock", group: "Vault and daemon", summary: "Unlock the daemon",
		usage: []string{"unlock"},
		about: "Also caches the passphrase in the keyring, so the daemon unlocks at login."},
	{name: "lock", group: "Vault and daemon", summary: "Lock the daemon",
		usage: []string{"lock [--forget]"},
		about: "Stays locked, also across daemon restarts, until sshvault unlock or the next login " +
			"(where the keyring unlocks it again unless --forget was used).",
		opts: [][2]string{{"--forget", "also remove the passphrase from the keyring"}}},
	{name: "status", group: "Vault and daemon", summary: "Show settings and state",
		usage: []string{"status"}},
	{name: "move-vault", group: "Vault and daemon", summary: "Move the vault file",
		usage: []string{"move-vault <path|dir>"},
		about: "Settings, keyring and the running daemon follow. A path ending in / is a folder. " +
			"An existing vault with the same passphrase there is merged.",
		example: []string{"sshvault move-vault ~/Sync/"}},

	{name: "termix", group: "Termix", summary: "Connect to a Termix server",
		usage: []string{"termix setup --url URL --user NAME [options]"},
		about: "Verifies the login and stores the password or API key in the keyring.",
		opts: [][2]string{
			{"--api-key", "ask for a tmx_ API key instead of the password"},
			{"--direction D", "two-way (default), push or pull"},
			{"--interval S", "seconds between daemon syncs (default 300)"},
			{"--allow-http", "permit a plain http URL to another machine (unencrypted)"},
		},
		example: []string{"sshvault termix setup --url https://termix.example.com --user me"}},
	{name: "sync", group: "Termix", summary: "Sync with Termix now",
		usage: []string{"sync [options]"},
		about: "Deletions are only synced when syncDeletions is on (Termix form in the TUI) or with --prune.",
		opts: [][2]string{
			{"--dry-run", "show what would change"},
			{"--prune", "sync deletions this time, even many at once"},
			{"--direction D", "two-way, push or pull for this run"},
		}},

	{name: "install", group: "Setup", summary: "Install the binary and systemd service",
		usage: []string{"install [--keep-old-agent]"},
		about: "Copies itself to ~/.local/bin and takes over the standard ssh-agent socket.",
		opts:  [][2]string{{"--keep-old-agent", "leave the stock ssh-agent units alone"}}},
	{name: "uninstall", group: "Setup", summary: "Remove the service and binary",
		usage: []string{"uninstall [--restore-agent]"},
		about: "The vault is kept.",
		opts:  [][2]string{{"--restore-agent", "re-enable the stock ssh-agent"}}},
	{name: "update", group: "Setup", summary: "Update to the newest release",
		usage: []string{"update [--check]"},
		about: "The daemon checks for new releases and reports them (sshvault status, Status tab of the TUI, " +
			"where U installs them). With autoUpdate on it installs them by itself.",
		opts: [][2]string{{"--check", "only tell whether an update is available"}}},
	{name: "daemon", group: "Setup", summary: "Run the daemon in the foreground",
		usage: []string{"daemon"}},
}

func findHelp(name string) *cmdHelp {
	for i := range commands {
		if commands[i].name == name {
			return &commands[i]
		}
	}
	return nil
}

var (
	hBold = lipgloss.NewStyle().Bold(true)
	hCmd  = lipgloss.NewStyle().Foreground(lipgloss.Color("86"))
	hDim  = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
)

// printOverview is `sshvault help`: every command with one line, by group.
func printOverview(w io.Writer) {
	fmt.Fprintf(w, "%s %s\n", hBold.Render("sshvault"), version)
	fmt.Fprintln(w, "SSH keys, passwords and hosts in one encrypted file.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run "+hCmd.Render("sshvault")+" without a command to open the TUI.")
	for _, group := range groups {
		fmt.Fprintln(w)
		fmt.Fprintln(w, hBold.Render(group))
		for _, command := range commands {
			if command.group == group {
				fmt.Fprintf(w, "  %s %s\n", hCmd.Render(pad(command.name, 15)), command.summary)
			}
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "More about a command: "+hCmd.Render("sshvault help <command>"))
	fmt.Fprintln(w, "Instructions for AI agents: "+hCmd.Render("sshvault help agents"))
	fmt.Fprintln(w, hDim.Render("The vault passphrase is prompted, or read from $SSHVAULT_PASSPHRASE."))
}

// printCommand is `sshvault help <cmd>`.
func printCommand(w io.Writer, command *cmdHelp) {
	fmt.Fprintln(w, hBold.Render(command.name)+"  "+command.summary)
	fmt.Fprintln(w)
	for _, usage := range command.usage {
		fmt.Fprintln(w, "  "+hCmd.Render("sshvault "+usage))
	}
	if command.about != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, wrap(command.about, 76))
	}
	if len(command.opts) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, hBold.Render("Options"))
		wide := 0
		for _, opt := range command.opts {
			wide = max(wide, len(opt[0]))
		}
		for _, opt := range command.opts {
			fmt.Fprintf(w, "  %s  %s\n", pad(opt[0], wide), opt[1])
		}
	}
	if len(command.example) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, hBold.Render("Example"))
		for _, example := range command.example {
			fmt.Fprintln(w, "  "+example)
		}
	}
}

// runHelp handles `help`, `help <cmd>`.
func runHelp(w io.Writer, args []string) error {
	if len(args) == 0 {
		printOverview(w)
		return nil
	}
	if args[0] == "agents" {
		fmt.Fprint(w, agentNotes)
		return nil
	}
	command := findHelp(args[0])
	if command == nil {
		return fmt.Errorf("no command %q (see: sshvault help)", args[0])
	}
	printCommand(w, command)
	return nil
}

// agentNotes is `sshvault help agents`: plain text meant to be pasted into an
// agent's instruction file (AGENTS.md, CLAUDE.md, ...) as it is.
const agentNotes = `## SSH hosts and sudo (sshvault)

- Hosts: run ` + "`sshvault list hosts`" + ` or read ~/.ssh/config.d/sshvault.conf. Connect with ` + "`ssh <Host>`" + `, using the Host name exactly as written there (it picks the right key).
- To run a command as root on a host, use ` + "`sshvault sudo <Host> -- <command>`" + `. It enters the sudo password for you. Never try to read, print or ask for a sudo password, and do not use ` + "`sshvault show --secrets`" + `.
- There is no terminal: use non-interactive flags (apt-get -y, systemctl --no-pager, journalctl --no-pager).
- Pipes or redirects on the host: ` + "`sshvault sudo <Host> -- sh -c 'cmd | other > /root/file'`" + `.
- stdin is passed through: ` + "`cat file | sshvault sudo <Host> -- tee /etc/target`" + `.
- The exit code is the command's; 255 means ssh could not connect.
`

// usageErr is the error for wrong arguments: the usage plus where to read more.
func usageErr(name string) error {
	command := findHelp(name)
	if command == nil {
		return fmt.Errorf("wrong arguments (see: sshvault help)")
	}
	return fmt.Errorf("usage: sshvault %s\n(more: sshvault help %s)", strings.Join(command.usage, "\n       sshvault "), name)
}

func pad(s string, n int) string {
	if len(s) < n {
		return s + strings.Repeat(" ", n-len(s))
	}
	return s
}

// wrap breaks text into lines of at most n characters at spaces.
func wrap(text string, n int) string {
	var out, line []string
	width := 0
	for _, word := range strings.Fields(text) {
		if width > 0 && width+1+len(word) > n {
			out = append(out, strings.Join(line, " "))
			line, width = nil, 0
		}
		if width > 0 {
			width++
		}
		line, width = append(line, word), width+len(word)
	}
	if len(line) > 0 {
		out = append(out, strings.Join(line, " "))
	}
	return strings.Join(out, "\n")
}
