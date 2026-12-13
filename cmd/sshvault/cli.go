package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/google/uuid"
	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/app"
	"github.com/hatsuraide/sshvault/internal/install"
	"github.com/hatsuraide/sshvault/internal/keyring"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/sshconfig"
	"github.com/hatsuraide/sshvault/internal/vault"
	"golang.org/x/term"
)

// readPassphrase returns $SSHVAULT_PASSPHRASE if set, else prompts.
func readPassphrase(prompt string) (string, error) {
	if passphrase, ok := os.LookupEnv("SSHVAULT_PASSPHRASE"); ok {
		return passphrase, nil
	}
	return readSecret(prompt)
}

func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(syscall.Stdin)) {
		secret, err := term.ReadPassword(int(syscall.Stdin))
		fmt.Fprintln(os.Stderr)
		return string(secret), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

func openVault() (*vault.Store, settings.Settings, error) {
	cfg, err := settings.Load()
	if err != nil {
		return nil, cfg, err
	}
	passphrase, err := readPassphrase("Vault passphrase: ")
	if err != nil {
		return nil, cfg, err
	}
	store, err := vault.Open(cfg.VaultPath, passphrase)
	return store, cfg, err
}

// flags: tiny parser for "--key value" pairs; repeated keys accumulate.
type flags struct {
	args   []string            // positional arguments
	values map[string][]string // --key value, every value given
	set    map[string]bool     // boolean flags that were given
}

func parseFlags(args []string, bools ...string) flags {
	parsed := flags{values: map[string][]string{}, set: map[string]bool{}}
	isBool := map[string]bool{}
	for _, name := range bools {
		isBool[name] = true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			parsed.args = append(parsed.args, arg)
			continue
		}
		key := strings.TrimPrefix(arg, "--")
		if isBool[key] {
			parsed.set[key] = true
		} else if i+1 < len(args) {
			i++
			parsed.values[key] = append(parsed.values[key], args[i])
		}
	}
	return parsed
}

// get returns the last value given for key ("" if none).
func (f flags) get(key string) string {
	if values := f.values[key]; len(values) > 0 {
		return values[len(values)-1]
	}
	return ""
}

func dispatch(cmd string, args []string) error {
	switch cmd {
	case "import":
		return runImport(args)
	case "sshconfig":
		return runSSHConfig(args)
	case "termix":
		return runTermix(args)
	case "sync":
		return runSync(args)
	case "daemon":
		return runDaemon()
	case "unlock":
		return runUnlock()
	case "lock":
		return runLock(args)
	case "install":
		return runInstall(args)
	case "uninstall":
		opts := parseFlags(args, "restore-agent")
		return install.Uninstall(opts.set["restore-agent"])
	case "init":
		return runInit()
	case "status":
		return runStatus()
	case "list":
		return runList(args)
	case "show":
		return runShow(args)
	case "move-vault":
		return runMoveVault(args)
	case "ssh":
		return runSSH(args)
	case "proxy": // the right number of arguments is handled in run
		return usageErr("proxy")
	case "sudo":
		return runSudo(args)
	case "sudo-password":
		return runSudoPassword(args)
	case "add-key":
		return runAddKey(args)
	case "gen-key":
		return runGenKey(args)
	case "add-password":
		return runAddPassword(args)
	case "add-host":
		return runAddHost(args)
	case "rm":
		return runRemove(args)
	case "export-key":
		return runExportKey(args)
	}
	return fmt.Errorf("unknown command %q (try: sshvault help)", cmd)
}

func runSSHConfig(args []string) error {
	opts := parseFlags(args, "print")
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	if opts.set["print"] {
		fmt.Print(sshconfig.Render(store.Doc, func(cred *vault.Entry) string {
			return filepath.Join(settings.PubDir(), sshconfig.PubFile(cred))
		}, app.SSHConfigOptions(cfg)))
		return nil
	}
	return writeSSHConfig(store, cfg)
}

func runLock(args []string) error {
	opts := parseFlags(args, "forget")
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	if opts.set["forget"] {
		_ = keyring.Delete(cfg.VaultPath)
	}
	if _, err := agent.Ctl(cfg.Agent.Socket, "lock", ""); err != nil {
		return err
	}
	fmt.Println("locked")
	return nil
}

func runInstall(args []string) error {
	opts := parseFlags(args, "keep-old-agent")
	cfg, err := settings.LoadFile() // the service does not inherit this shell's SSHVAULT_* overrides
	if err != nil {
		return err
	}
	if os.Getenv("SSHVAULT_SOCKET") != "" || os.Getenv("SSHVAULT_VAULT") != "" {
		fmt.Println("note: SSHVAULT_SOCKET / SSHVAULT_VAULT in this shell are ignored by install; the service uses settings.json")
	}
	return install.Install(cfg.Agent.Socket, !opts.set["keep-old-agent"])
}

func runInit() error {
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	passphrase, err := readPassphrase("New vault passphrase: ")
	if err != nil {
		return err
	}
	if passphrase == "" {
		return fmt.Errorf("empty passphrase")
	}
	if os.Getenv("SSHVAULT_PASSPHRASE") == "" {
		if again, _ := readSecret("Repeat passphrase: "); again != passphrase {
			return fmt.Errorf("passphrases do not match")
		}
	}
	if _, err := vault.Create(cfg.VaultPath, passphrase); err != nil {
		return err
	}
	if _, err := os.Stat(settings.Path()); os.IsNotExist(err) {
		_ = cfg.Save()
	}
	fmt.Println("created", cfg.VaultPath)
	return nil
}

func runStatus() error {
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	_, statErr := os.Stat(cfg.VaultPath)
	if status, err := agent.Ctl(cfg.Agent.Socket, "status", ""); err == nil {
		state := "unlocked"
		if status.Locked {
			state = "LOCKED (run: sshvault unlock)"
		}
		fmt.Printf("daemon:   running, %s, %d keys\n", state, status.Keys)
		if status.LastSync != "" {
			fmt.Printf("sync:     last %s", status.LastSync)
			if status.SyncErr != "" {
				fmt.Printf(" FAILED: %s", status.SyncErr)
			}
			fmt.Println()
		}
		if status.Available != "" {
			fmt.Printf("update:   %s available (you have %s): sshvault update\n", status.Available, version)
		} else if status.Update != "" {
			fmt.Printf("update:   %s\n", status.Update)
		}
	} else {
		fmt.Println("daemon:   not running")
	}
	fmt.Printf("settings: %s\nvault:    %s (exists: %v)\nagent:    mode=%s socket=%s\ntermix:   enabled=%v url=%q\n",
		settings.Path(), cfg.VaultPath, statErr == nil, cfg.Agent.Mode, cfg.Agent.Socket, cfg.Termix.Enabled, cfg.Termix.URL)
	return nil
}

func runList(args []string) error {
	store, _, err := openVault()
	if err != nil {
		return err
	}
	kind := vault.Kind("")
	if len(args) > 0 {
		switch args[0] {
		case "hosts", "host":
			kind = vault.KindHost
		case "credentials", "creds", "credential":
			kind = vault.KindCredential
		default:
			return fmt.Errorf("unknown list filter %q", args[0])
		}
	}
	table := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "KIND\tNAME\tFOLDER\tDETAIL")
	for _, entry := range store.Doc.Live(kind) {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", entry.Kind, entry.Name, entry.Folder, listDetail(entry))
	}
	return table.Flush()
}

// listDetail is the DETAIL column of `sshvault list`.
func listDetail(entry *vault.Entry) string {
	detail := string(entry.CredType)
	if entry.CredType == vault.CredKey && entry.PrivateKey == "" {
		detail = "key (public only: add the private half with add-key)"
	}
	if entry.Kind == vault.KindHost {
		if entry.Hostname != "" {
			detail = fmt.Sprintf("%s@%s:%d", entry.User, entry.Hostname, portOr22(entry.Port))
		}
		if len(entry.Patterns) > 0 {
			detail += " [" + strings.Join(entry.Patterns, " ") + "]"
		}
		detail = strings.TrimPrefix(detail, "@")
	}
	return detail
}

func runShow(args []string) error {
	opts := parseFlags(args, "secrets")
	if len(opts.args) != 1 {
		return usageErr("show")
	}
	store, _, err := openVault()
	if err != nil {
		return err
	}
	entry := store.Doc.Find(opts.args[0])
	if entry == nil {
		return fmt.Errorf("no entry %q", opts.args[0])
	}
	shown := *entry
	if !opts.set["secrets"] {
		mask := func(secret string) string {
			if secret != "" {
				return "<hidden>"
			}
			return ""
		}
		shown.PrivateKey, shown.Passphrase = mask(shown.PrivateKey), mask(shown.Passphrase)
		shown.Password, shown.SudoPassword = mask(shown.Password), mask(shown.SudoPassword)
		shown.SudoBase = ""
	}
	return printEntry(&shown)
}

func runMoveVault(args []string) error {
	if len(args) != 1 {
		return usageErr("move-vault")
	}
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	next, warnings, err := app.MoveVault(store, &cfg, args[0])
	if err != nil {
		return err
	}
	for _, warning := range warnings {
		fmt.Println("warning:", warning)
	}
	fmt.Println("vault moved to", next.Path)
	return nil
}

func runSudo(args []string) error {
	if len(args) > 1 && args[1] == "--" {
		args = append(args[:1:1], args[2:]...)
	}
	if len(args) < 2 || args[0] == "--" {
		return usageErr("sudo")
	}
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	code, err := agent.Sudo(cfg.Agent.Socket, args[0], args[1:], os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		return err
	}
	os.Exit(code)
	return nil
}

// runSSH logs in with the stored password through the daemon, or runs plain
// ssh when the host has none (keys, hosts outside the vault, another user).
func runSSH(args []string) error {
	if len(args) > 1 && args[1] == "--" {
		args = append(args[:1:1], args[2:]...)
	}
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		return usageErr("ssh")
	}
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	code, plain, err := agent.SSH(cfg.Agent.Socket, args[0], args[1:], os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		return err
	}
	if plain {
		sshPath, err := exec.LookPath("ssh")
		if err != nil {
			return err
		}
		return syscall.Exec(sshPath, append([]string{"ssh", args[0]}, args[1:]...), os.Environ())
	}
	os.Exit(code)
	return nil
}

func runSudoPassword(args []string) error {
	opts := parseFlags(args, "clear")
	if len(opts.args) != 1 {
		return usageErr("sudo-password")
	}
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	host := store.Doc.FindKind(vault.KindHost, opts.args[0])
	if host == nil {
		return fmt.Errorf("no host %q", opts.args[0])
	}
	if opts.set["clear"] {
		host.SudoPassword, host.SudoBase = "", ""
	} else {
		sudoPassword, err := readSecret("Sudo password: ")
		if err != nil {
			return err
		}
		host.SudoPassword = sudoPassword
	}
	store.Doc.Put(host)
	fmt.Println("updated sudo password of", host.Name)
	return commit(store, cfg)
}

// keyPassphrase is the --passphrase flag, else $SSHVAULT_KEY_PASSPHRASE
// (which keeps it out of `ps` and shell history).
func keyPassphrase(opts flags) string {
	if passphrase := opts.get("passphrase"); passphrase != "" {
		return passphrase
	}
	return os.Getenv("SSHVAULT_KEY_PASSPHRASE")
}

// applyUserFolder sets a credential's --user and --folder if given.
func applyUserFolder(cred *vault.Entry, opts flags) {
	if user := opts.get("user"); user != "" {
		cred.Username = user
	}
	if folder := opts.get("folder"); folder != "" {
		cred.Folder = folder
	}
}

func runAddKey(args []string) error {
	opts := parseFlags(args, "force")
	if len(opts.args) != 2 {
		return usageErr("add-key")
	}
	raw, err := os.ReadFile(opts.args[1])
	if err != nil {
		return err
	}
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	cred, err := store.Doc.UpsertKey(opts.args[0], raw, keyPassphrase(opts), opts.set["force"])
	if err != nil {
		return err
	}
	applyUserFolder(cred, opts)
	store.Doc.Put(cred)
	fmt.Println("stored key", opts.args[0])
	return commit(store, cfg)
}

func runGenKey(args []string) error {
	opts := parseFlags(args, "force")
	if len(opts.args) != 1 {
		return usageErr("gen-key")
	}
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	if existing := store.Doc.FindKind(vault.KindCredential, opts.args[0]); existing != nil && !opts.set["force"] {
		return fmt.Errorf("%q already exists (use --force to replace its key)", opts.args[0])
	}
	passphrase := keyPassphrase(opts)
	comment := opts.get("comment")
	if comment == "" {
		comment = vault.DefaultComment()
	}
	raw, err := vault.GenerateKey(opts.get("type"), comment, passphrase)
	if err != nil {
		return err
	}
	cred, err := store.Doc.UpsertKey(opts.args[0], raw, passphrase, true)
	if err != nil {
		return err
	}
	cred.PublicKey += " " + comment
	applyUserFolder(cred, opts)
	store.Doc.Put(cred)
	fmt.Println(cred.PublicKey)
	return commit(store, cfg)
}

func runAddPassword(args []string) error {
	opts := parseFlags(args, "force")
	if len(opts.args) != 1 {
		return usageErr("add-password")
	}
	password, err := readSecret("Password to store: ")
	if err != nil {
		return err
	}
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	cred := store.Doc.FindKind(vault.KindCredential, opts.args[0]) // same name = update
	verb := "updated"
	if cred == nil {
		cred = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindCredential, Name: opts.args[0]}
		verb = "added"
	} else if cred.CredType != vault.CredPassword && (cred.PrivateKey != "" || cred.PublicKey != "") && !opts.set["force"] {
		return fmt.Errorf("%q is a key credential (use --force to turn it into a password; its key is removed)", opts.args[0])
	}
	cred.SetType(vault.CredPassword)
	cred.Password = password
	applyUserFolder(cred, opts)
	store.Doc.Put(cred)
	fmt.Println(verb, "password", opts.args[0])
	return commit(store, cfg)
}

func runAddHost(args []string) error {
	opts := parseFlags(args)
	if len(opts.args) != 2 {
		return usageErr("add-host")
	}
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	host := store.Doc.FindKind(vault.KindHost, opts.args[0]) // same name = update
	verb := "updated"
	if host == nil {
		host = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, Name: opts.args[0]}
		verb = "added"
	}
	if !vault.ValidHostname(opts.args[1]) {
		return fmt.Errorf("invalid hostname %q (no spaces, quotes, %% or other special characters)", opts.args[1])
	}
	host.Hostname = opts.args[1]
	if user := opts.get("user"); user != "" {
		if !vault.ValidUser(user) {
			return fmt.Errorf("invalid user %q", user)
		}
		host.User = user
	}
	for _, pattern := range opts.values["pattern"] {
		if !vault.ValidPattern(pattern) {
			return fmt.Errorf("invalid pattern %q", pattern)
		}
	}
	if folder := opts.get("folder"); folder != "" {
		host.Folder = folder
	}
	if len(opts.values["pattern"]) > 0 {
		host.Patterns = opts.values["pattern"]
	}
	if port := opts.get("port"); port != "" {
		if host.Port, err = strconv.Atoi(port); err != nil || host.Port < 1 || host.Port > 65535 {
			return fmt.Errorf("bad port %q", port)
		}
	}
	if jumpName := opts.get("jump"); jumpName != "" {
		jump := store.Doc.FindKind(vault.KindHost, jumpName)
		if jump == nil || jump.ID == host.ID {
			return fmt.Errorf("no other host %q to jump through", jumpName)
		}
		host.JumpHost = jump.ID
	}
	if credRef := opts.get("cred"); credRef != "" {
		cred := store.Doc.Find(credRef)
		if cred == nil || cred.Kind != vault.KindCredential {
			return fmt.Errorf("no credential %q", credRef)
		}
		host.CredentialID = cred.ID
	}
	switch proxy := opts.get("socks5"); {
	case proxy == "none":
		host.Socks5 = ""
	case proxy != "" && !vault.ValidSocks5(proxy):
		return fmt.Errorf("invalid SOCKS5 proxy %q (host:port, e.g. 127.0.0.1:9150)", proxy)
	case proxy != "":
		host.Socks5 = proxy
	}
	switch command := opts.get("proxy-command"); {
	case command == "none":
		host.ProxyCommand = ""
	case command != "" && !vault.ValidProxyCommand(command):
		return fmt.Errorf("the proxy command must be one line")
	case command != "":
		host.ProxyCommand = command
	}
	store.Doc.Put(host)
	fmt.Println(verb, "host", host.Name)
	return commit(store, cfg)
}

func runRemove(args []string) error {
	if len(args) != 1 {
		return usageErr("rm")
	}
	store, cfg, err := openVault()
	if err != nil {
		return err
	}
	entry := store.Doc.Find(args[0])
	if entry == nil || !store.Doc.Delete(entry.ID) {
		return fmt.Errorf("no entry %q", args[0])
	}
	return commit(store, cfg)
}

func runExportKey(args []string) error {
	if len(args) != 1 {
		return usageErr("export-key")
	}
	store, _, err := openVault()
	if err != nil {
		return err
	}
	cred := store.Doc.Find(args[0])
	if cred == nil || cred.CredType != vault.CredKey {
		return fmt.Errorf("no key credential %q", args[0])
	}
	fmt.Print(cred.PrivateKey)
	return nil
}

func portOr22(port int) int {
	if port == 0 {
		return 22
	}
	return port
}

func printEntry(entry *vault.Entry) error {
	table := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	row := func(label, value string) {
		if value != "" {
			fmt.Fprintf(table, "%s\t%s\n", label, value)
		}
	}
	row("id", entry.ID)
	row("kind", string(entry.Kind))
	row("name", entry.Name)
	row("folder", entry.Folder)
	row("type", string(entry.CredType))
	row("username", entry.Username)
	row("hostname", entry.Hostname)
	if entry.Port != 0 {
		row("port", strconv.Itoa(entry.Port))
	}
	row("user", entry.User)
	row("credential", entry.CredentialID)
	row("patterns", strings.Join(entry.Patterns, " "))
	row("publicKey", entry.PublicKey)
	row("privateKey", entry.PrivateKey)
	row("passphrase", entry.Passphrase)
	row("password", entry.Password)
	row("sudo password", entry.SudoPassword)
	if entry.Kind == vault.KindHost {
		row("run as root", "sshvault sudo "+sshconfig.Alias(entry.Name)+" -- <command>")
	}
	row("updated", entry.UpdatedAt.Format("2006-01-02 15:04:05Z"))
	return table.Flush()
}
