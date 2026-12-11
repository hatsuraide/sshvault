package main

import (
	"bufio"
	"fmt"
	"os"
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
	if v, ok := os.LookupEnv("SSHVAULT_PASSPHRASE"); ok {
		return v, nil
	}
	return readSecret(prompt)
}

func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(syscall.Stdin)) {
		b, err := term.ReadPassword(int(syscall.Stdin))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

func openVault() (*vault.Store, settings.Settings, error) {
	cfg, err := settings.Load()
	if err != nil {
		return nil, cfg, err
	}
	pw, err := readPassphrase("Vault passphrase: ")
	if err != nil {
		return nil, cfg, err
	}
	s, err := vault.Open(cfg.VaultPath, pw)
	return s, cfg, err
}

// flags: tiny parser for "--key value" pairs; repeated keys accumulate.
type flags struct {
	pos []string
	kv  map[string][]string
	on  map[string]bool
}

func parseFlags(args []string, bools ...string) flags {
	f := flags{kv: map[string][]string{}, on: map[string]bool{}}
	isBool := map[string]bool{}
	for _, b := range bools {
		isBool[b] = true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			f.pos = append(f.pos, a)
			continue
		}
		k := strings.TrimPrefix(a, "--")
		if isBool[k] {
			f.on[k] = true
		} else if i+1 < len(args) {
			i++
			f.kv[k] = append(f.kv[k], args[i])
		}
	}
	return f
}

func (f flags) get(k string) string {
	if v := f.kv[k]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

func dispatch(cmd string, args []string) error {
	switch cmd {
	case "import":
		return runImport(args)
	case "sshconfig":
		f := parseFlags(args, "print")
		s, cfg, err := openVault()
		if err != nil {
			return err
		}
		if f.on["print"] {
			fmt.Print(sshconfig.Render(s.Doc, func(c *vault.Entry) string {
				return filepath.Join(settings.PubDir(), sshconfig.Alias(c.Name)+".pub")
			}))
			return nil
		}
		return writeSSHConfig(s, cfg)
	case "termix":
		return runTermix(args)
	case "sync":
		return runSync(args)
	case "daemon":
		return runDaemon()
	case "unlock":
		return runUnlock()
	case "lock":
		f := parseFlags(args, "forget")
		cfg, err := settings.Load()
		if err != nil {
			return err
		}
		if f.on["forget"] {
			_ = keyring.Delete(cfg.VaultPath)
		}
		if _, err := agent.Ctl(cfg.Agent.Socket, "lock", ""); err != nil {
			return err
		}
		fmt.Println("locked")
		return nil
	case "install":
		f := parseFlags(args, "keep-old-agent")
		cfg, err := settings.LoadFile() // the service does not inherit this shell's SSHVAULT_* overrides
		if err != nil {
			return err
		}
		if os.Getenv("SSHVAULT_SOCKET") != "" || os.Getenv("SSHVAULT_VAULT") != "" {
			fmt.Println("note: SSHVAULT_SOCKET / SSHVAULT_VAULT in this shell are ignored by install; the service uses settings.json")
		}
		return install.Install(cfg.Agent.Socket, !f.on["keep-old-agent"])
	case "uninstall":
		f := parseFlags(args, "restore-agent")
		return install.Uninstall(f.on["restore-agent"])
	case "init":
		cfg, err := settings.Load()
		if err != nil {
			return err
		}
		pw, err := readPassphrase("New vault passphrase: ")
		if err != nil {
			return err
		}
		if pw == "" {
			return fmt.Errorf("empty passphrase")
		}
		if os.Getenv("SSHVAULT_PASSPHRASE") == "" {
			if again, _ := readSecret("Repeat passphrase: "); again != pw {
				return fmt.Errorf("passphrases do not match")
			}
		}
		if _, err := vault.Create(cfg.VaultPath, pw); err != nil {
			return err
		}
		if _, err := os.Stat(settings.Path()); os.IsNotExist(err) {
			_ = cfg.Save()
		}
		fmt.Println("created", cfg.VaultPath)
		return nil

	case "status":
		cfg, err := settings.Load()
		if err != nil {
			return err
		}
		_, statErr := os.Stat(cfg.VaultPath)
		if r, err := agent.Ctl(cfg.Agent.Socket, "status", ""); err == nil {
			state := "unlocked"
			if r.Locked {
				state = "LOCKED (run: sshvault unlock)"
			}
			fmt.Printf("daemon:   running, %s, %d keys\n", state, r.Keys)
			if r.LastSync != "" {
				fmt.Printf("sync:     last %s", r.LastSync)
				if r.SyncErr != "" {
					fmt.Printf(" FAILED: %s", r.SyncErr)
				}
				fmt.Println()
			}
			if r.Available != "" {
				fmt.Printf("update:   %s available (you have %s): sshvault update\n", r.Available, version)
			} else if r.Update != "" {
				fmt.Printf("update:   %s\n", r.Update)
			}
		} else {
			fmt.Println("daemon:   not running")
		}
		fmt.Printf("settings: %s\nvault:    %s (exists: %v)\nagent:    mode=%s socket=%s\ntermix:   enabled=%v url=%q\n",
			settings.Path(), cfg.VaultPath, statErr == nil, cfg.Agent.Mode, cfg.Agent.Socket, cfg.Termix.Enabled, cfg.Termix.URL)
		return nil

	case "list":
		s, _, err := openVault()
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
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "KIND\tNAME\tFOLDER\tDETAIL")
		for _, e := range s.Doc.Live(kind) {
			detail := string(e.CredType)
			if e.CredType == vault.CredKey && e.PrivateKey == "" {
				detail = "key (public only: add the private half with add-key)"
			}
			if e.Kind == vault.KindHost {
				if e.Hostname != "" {
					detail = fmt.Sprintf("%s@%s:%d", e.User, e.Hostname, portOr22(e.Port))
				}
				if len(e.Patterns) > 0 {
					detail += " [" + strings.Join(e.Patterns, " ") + "]"
				}
				detail = strings.TrimPrefix(detail, "@")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.Kind, e.Name, e.Folder, detail)
		}
		return w.Flush()

	case "show":
		f := parseFlags(args, "secrets")
		if len(f.pos) != 1 {
			return usageErr("show")
		}
		s, _, err := openVault()
		if err != nil {
			return err
		}
		e := s.Doc.Find(f.pos[0])
		if e == nil {
			return fmt.Errorf("no entry %q", f.pos[0])
		}
		cp := *e
		if !f.on["secrets"] {
			mask := func(s string) string {
				if s != "" {
					return "<hidden>"
				}
				return ""
			}
			cp.PrivateKey, cp.Passphrase, cp.Password, cp.SudoPassword = mask(cp.PrivateKey), mask(cp.Passphrase), mask(cp.Password), mask(cp.SudoPassword)
			cp.SudoBase = ""
		}
		return printEntry(&cp)

	case "move-vault":
		if len(args) != 1 {
			return usageErr("move-vault")
		}
		s, cfg, err := openVault()
		if err != nil {
			return err
		}
		next, warn, err := app.MoveVault(s, &cfg, args[0])
		if err != nil {
			return err
		}
		for _, w := range warn {
			fmt.Println("warning:", w)
		}
		fmt.Println("vault moved to", next.Path)
		return nil

	case "sudo":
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

	case "sudo-password":
		f := parseFlags(args, "clear")
		if len(f.pos) != 1 {
			return usageErr("sudo-password")
		}
		s, cfg, err := openVault()
		if err != nil {
			return err
		}
		e := s.Doc.FindKind(vault.KindHost, f.pos[0])
		if e == nil {
			return fmt.Errorf("no host %q", f.pos[0])
		}
		if f.on["clear"] {
			e.SudoPassword, e.SudoBase = "", ""
		} else {
			pw, err := readSecret("Sudo password: ")
			if err != nil {
				return err
			}
			e.SudoPassword = pw
		}
		s.Doc.Put(e)
		fmt.Println("updated sudo password of", e.Name)
		return commit(s, cfg)

	case "add-key":
		f := parseFlags(args, "force")
		if len(f.pos) != 2 {
			return usageErr("add-key")
		}
		raw, err := os.ReadFile(f.pos[1])
		if err != nil {
			return err
		}
		s, cfg, err := openVault()
		if err != nil {
			return err
		}
		pass := f.get("passphrase")
		if pass == "" {
			pass = os.Getenv("SSHVAULT_KEY_PASSPHRASE") // keeps it out of `ps` and shell history
		}
		e, err := s.Doc.UpsertKey(f.pos[0], raw, pass, f.on["force"])
		if err != nil {
			return err
		}
		if u := f.get("user"); u != "" {
			e.Username = u
		}
		if fo := f.get("folder"); fo != "" {
			e.Folder = fo
		}
		s.Doc.Put(e)
		fmt.Println("stored key", f.pos[0])
		return commit(s, cfg)

	case "gen-key":
		f := parseFlags(args, "force")
		if len(f.pos) != 1 {
			return usageErr("gen-key")
		}
		s, cfg, err := openVault()
		if err != nil {
			return err
		}
		if old := s.Doc.FindKind(vault.KindCredential, f.pos[0]); old != nil && !f.on["force"] {
			return fmt.Errorf("%q already exists (use --force to replace its key)", f.pos[0])
		}
		pass := f.get("passphrase")
		if pass == "" {
			pass = os.Getenv("SSHVAULT_KEY_PASSPHRASE")
		}
		comment := f.get("comment")
		if comment == "" {
			comment = vault.DefaultComment()
		}
		raw, err := vault.GenerateKey(f.get("type"), comment, pass)
		if err != nil {
			return err
		}
		e, err := s.Doc.UpsertKey(f.pos[0], raw, pass, true)
		if err != nil {
			return err
		}
		e.PublicKey += " " + comment
		if u := f.get("user"); u != "" {
			e.Username = u
		}
		if fo := f.get("folder"); fo != "" {
			e.Folder = fo
		}
		s.Doc.Put(e)
		fmt.Println(e.PublicKey)
		return commit(s, cfg)

	case "add-password":
		f := parseFlags(args, "force")
		if len(f.pos) != 1 {
			return usageErr("add-password")
		}
		pw, err := readSecret("Password to store: ")
		if err != nil {
			return err
		}
		s, cfg, err := openVault()
		if err != nil {
			return err
		}
		e := s.Doc.FindKind(vault.KindCredential, f.pos[0]) // same name = update
		verb := "updated"
		if e == nil {
			e = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindCredential, Name: f.pos[0]}
			verb = "added"
		} else if e.CredType != vault.CredPassword && (e.PrivateKey != "" || e.PublicKey != "") && !f.on["force"] {
			return fmt.Errorf("%q is a key credential (use --force to turn it into a password; its key is removed)", f.pos[0])
		}
		e.SetType(vault.CredPassword)
		e.Password = pw
		if v := f.get("user"); v != "" {
			e.Username = v
		}
		if v := f.get("folder"); v != "" {
			e.Folder = v
		}
		s.Doc.Put(e)
		fmt.Println(verb, "password", f.pos[0])
		return commit(s, cfg)

	case "add-host":
		f := parseFlags(args)
		if len(f.pos) != 2 {
			return usageErr("add-host")
		}
		s, cfg, err := openVault()
		if err != nil {
			return err
		}
		e := s.Doc.FindKind(vault.KindHost, f.pos[0]) // same name = update
		verb := "updated"
		if e == nil {
			e = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, Name: f.pos[0]}
			verb = "added"
		}
		if !vault.ValidHostname(f.pos[1]) {
			return fmt.Errorf("invalid hostname %q (no spaces, quotes, %% or other special characters)", f.pos[1])
		}
		e.Hostname = f.pos[1]
		if v := f.get("user"); v != "" {
			if !vault.ValidUser(v) {
				return fmt.Errorf("invalid user %q", v)
			}
			e.User = v
		}
		for _, p := range f.kv["pattern"] {
			if !vault.ValidPattern(p) {
				return fmt.Errorf("invalid pattern %q", p)
			}
		}
		if v := f.get("folder"); v != "" {
			e.Folder = v
		}
		if len(f.kv["pattern"]) > 0 {
			e.Patterns = f.kv["pattern"]
		}
		if p := f.get("port"); p != "" {
			if e.Port, err = strconv.Atoi(p); err != nil || e.Port < 1 || e.Port > 65535 {
				return fmt.Errorf("bad port %q", p)
			}
		}
		if j := f.get("jump"); j != "" {
			je := s.Doc.FindKind(vault.KindHost, j)
			if je == nil || je.ID == e.ID {
				return fmt.Errorf("no other host %q to jump through", j)
			}
			e.JumpHost = je.ID
		}
		if c := f.get("cred"); c != "" {
			ce := s.Doc.Find(c)
			if ce == nil || ce.Kind != vault.KindCredential {
				return fmt.Errorf("no credential %q", c)
			}
			e.CredentialID = ce.ID
		}
		s.Doc.Put(e)
		fmt.Println(verb, "host", e.Name)
		return commit(s, cfg)

	case "rm":
		if len(args) != 1 {
			return usageErr("rm")
		}
		s, cfg, err := openVault()
		if err != nil {
			return err
		}
		e := s.Doc.Find(args[0])
		if e == nil || !s.Doc.Delete(e.ID) {
			return fmt.Errorf("no entry %q", args[0])
		}
		return commit(s, cfg)

	case "export-key":
		if len(args) != 1 {
			return usageErr("export-key")
		}
		s, _, err := openVault()
		if err != nil {
			return err
		}
		e := s.Doc.Find(args[0])
		if e == nil || e.CredType != vault.CredKey {
			return fmt.Errorf("no key credential %q", args[0])
		}
		fmt.Print(e.PrivateKey)
		return nil
	}
	return fmt.Errorf("unknown command %q (try: sshvault help)", cmd)
}

func portOr22(p int) int {
	if p == 0 {
		return 22
	}
	return p
}

func printEntry(e *vault.Entry) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "%s\t%s\n", k, v)
		}
	}
	row("id", e.ID)
	row("kind", string(e.Kind))
	row("name", e.Name)
	row("folder", e.Folder)
	row("type", string(e.CredType))
	row("username", e.Username)
	row("hostname", e.Hostname)
	if e.Port != 0 {
		row("port", strconv.Itoa(e.Port))
	}
	row("user", e.User)
	row("credential", e.CredentialID)
	row("patterns", strings.Join(e.Patterns, " "))
	row("publicKey", e.PublicKey)
	row("privateKey", e.PrivateKey)
	row("passphrase", e.Passphrase)
	row("password", e.Password)
	row("sudo password", e.SudoPassword)
	if e.Kind == vault.KindHost {
		row("run as root", "sshvault sudo "+sshconfig.Alias(e.Name)+" -- <command>")
	}
	row("updated", e.UpdatedAt.Format("2006-01-02 15:04:05Z"))
	return w.Flush()
}
