// Package tui is the Bubble Tea interface for sshvault: status, hosts,
// credentials, settings and sync. It is a thin layer over the same packages
// the CLI uses, so everything it does can also be done with arguments.
package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/google/uuid"
	"github.com/hatsuraide/sshvault/internal/agent"
	"github.com/hatsuraide/sshvault/internal/app"
	"github.com/hatsuraide/sshvault/internal/settings"
	"github.com/hatsuraide/sshvault/internal/termix"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// Version is the running sshvault version (set by main).
var Version = "dev"

type tab int

const (
	tabStatus tab = iota
	tabHosts
	tabCreds
	tabSettings
	tabSync
)

var tabNames = []string{"Status", "Hosts", "Credentials", "Settings", "Sync"}

type mode int

const (
	modeLocked mode = iota // needs the passphrase or a first-run wizard (form is set)
	modeMain
)

type model struct {
	cfg           settings.Settings
	store         *vault.Store
	mode          mode
	tab           tab
	width, height int

	form     *form
	formKind string
	editID   string
	wizard   bool

	cursor    [2]int // hosts, credentials
	filter    string
	filtering bool
	reveal    bool
	confirm   string    // pending delete: entry ID
	copyMenu  bool      // "c" was pressed: the next key picks what to copy
	clipSeq   int       // last copied secret, cleared from the clipboard later
	clipHash  string    // sha256 of that secret ("" once cleared)
	clipUntil time.Time // when it is cleared
	notice    string
	err       string

	status    *agent.CtlResp
	statusErr string
	updating  bool // an update is being installed

	syncing bool
	syncRes *termix.Result
	syncDry bool
}

// restartDaemon applies changed settings to the running daemon (replaced in tests).
var restartDaemon = app.RestartDaemon

// daemonSyncNow asks the running daemon to sync now (replaced in tests).
var daemonSyncNow = func(cfg settings.Settings) error { _, err := agent.Ctl(cfg.Agent.Socket, "sync", ""); return err }

type restartedMsg struct {
	what      string // "settings" / "Termix connection"
	restarted bool
	err       error
}

type tickMsg time.Time
type statusMsg struct {
	resp *agent.CtlResp
	err  error
}
type syncDoneMsg struct {
	res   *termix.Result
	store *vault.Store // the merged store to continue with (nil on error)
	err   error
	dry   bool
}

func newModel(cfg settings.Settings, store *vault.Store) model {
	m := model{cfg: cfg, store: store, width: 100, height: 30}
	switch {
	case store != nil:
		m.mode = modeMain
	default:
		m.mode = modeLocked
		if _, err := os.Stat(cfg.VaultPath); err != nil {
			m.wizard = true
			m.openForm("create", createForm())
		} else {
			m.openForm("unlock", unlockForm())
		}
	}
	return m
}

// Run starts the TUI. It first tries the stored passphrase (keyring/env).
func Run(cfg settings.Settings) error {
	var store *vault.Store
	if _, err := os.Stat(cfg.VaultPath); err == nil {
		if passphrase := app.StoredPassphrase(cfg); passphrase != "" {
			store, _ = vault.Open(cfg.VaultPath, passphrase)
		}
	}
	final, err := tea.NewProgram(newModel(cfg, store), tea.WithAltScreen()).Run()
	if finalModel, ok := final.(model); ok && finalModel.clipHash != "" {
		clearClipboardLater(finalModel.clipHash, finalModel.clipUntil)
	}
	return err
}

func (m model) Init() tea.Cmd { return tea.Batch(fetchStatus(m.cfg), tick()) }

func tick() tea.Cmd {
	return tea.Tick(3*time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func fetchStatus(cfg settings.Settings) tea.Cmd {
	return func() tea.Msg {
		resp, err := agent.Ctl(cfg.Agent.Socket, "status", "")
		return statusMsg{resp, err}
	}
}

func (m *model) openForm(kind string, next *form) {
	m.form, m.formKind, m.err, m.notice = next, kind, "", ""
}

// ---------- forms ----------

func createForm() *form {
	return quickForm("Welcome to sshvault — create your vault",
		"No recovery if you lose the passphrase.",
		secretField("pass", "Passphrase", ""),
		secretField("pass2", "Repeat passphrase", ""))
}

func unlockForm() *form {
	return quickForm("Unlock vault", "", secretField("pass", "Passphrase", ""))
}

func termixWizardForm(termixCfg settings.Termix) *form {
	return quickForm("Termix sync (optional)", "Empty URL = skip",
		textField("url", "Termix URL", "", termixCfg.URL),
		textField("user", "Username", "", termixCfg.Username),
		secretField("secret", "Password or API key", ""))
}

const none = "(none)"

// pick builds the choices for a selector: "(none)" plus the given names.
func pick(names []string) []string { return append([]string{none}, names...) }

func hostForm(m *model, host *vault.Entry) *form {
	var name, hostname, port, user, cred, folder, patterns, jump, socks5, proxyCommand string
	if host != nil {
		name, hostname, user, folder = host.Name, host.Hostname, host.User, host.Folder
		socks5, proxyCommand = host.Socks5, host.ProxyCommand
		if host.Port != 0 {
			port = strconv.Itoa(host.Port)
		}
		patterns = strings.Join(host.Patterns, " ")
		if credEntry := m.store.Doc.Get(host.CredentialID); credEntry != nil && !credEntry.Deleted {
			cred = credEntry.Name
		}
		if jumpEntry := m.store.Doc.Get(host.JumpHost); jumpEntry != nil && !jumpEntry.Deleted {
			jump = jumpEntry.Name
		}
	}
	var credNames, hostNames []string
	for _, credEntry := range m.store.Doc.Live(vault.KindCredential) {
		credNames = append(credNames, credEntry.Name)
	}
	for _, other := range m.store.Doc.Live(vault.KindHost) {
		if host == nil || other.ID != host.ID {
			hostNames = append(hostNames, other.Name)
		}
	}
	sort.Strings(credNames)
	sort.Strings(hostNames)
	title := "Add host"
	if host != nil {
		title = "Edit host"
	}
	return newForm(title, "",
		textField("name", "Name", "", name),
		textField("hostname", "Hostname / IP", "", hostname),
		textField("port", "Port", "Empty = 22", port),
		textField("user", "User", "Empty = the credential's username", user),
		choiceField("cred", "Credential", "Keys and passwords (managed on the Credentials tab).", pick(credNames), orNone(cred)),
		textField("folder", "Folder / environment", "", folder),
		textField("patterns", "Extra Host patterns", "e.g. *.lan 10.3.0.*", patterns),
		choiceField("jump", "Jump host", "Host to connect through (ProxyJump)", pick(hostNames), orNone(jump)),
		textField("socks5", "SOCKS5 proxy", "host:port, e.g. Tor 127.0.0.1:9150. Synced with Termix.", socks5),
		textField("proxycmd", "ProxyCommand", "Command ssh runs to reach the host (%h %p). Not synced; wins over SOCKS5.", proxyCommand),
		secretField("sudo", "Sudo password", "Synced to the Termix host, never offered to ssh."+sudoKeep(host)))
}

func sudoKeep(host *vault.Entry) string {
	if host != nil && host.SudoPassword != "" {
		return " Empty = keep"
	}
	return ""
}

func orNone(s string) string {
	if s == "" {
		return none
	}
	return s
}

func credForm(cred *vault.Entry) *form {
	var name, user, folder string
	if cred != nil {
		name, user, folder = cred.Name, cred.Username, cred.Folder
	}
	title, typ := "Add credential", "key"
	if cred != nil {
		title = "Edit credential"
		if cred.CredType == vault.CredPassword {
			typ = "password"
		}
	}
	passphrase := secretField("passphrase", "Key passphrase", "").onlyFor("key").keeps()
	if cred != nil && cred.Passphrase != "" {
		passphrase = passphrase.resettable("remove")
	}
	result := newForm(title, "",
		textField("name", "Name", "", name),
		choiceField("type", "Type", "", []string{"key", "password"}, typ),
		textField("user", "Username", "", user),
		textField("folder", "Folder", "", folder),
		textField("keyfile", "Private key", "Paste the key or a file path.", "").long().generator().onlyFor("key").keeps(),
		choiceField("keytype", "Key type", "", vault.KeyTypes, vault.KeyTypes[0]).onlyFor("key").forGenerate(),
		placeholder(textField("comment", "Comment", "", ""), vault.DefaultComment()).onlyFor("key").forGenerate(),
		passphrase,
		secretField("password", "Password", "").onlyFor("password").keeps())
	if cred != nil {
		result.origType = typ // switching the type is like adding: nothing to keep
	}
	return result
}

func settingsForm(cfg settings.Settings) *form {
	return newForm("Settings", "",
		choiceField("agentMode", "Agent mode", "own: own socket · push: another agent · both", []string{"own", "push", "both"}, cfg.Agent.Mode),
		textField("socket", "Agent socket", "SSH_AUTH_SOCK", tildify(cfg.Agent.Socket)),
		textField("pushTarget", "Push target socket", "", tildify(cfg.Agent.PushTarget)),
		choiceField("keyring", "Unlock via keyring", "Unlocks the daemon at login", []string{"yes", "no"}, yesNo(cfg.KeyringUnlock)),
		choiceField("autoUpdate", "Auto-update", "The daemon installs new releases (no: it only tells you here)", []string{"yes", "no"}, yesNo(cfg.AutoUpdate)),
		choiceField("sudoCommand", "sshvault sudo", "Runs commands as root with the stored sudo password, without showing it", []string{"yes", "no"}, yesNo(cfg.SudoCommand)),
		choiceField("agentKeysForAllHosts", "Keys for other hosts", "ssh offers every agent key to hosts not in the vault (no: servers often disconnect after a few)", []string{"yes", "no"}, yesNo(cfg.AgentKeysForAllHosts)),
		textField("sshConfig", "ssh config output", "", tildify(cfg.SSHConfigPath)))
}

func moveForm(cfg settings.Settings) *form {
	return quickForm("Move the vault file", "",
		textField("dest", "Move to", "An existing vault there is merged.", tildify(cfg.VaultPath)))
}

func termixForm(cfg settings.Settings) *form {
	termixCfg := cfg.Termix
	return newForm("Termix connection", "",
		choiceField("tEnabled", "Termix sync", "", []string{"yes", "no"}, yesNo(termixCfg.Enabled)),
		textField("tURL", "Server URL", "", termixCfg.URL),
		textField("tUser", "Username", "", termixCfg.Username),
		secretField("tSecret", "Password / API key", "Empty = keep"),
		choiceField("tDir", "Sync direction", "push: vault → Termix · pull: Termix → vault", []string{"two-way", "push", "pull"}, termixCfg.Direction),
		choiceField("tDel", "Sync deletions", "Deleting on one side deletes on the other", []string{"no", "yes"}, yesNo(termixCfg.SyncDeletions)),
		textField("tInterval", "Sync interval (s)", "Minimum 10", strconv.Itoa(termixCfg.IntervalSeconds)))
}

func exportForm(name string) *form {
	home, _ := os.UserHomeDir()
	return quickForm("Export private key: "+name, "Unencrypted, mode 600",
		textField("path", "Write to", "", filepath.Join(home, ".ssh", name)))
}

// ---------- update ----------

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tickMsg:
		return m, tea.Batch(fetchStatus(m.cfg), tick())
	case statusMsg:
		m.status, m.statusErr = msg.resp, ""
		if msg.err != nil {
			m.status, m.statusErr = nil, msg.err.Error()
		}
	case updateDoneMsg:
		return m.updateDone(msg)
	case restartedMsg:
		switch {
		case msg.err != nil:
			m.err = msg.what + " saved, but " + msg.err.Error()
		case msg.restarted:
			m.notice = msg.what + " saved, daemon restarted"
		default:
			m.notice = msg.what + " saved"
		}
		return m, fetchStatus(m.cfg)
	case clipClearMsg:
		if int(msg) == m.clipSeq && m.clipHash != "" { // nothing newer was copied meanwhile
			clearIfOurs(m.clipHash)
			m.clipHash = ""
		}
	case syncDoneMsg:
		m.syncing, m.syncRes, m.syncDry = false, msg.res, msg.dry
		if msg.store != nil && !msg.dry {
			m.store = msg.store
		}
		if msg.err != nil {
			m.err = msg.err.Error()
		} else if msg.res != nil && len(msg.res.Errors) > 0 {
			m.err = fmt.Sprintf("%d of %d changes failed (listed above)", len(msg.res.Errors), msg.res.Changes())
		} else {
			m.notice = "sync finished"
		}
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
		if m.form != nil {
			result, cmd := m.form.handle(msg)
			switch result {
			case formSubmit:
				return m.submit()
			case formCancel:
				if m.mode == modeLocked {
					return m, tea.Quit
				}
				m.form = nil
			}
			return m, cmd
		}
		return m.mainKey(msg)
	}
	return m, nil
}

func (m model) fail(err error) (tea.Model, tea.Cmd) {
	m.err, m.notice = err.Error(), ""
	return m, nil
}

func (m model) saved(what string) (tea.Model, tea.Cmd) {
	if err := app.Commit(m.store, m.cfg); err != nil {
		return m.fail(err)
	}
	m.form, m.err, m.notice = nil, "", what
	return m, nil
}

func (m model) submit() (tea.Model, tea.Cmd) {
	input := m.form
	switch m.formKind {
	case "create":
		if input.getRaw("pass") == "" || input.getRaw("pass") != input.getRaw("pass2") {
			return m.fail(fmt.Errorf("passphrases are empty or do not match"))
		}
		store, err := vault.Create(m.cfg.VaultPath, input.getRaw("pass"))
		if err != nil {
			return m.fail(err)
		}
		m.store = store
		app.Unlock(m.cfg, input.getRaw("pass"))
		_ = m.cfg.Save()
		m.openForm("wiz-termix", termixWizardForm(m.cfg.Termix))
	case "unlock":
		store, err := vault.Open(m.cfg.VaultPath, input.getRaw("pass"))
		if err != nil {
			return m.fail(err)
		}
		m.store = store
		app.Unlock(m.cfg, input.getRaw("pass"))
		m.mode, m.form, m.err = modeMain, nil, ""
	case "wiz-termix":
		if url := input.get("url"); url != "" {
			termixCfg := m.cfg.Termix
			termixCfg.URL, termixCfg.Username = strings.TrimRight(url, "/"), input.get("user")
			if termixCfg.Username == "" || input.getRaw("secret") == "" {
				return m.fail(fmt.Errorf("username and password/API key are required (or clear the URL to skip)"))
			}
			if err := app.SaveTermixSecret(termixCfg, input.getRaw("secret"), nil); err != nil {
				return m.fail(err)
			}
			termixCfg.Enabled = true
			m.cfg.Termix = termixCfg
			_ = m.cfg.Save()
		}
		m.mode, m.wizard = modeMain, false
		return m.saved("vault created")
	case "host":
		return m.submitHost()
	case "cred":
		return m.submitCred()
	case "settings":
		return m.submitSettings()
	case "termix":
		return m.submitTermix()
	case "move":
		next, warnings, err := app.MoveVault(m.store, &m.cfg, input.get("dest"))
		if err != nil {
			return m.fail(err)
		}
		m.store, m.form, m.err = next, nil, strings.Join(warnings, "; ")
		m.notice = "vault moved to " + tildify(next.Path)
		return m, fetchStatus(m.cfg)
	case "export":
		cred := m.store.Doc.Get(m.editID)
		path := expand(input.get("path"))
		if cred == nil || path == "" {
			return m.fail(fmt.Errorf("nothing to export"))
		}
		if _, err := os.Stat(path); err == nil {
			return m.fail(fmt.Errorf("%s already exists; choose another path", path))
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return m.fail(err)
		}
		if err := os.WriteFile(path, []byte(cred.PrivateKey), 0o600); err != nil {
			return m.fail(err)
		}
		m.form, m.err, m.notice = nil, "", "key written to "+path
	}
	return m, nil
}

func expand(path string) string { return app.ExpandHome(path) }

func (m model) submitHost() (tea.Model, tea.Cmd) {
	input, doc := m.form, m.store.Doc
	name := input.get("name")
	if name == "" {
		return m.fail(fmt.Errorf("name is required"))
	}
	host := doc.Get(m.editID)
	if host == nil {
		if doc.FindKind(vault.KindHost, name) != nil {
			return m.fail(fmt.Errorf("a host named %q already exists", name))
		}
		host = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost}
	} else if other := doc.FindKind(vault.KindHost, name); other != nil && other.ID != host.ID {
		return m.fail(fmt.Errorf("a host named %q already exists", name))
	}
	port := 0
	if portText := input.get("port"); portText != "" {
		var err error
		if port, err = strconv.Atoi(portText); err != nil || port < 1 || port > 65535 {
			return m.fail(fmt.Errorf("port must be 1-65535"))
		}
	}
	host.CredentialID, host.JumpHost = "", ""
	if credName := input.get("cred"); credName != none {
		cred := doc.FindKind(vault.KindCredential, credName)
		if cred == nil {
			return m.fail(fmt.Errorf("no credential named %q", credName))
		}
		host.CredentialID = cred.ID
	}
	if jumpName := input.get("jump"); jumpName != none {
		jump := doc.FindKind(vault.KindHost, jumpName)
		if jump == nil || jump.ID == host.ID {
			return m.fail(fmt.Errorf("no other host named %q", jumpName))
		}
		host.JumpHost = jump.ID
	}
	hostname, user := input.get("hostname"), input.get("user")
	if hostname == "" {
		return m.fail(fmt.Errorf("hostname is required"))
	}
	if !vault.ValidHostname(hostname) {
		return m.fail(fmt.Errorf("hostname must not contain spaces, quotes, %% or other special characters"))
	}
	if user != "" && !vault.ValidUser(user) {
		return m.fail(fmt.Errorf("user must not contain spaces, quotes, %% or other special characters"))
	}
	patterns := strings.Fields(input.get("patterns"))
	for _, pattern := range patterns {
		if !vault.ValidPattern(pattern) {
			return m.fail(fmt.Errorf("invalid pattern %q", pattern))
		}
	}
	socks5, proxyCommand := input.get("socks5"), input.get("proxycmd")
	if socks5 != "" && !vault.ValidSocks5(socks5) {
		return m.fail(fmt.Errorf("SOCKS5 proxy must be host:port, e.g. 127.0.0.1:9150"))
	}
	if proxyCommand != "" && !vault.ValidProxyCommand(proxyCommand) {
		return m.fail(fmt.Errorf("ProxyCommand must be one line"))
	}
	host.Socks5, host.ProxyCommand = socks5, proxyCommand
	host.Name, host.Hostname, host.Port, host.User, host.Folder = name, hostname, port, user, input.get("folder")
	host.Patterns = patterns
	if sudoPassword := input.getRaw("sudo"); sudoPassword != "" {
		host.SudoPassword = sudoPassword
	}
	doc.Put(host)
	return m.saved("host saved")
}

func (m model) submitCred() (tea.Model, tea.Cmd) {
	input, doc := m.form, m.store.Doc
	name := input.get("name")
	if name == "" {
		return m.fail(fmt.Errorf("name is required"))
	}
	cred := doc.Get(m.editID)
	if other := doc.FindKind(vault.KindCredential, name); other != nil && (cred == nil || other.ID != cred.ID) {
		return m.fail(fmt.Errorf("a credential named %q already exists", name))
	}
	if cred == nil {
		cred = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindCredential, CredType: vault.CredType(input.typ())}
	}
	switched := input.origType != "" && input.typ() != input.origType
	note := "credential saved"
	if input.typ() == "password" {
		password := input.getRaw("password")
		if password == "" && (switched || cred.Password == "") {
			return m.fail(fmt.Errorf("a password is required"))
		}
		cred.Name, cred.Username, cred.Folder = name, input.get("user"), input.get("folder")
		cred.SetType(vault.CredPassword) // a former key is dropped
		if password != "" {
			cred.Password = password
		}
	} else {
		var err error
		if cred, note, err = applyKeyInput(input, doc, cred, name, switched); err != nil {
			return m.fail(err)
		}
	}
	doc.Put(cred)
	return m.saved(note)
}

// applyKeyInput applies the key fields of the credential form to cred. A new
// key (pasted, read from a file or generated) goes through UpsertKey, which
// may create the entry; the entry to save is returned with the notice to show.
func applyKeyInput(input *form, doc *vault.Document, cred *vault.Entry, name string, switched bool) (*vault.Entry, string, error) {
	if switched && input.get("keyfile") == "" && !input.generating {
		return nil, "", fmt.Errorf("paste a private key, give the path of a key file or generate one (ctrl+g)")
	}
	cred.Name, cred.Username, cred.Folder = name, input.get("user"), input.get("folder")
	keyInput := input.get("keyfile")
	if keyInput == "" && !input.generating {
		if cred.PrivateKey == "" && cred.PublicKey == "" {
			return nil, "", fmt.Errorf("paste a private key, give the path of a key file or generate one (ctrl+g)")
		}
		passphrase := input.getRaw("passphrase")
		if passphrase == "" && !input.cleared("passphrase") {
			return cred, "credential saved", nil
		}
		if cred.PrivateKey != "" {
			if _, err := vault.PublicFromPrivate([]byte(cred.PrivateKey), passphrase); err != nil {
				if passphrase == "" {
					return nil, "", fmt.Errorf("the key is encrypted and needs its passphrase; type the right one instead of removing it")
				}
				return nil, "", fmt.Errorf("the key does not open with this passphrase")
			}
		}
		cred.Passphrase = passphrase
		return cred, "credential saved", nil
	}

	// UpsertKey makes it a key (dropping a password)
	var raw []byte
	var err error
	if input.generating { // as if the new key had been pasted, encrypted with the passphrase field
		raw, err = vault.GenerateKey(input.get("keytype"), input.get("comment"), input.getRaw("passphrase"))
	} else {
		raw, err = loadKeyInput(keyInput)
	}
	if err != nil {
		return nil, "", fmt.Errorf("private key: %w", err)
	}
	if _, err := doc.UpsertKey(name, raw, input.getRaw("passphrase"), true); err != nil {
		return nil, "", err
	}
	if stored := doc.FindKind(vault.KindCredential, name); stored != nil && stored.ID != cred.ID && doc.Get(cred.ID) == nil {
		cred = stored // new credential created by UpsertKey
	} else if stored != nil && stored.ID != cred.ID {
		return nil, "", fmt.Errorf("internal: name clash")
	}
	cred.Username, cred.Folder = input.get("user"), input.get("folder")
	if !input.generating {
		return cred, "credential saved", nil
	}
	comment := input.get("comment")
	if comment == "" {
		comment = vault.DefaultComment()
	}
	cred.PublicKey += " " + comment // for authorized_keys; the private key holds it too
	return cred, "credential saved with a new " + input.get("keytype") + " key", nil
}

func (m model) submitSettings() (tea.Model, tea.Cmd) {
	input := m.form
	cfg := m.cfg
	cfg.Agent.Mode, cfg.Agent.Socket, cfg.Agent.PushTarget = input.get("agentMode"), expand(input.get("socket")), expand(input.get("pushTarget"))
	cfg.KeyringUnlock, cfg.SSHConfigPath = input.get("keyring") == "yes", expand(input.get("sshConfig"))
	cfg.AutoUpdate = input.get("autoUpdate") == "yes"
	cfg.SudoCommand = input.get("sudoCommand") == "yes"
	cfg.AgentKeysForAllHosts = input.get("agentKeysForAllHosts") == "yes"
	if cfg.Agent.Socket == "" || cfg.SSHConfigPath == "" {
		return m.fail(fmt.Errorf("agent socket and ssh config path cannot be empty"))
	}
	if err := cfg.Save(); err != nil {
		return m.fail(err)
	}
	old := m.cfg
	m.cfg, m.form, m.err = cfg, nil, ""
	return m.apply("settings", old != cfg)
}

// apply puts saved settings into effect: the daemon reads them at start, so
// it is restarted (and unlocked again) when something changed.
func (m model) apply(what string, changed bool) (tea.Model, tea.Cmd) {
	if !changed {
		m.notice = what + " saved"
		return m, nil
	}
	m.notice = what + " saved, restarting the daemon…"
	cfg, passphrase := m.cfg, ""
	if m.store != nil {
		passphrase = m.store.Passphrase
	}
	return m, func() tea.Msg {
		ok, err := restartDaemon(cfg, passphrase)
		return restartedMsg{what, ok, err}
	}
}

func (m model) submitTermix() (tea.Model, tea.Cmd) {
	input := m.form
	interval, err := strconv.Atoi(input.get("tInterval"))
	if err != nil || interval < 10 {
		return m.fail(fmt.Errorf("sync interval must be a number >= 10"))
	}
	cfg := m.cfg
	cfg.Termix = settings.Termix{
		Enabled:         input.get("tEnabled") == "yes",
		URL:             strings.TrimRight(input.get("tURL"), "/"),
		Username:        input.get("tUser"),
		Direction:       input.get("tDir"),
		IntervalSeconds: interval,
		SyncDeletions:   input.get("tDel") == "yes",
	}
	if cfg.Termix.Enabled && (cfg.Termix.URL == "" || cfg.Termix.Username == "") {
		return m.fail(fmt.Errorf("Termix sync needs a URL and a username"))
	}
	secret := input.getRaw("tSecret")
	if secret != "" {
		if err := app.SaveTermixSecret(cfg.Termix, secret, nil); err != nil {
			return m.fail(err)
		}
	}
	if err := cfg.Save(); err != nil {
		return m.fail(err)
	}
	old := m.cfg
	m.cfg, m.form, m.err = cfg, nil, ""
	if app.InsecureURL(cfg.Termix.URL) {
		m.err = "warning: the Termix URL uses plain http; use https"
	}
	if old == cfg && secret != "" && cfg.Termix.Enabled {
		// only the password / API key changed: the daemon reads it from the
		// keyring on every sync, so no restart is needed; sync right away
		if err := daemonSyncNow(cfg); err == nil {
			m.notice = "Termix secret saved, syncing now"
			return m, fetchStatus(cfg)
		}
		m.notice = "Termix secret saved"
		return m, nil
	}
	return m.apply("Termix connection", old != cfg)
}

// ---------- main-screen keys ----------

func (m model) items() []*vault.Entry {
	kind := vault.KindHost
	if m.tab == tabCreds {
		kind = vault.KindCredential
	}
	var out []*vault.Entry
	filter := strings.ToLower(m.filter)
	for _, entry := range m.store.Doc.Live(kind) {
		if filter == "" || strings.Contains(strings.ToLower(entry.Name+" "+entry.Hostname+" "+entry.Folder), filter) {
			out = append(out, entry)
		}
	}
	return out
}

func (m model) selected() *vault.Entry {
	items := m.items()
	cursor := m.cursor[m.tab-tabHosts]
	if cursor < 0 || cursor >= len(items) {
		return nil
	}
	return items[cursor]
}

func (m model) mainKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if m.syncing { // the sync works on a copy of the vault: no edits until it is merged back
		switch key {
		case "q", "tab", "shift+tab", "left", "right", "1", "2", "3", "4", "5":
		default:
			return m, nil
		}
	}
	if m.confirm != "" {
		if key == "y" {
			m.store.Doc.Delete(m.confirm)
			m.confirm = ""
			return m.saved("deleted")
		}
		m.confirm, m.notice = "", "cancelled"
		return m, nil
	}
	if m.copyMenu {
		m.copyMenu = false
		if entry := m.selected(); entry != nil {
			for _, item := range copyItems(entry) {
				if item.key == key {
					return m.copy(item)
				}
			}
		}
		return m, nil
	}
	if m.filtering {
		switch key {
		case "enter", "esc":
			m.filtering = false
		case "backspace":
			if runes := []rune(m.filter); len(runes) > 0 {
				m.filter = string(runes[:len(runes)-1])
			}
		default:
			if len(msg.Runes) > 0 {
				m.filter += string(msg.Runes)
			}
		}
		return m, nil
	}
	m.notice, m.err = "", ""
	switch key {
	case "q":
		return m, tea.Quit
	case "tab", "right":
		m.tab = (m.tab + 1) % 5
		m.reveal = false
	case "shift+tab", "left":
		m.tab = (m.tab + 4) % 5
		m.reveal = false
	case "1", "2", "3", "4", "5":
		m.tab, m.reveal = tab(key[0]-'1'), false
	}
	switch m.tab {
	case tabHosts, tabCreds:
		return m.listKey(key)
	case tabStatus:
		switch key {
		case "u":
			warnings, keys, ok := app.Unlock(m.cfg, m.store.Passphrase)
			switch {
			case len(warnings) > 0:
				m.err = warnings[0]
			case ok:
				m.notice = fmt.Sprintf("daemon unlocked, %d keys", keys)
			default:
				m.err = "daemon is not running (systemctl --user start sshvault)"
			}
			return m, fetchStatus(m.cfg)
		case "U":
			return m.startUpdate()
		case "l":
			if _, err := agent.Ctl(m.cfg.Agent.Socket, "lock", ""); err != nil {
				m.err = err.Error()
			} else {
				m.notice = "daemon locked"
			}
			return m, fetchStatus(m.cfg)
		}
	case tabSettings:
		switch key {
		case "enter", "e":
			m.openForm("settings", settingsForm(m.cfg))
		case "m":
			m.openForm("move", moveForm(m.cfg))
		}
	case tabSync:
		if key == "e" && !m.syncing {
			m.openForm("termix", termixForm(m.cfg))
			return m, nil
		}
		if (key == "s" || key == "d") && !m.syncing {
			if !m.cfg.Termix.Enabled {
				m.err = "Termix sync is off"
				return m, nil
			}
			m.syncing, m.syncRes = true, nil
			dry := key == "d"
			store, cfg := m.store, m.cfg
			return m, func() tea.Msg {
				res, next, err := app.RunSync(store, cfg, termix.Options{DryRun: dry, Prune: cfg.Termix.SyncDeletions}, nil)
				return syncDoneMsg{res, next, err, dry}
			}
		}
	}
	return m, nil
}

func (m model) listKey(key string) (tea.Model, tea.Cmd) {
	list := m.tab - tabHosts
	items := m.items()
	switch key {
	case "down", "j":
		if m.cursor[list] < len(items)-1 {
			m.cursor[list]++
		}
	case "up", "k":
		if m.cursor[list] > 0 {
			m.cursor[list]--
		}
	case "/":
		m.filtering, m.filter = true, ""
	case "esc":
		m.filter = ""
	case "a":
		if m.tab == tabHosts {
			m.editID = ""
			m.openForm("host", hostForm(&m, nil))
		} else {
			m.editID = ""
			m.openForm("cred", credForm(nil))
		}
	case "e", "enter":
		if entry := m.selected(); entry != nil {
			m.editID = entry.ID
			if entry.Kind == vault.KindHost {
				m.openForm("host", hostForm(&m, entry))
			} else {
				m.openForm("cred", credForm(entry))
			}
		}
	case "d":
		if entry := m.selected(); entry != nil {
			m.confirm = entry.ID
		}
	case "v":
		m.reveal = !m.reveal
	case "c":
		if entry := m.selected(); entry != nil {
			switch items := copyItems(entry); len(items) {
			case 0:
				m.err = "nothing to copy"
			case 1:
				return m.copy(items[0])
			default:
				m.copyMenu = true
			}
		}
	case "x":
		if cred := m.selected(); cred != nil && cred.Kind == vault.KindCredential {
			if cred.PrivateKey == "" {
				m.err = "this credential has no private key to export"
			} else {
				m.editID = cred.ID
				m.openForm("export", exportForm(cred.Name))
			}
		}
	}
	return m, nil
}

// ---------- view ----------

func (m model) View() string {
	if m.form != nil {
		body := cBox.Render(m.form.view(m.width))
		if m.err != "" {
			body += "\n" + hang("✗ ", m.err, m.width, cErr)
		}
		if m.notice != "" {
			body += "\n" + hang("", m.notice, m.width, cOK)
		}
		return body + "\n"
	}
	var out strings.Builder
	var tabs []string
	for i, name := range tabNames {
		label := fmt.Sprintf(" %d %s ", i+1, name)
		if tab(i) == m.tab {
			label = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("212")).Render(label)
		} else {
			label = cDim.Render(label)
		}
		tabs = append(tabs, label)
	}
	out.WriteString(strings.Join(tabs, " ") + "\n\n")
	switch m.tab {
	case tabStatus:
		out.WriteString(m.viewStatus())
	case tabHosts, tabCreds:
		out.WriteString(m.viewList())
	case tabSettings:
		out.WriteString(m.viewSettings())
	case tabSync:
		out.WriteString(m.viewSync())
	}
	out.WriteString("\n")
	if m.confirm != "" {
		name := ""
		if entry := m.store.Doc.Get(m.confirm); entry != nil {
			name = entry.Name
		}
		out.WriteString(cErr.Render(fmt.Sprintf("Delete %q? (y = yes, any other key = no)", name)) + "\n")
	}
	if m.err != "" {
		out.WriteString(hang("✗ ", m.err, m.width, cErr) + "\n")
	}
	if m.notice != "" {
		out.WriteString(hang("✓ ", m.notice, m.width, cOK) + "\n")
	}
	out.WriteString(cDim.Render(m.footer()))
	return out.String()
}

func (m model) footer() string {
	if m.copyMenu {
		var choices []string
		if entry := m.selected(); entry != nil {
			for _, item := range copyItems(entry) {
				choices = append(choices, item.key+" "+item.what)
			}
		}
		return "copy: " + strings.Join(choices, " · ")
	}
	common := "tab/1-5 switch · q quit"
	switch m.tab {
	case tabHosts, tabCreds:
		keys := "↑↓ select · a add"
		if entry := m.selected(); entry != nil {
			keys += " · e edit · d delete"
			if len(copyItems(entry)) > 0 {
				keys += " · v reveal · c copy"
			}
			if entry.PrivateKey != "" {
				keys += " · x export key"
			}
		}
		return keys + " · / filter · " + common
	case tabStatus:
		keys := "u unlock daemon · l lock daemon · "
		if version := m.updateAvailable(); version != "" {
			keys += "U update to " + version + " · "
		}
		return keys + common
	case tabSettings:
		return "enter edit settings · m move vault file · " + common
	default:
		return "e edit Termix connection · s sync now · d dry run · " + common
	}
}

func (m model) viewStatus() string {
	var out strings.Builder
	doc := m.store.Doc
	detailWidth := max(10, m.width-46)
	row := func(name, state, detail string, plain int) {
		// state is pre-colored; plain is its visible width for padding
		out.WriteString(" " + pad(name, 24) + " " + state + strings.Repeat(" ", max(1, 14-plain)) + " " + trunc(detail, detailWidth) + "\n")
	}
	vaultDetail := fmt.Sprintf("%s (%d hosts, %d credentials)", tildify(m.cfg.VaultPath),
		len(doc.Live(vault.KindHost)), len(doc.Live(vault.KindCredential)))
	row("Vault", cOK.Render("open"), vaultDetail, 4)
	hint := ""
	switch {
	case m.status == nil:
		row("Daemon", cErr.Render("not running"), "", 11)
		hint = "systemctl --user start sshvault"
	case m.status.Locked:
		row("Daemon", cErr.Render("locked"), "", 6)
	default:
		row("Daemon", cOK.Render("unlocked"), fmt.Sprintf("%d keys served", m.status.Keys), 8)
	}
	row("Agent socket", cDim.Render(m.cfg.Agent.Mode), tildify(m.cfg.Agent.Socket), len(m.cfg.Agent.Mode))
	row("ssh config", cDim.Render("generated"), tildify(m.cfg.SSHConfigPath), 9)
	if m.cfg.KeyringUnlock {
		row("Keyring", cOK.Render("on"), "unlocks at login", 2)
	} else {
		row("Keyring", cDim.Render("off"), "", 3)
	}
	termixCfg := m.cfg.Termix
	if termixCfg.Enabled {
		row("Termix", cOK.Render("sync on"), fmt.Sprintf("%s as %s, %s every %ds",
			termixCfg.URL, termixCfg.Username, termixCfg.Direction, termixCfg.IntervalSeconds), 7)
	} else {
		row("Termix", cDim.Render("off"), "", 3)
	}
	ver, verNote := Version, ""
	if m.status != nil && m.status.Version != "" && m.status.Version != Version {
		verNote = "daemon runs " + m.status.Version + ", reopen the TUI"
	}
	if m.status != nil && m.status.Update != "" {
		verNote = m.status.Update
	}
	if available := m.updateAvailable(); available != "" {
		verNote = available + " available: press U to update"
	}
	row("Version", cDim.Render(ver), verNote, len(ver))
	var card []string
	if hint != "" {
		card = append(card, cLabel.Render(pad("next step", 12))+hint)
	}
	if m.status != nil {
		card = append(card, cLabel.Render(pad("daemon", 12))+fmt.Sprintf("%d keys loaded", m.status.Keys))
		if m.status.LastSync != "" {
			card = append(card, cLabel.Render(pad("last sync", 12))+humanTime(m.status.LastSync, time.Now()))
		}
		if m.status.SyncErr != "" {
			card = append(card, cLabel.Render(pad("sync error", 12))+hang("", m.status.SyncErr, max(30, m.width-16), cErr, 12))
		}
	}
	if len(card) > 0 {
		out.WriteString("\n" + cBox.Render(strings.Join(card, "\n")) + "\n")
	}
	return out.String()
}

func trunc(s string, n int) string {
	if runes := []rune(s); n > 1 && len(runes) > n {
		return string(runes[:n-1]) + "…"
	}
	return s
}

func (m model) viewList() string {
	items := m.items()
	var out strings.Builder
	if m.filtering || m.filter != "" {
		out.WriteString(cLabel.Render("filter: ") + m.filter)
		if m.filtering {
			out.WriteString("▏")
		}
		out.WriteString("\n")
	}
	if len(items) == 0 {
		return out.String() + cDim.Render("  nothing here yet") + "\n"
	}
	cursor := min(m.cursor[m.tab-tabHosts], len(items)-1)
	card := ""
	if entry := items[cursor]; entry != nil {
		card = cBox.Render(m.card(entry))
	}
	// keep the list visible: the card only gets what is left of the screen
	rows := max(3, m.height-9-strings.Count(card, "\n")-1)
	start := 0
	if cursor >= rows {
		start = cursor - rows + 1
	}
	for i := start; i < len(items) && i < start+rows; i++ {
		entry := items[i]
		detail := m.detail(entry)
		line := fmt.Sprintf("%s %s %s %s", " ", pad(trunc(entry.Name, 24), 24), pad(trunc(entry.Folder, 12), 12), trunc(detail, max(10, m.width-46)))
		if i == cursor {
			line = cSel.Render("▸" + line[1:])
		}
		out.WriteString(line + "\n")
	}
	if card != "" {
		out.WriteString("\n" + card + "\n")
	}
	return out.String()
}

func (m model) detail(entry *vault.Entry) string {
	if entry.Kind == vault.KindCredential {
		switch {
		case entry.CredType == vault.CredPassword:
			return "password · " + entry.Username
		case entry.PrivateKey == "":
			return "key (public only) · " + entry.Username
		}
		return "key · " + entry.Username
	}
	detail := ""
	if entry.Hostname != "" {
		detail = fmt.Sprintf("%s@%s:%d", entry.User, entry.Hostname, max(entry.Port, 22))
		if entry.Port == 0 {
			detail = fmt.Sprintf("%s@%s", entry.User, entry.Hostname)
		}
	}
	if len(entry.Patterns) > 0 {
		detail += " [" + strings.Join(entry.Patterns, " ") + "]"
	}
	return strings.TrimPrefix(detail, "@")
}

func (m model) card(entry *vault.Entry) string {
	var lines []string
	add := func(label, value string) {
		if value != "" {
			lines = append(lines, cLabel.Render(pad(label, 14))+value)
		}
	}
	add("name", entry.Name)
	add("folder", entry.Folder)
	valueWidth := max(20, m.width-22)
	if entry.Kind == vault.KindHost {
		add("host", entry.Hostname)
		if cred := m.store.Doc.Get(entry.CredentialID); cred != nil && !cred.Deleted {
			add("credential", cred.Name)
		}
		if jump := m.store.Doc.Get(entry.JumpHost); jump != nil && !jump.Deleted {
			add("jump via", jump.Name)
		}
		add("socks5 proxy", entry.Socks5)
		add("proxy command", trunc(entry.ProxyCommand, valueWidth))
		add("patterns", strings.Join(entry.Patterns, " "))
		if entry.SudoPassword != "" {
			if m.reveal {
				add("sudo password", trunc(entry.SudoPassword, valueWidth))
			} else {
				add("sudo password", "••••••")
			}
		}
		add("termix id", strconv.Itoa(entry.TermixID))
	} else {
		add("type", string(entry.CredType))
		add("username", entry.Username)
		add("public key", trunc(entry.PublicKey, valueWidth))
		secret := func(value string) string {
			if value == "" {
				return ""
			}
			if m.reveal {
				return trunc(value, valueWidth)
			}
			return "••••••"
		}
		if entry.CredType == vault.CredPassword {
			add("password", secret(entry.Password))
		}
		add("passphrase", secret(entry.Passphrase))
		if entry.PrivateKey != "" {
			if !m.reveal {
				add("private key", secret(entry.PrivateKey))
			} else {
				// a key is dozens of lines: show its shape, keep the list on screen
				keyLines := strings.Split(strings.TrimSpace(entry.PrivateKey), "\n")
				if len(keyLines) > 5 {
					keyLines = []string{keyLines[0], keyLines[1], keyLines[2],
						fmt.Sprintf("… %d more lines", len(keyLines)-4), keyLines[len(keyLines)-1]}
				}
				for i, keyLine := range keyLines {
					label := ""
					if i == 0 {
						label = "private key"
					}
					lines = append(lines, cLabel.Render(pad(label, 14))+trunc(keyLine, valueWidth))
				}
			}
		}
	}
	add("updated", entry.UpdatedAt.Local().Format("2006-01-02 15:04"))
	return strings.Join(lines, "\n")
}

func (m model) viewSettings() string {
	cfg := m.cfg
	var out strings.Builder
	detailWidth := max(10, m.width-46)
	row := func(name, state, detail string, plain int) {
		out.WriteString(" " + pad(name, 24) + " " + state + strings.Repeat(" ", max(1, 14-plain)) + " " + trunc(detail, detailWidth) + "\n")
	}
	if info, err := os.Stat(cfg.VaultPath); err == nil {
		size := humanSize(info.Size())
		row("Vault file", cOK.Render(size), tildify(cfg.VaultPath), len(size))
	} else {
		row("Vault file", cErr.Render("missing"), tildify(cfg.VaultPath), 7)
	}
	switch cfg.Agent.Mode {
	case "push":
		row("Agent", cOK.Render("push"), "keys are loaded into "+tildify(cfg.Agent.PushTarget), 4)
	case "both":
		row("Agent", cOK.Render("both"), "serves "+tildify(cfg.Agent.Socket)+", also loads into "+tildify(cfg.Agent.PushTarget), 4)
	default:
		row("Agent", cOK.Render(cfg.Agent.Mode), "serves "+tildify(cfg.Agent.Socket), len(cfg.Agent.Mode))
	}
	if cfg.KeyringUnlock {
		row("Keyring unlock", cOK.Render("on"), "unlocks at login", 2)
	} else {
		row("Keyring unlock", cDim.Render("off"), "", 3)
	}
	if cfg.AutoUpdate {
		row("Auto-update", cOK.Render("on"), "", 2)
	} else {
		row("Auto-update", cDim.Render("off"), "new releases are shown on the Status tab", 3)
	}
	if cfg.SudoCommand {
		row("sshvault sudo", cOK.Render("on"), "sshvault sudo <host> -- <command>", 2)
	} else {
		row("sshvault sudo", cDim.Render("off"), "", 3)
	}
	if cfg.AgentKeysForAllHosts {
		row("Other hosts", cDim.Render("all keys"), "ssh offers every agent key to hosts not in the vault", 8)
	} else {
		row("Other hosts", cOK.Render("no keys"), "hosts not in the vault get no agent keys", 7)
	}
	switch _, err := os.Stat(cfg.SSHConfigPath); {
	case err != nil:
		row("ssh config", cErr.Render("missing"), tildify(cfg.SSHConfigPath), 7)
	case sshConfigIncluded(cfg.SSHConfigPath):
		row("ssh config", cOK.Render("included"), tildify(cfg.SSHConfigPath), 8)
	default:
		row("ssh config", cErr.Render("not included"), tildify(cfg.SSHConfigPath), 12)
	}
	card := []string{
		cLabel.Render(pad("settings", 12)) + tildify(settings.Path()),
		cLabel.Render(pad("public keys", 12)) + tildify(settings.PubDir()),
	}
	if !sshConfigIncluded(cfg.SSHConfigPath) {
		card = append(card, cLabel.Render(pad("next step", 12))+"Include "+tildify(cfg.SSHConfigPath)+" in ~/.ssh/config")
	}
	if os.Getenv("SSHVAULT_VAULT") != "" || os.Getenv("SSHVAULT_SOCKET") != "" {
		card = append(card, cLabel.Render(pad("note", 12))+"SSHVAULT_VAULT / SSHVAULT_SOCKET override settings")
	}
	out.WriteString("\n" + cBox.Render(strings.Join(card, "\n")) + "\n")
	return out.String()
}

func (m model) viewSync() string {
	var out strings.Builder
	termixCfg := m.cfg.Termix
	var lines []string
	add := func(label, value string) { lines = append(lines, cLabel.Render(pad(label, 12))+value) }
	if termixCfg.Enabled {
		add("server", termixCfg.URL)
		add("user", termixCfg.Username)
		add("mode", fmt.Sprintf("%s, every %ds", termixCfg.Direction, termixCfg.IntervalSeconds))
		if termixCfg.SyncDeletions {
			add("deletions", "synced")
		} else {
			add("deletions", "kept on the other side")
		}
	} else {
		add("server", cDim.Render("off"))
		if termixCfg.URL != "" {
			add("last URL", termixCfg.URL+" ("+termixCfg.Username+")")
		}
	}
	out.WriteString(cBox.Render(strings.Join(lines, "\n")) + "\n\n")
	if !termixCfg.Enabled {
		return out.String()
	}
	if m.syncing {
		return out.String() + cActive.Render("syncing…") + "\n"
	}
	if m.syncRes == nil {
		return out.String()
	}
	if m.syncDry {
		out.WriteString(cTitle.Render("Dry run — nothing was changed") + "\n")
	}
	if m.syncRes.Changes() == 0 {
		out.WriteString(cOK.Render("already in sync") + "\n")
	}
	for i, action := range m.syncRes.Actions {
		if i >= max(5, m.height-16) {
			out.WriteString(cDim.Render(fmt.Sprintf("… and %d more", len(m.syncRes.Actions)-i)) + "\n")
			break
		}
		if action.Info() {
			out.WriteString(cDim.Render("  "+action.String()) + "\n")
		} else {
			out.WriteString("  " + action.String() + "\n")
		}
	}
	for _, err := range m.syncRes.Errors {
		out.WriteString(hang("  ✗ ", err.Error(), m.width, cErr) + "\n")
	}
	return out.String()
}
