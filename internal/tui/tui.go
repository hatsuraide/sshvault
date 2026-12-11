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
	cfg  settings.Settings
	st   *vault.Store
	mode mode
	tab  tab
	w, h int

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
	r   *agent.CtlResp
	err error
}
type syncDoneMsg struct {
	res   *termix.Result
	store *vault.Store // the merged store to continue with (nil on error)
	err   error
	dry   bool
}

func newModel(cfg settings.Settings, st *vault.Store) model {
	m := model{cfg: cfg, st: st, w: 100, h: 30}
	switch {
	case st != nil:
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
	var st *vault.Store
	if _, err := os.Stat(cfg.VaultPath); err == nil {
		if pw := app.StoredPassphrase(cfg); pw != "" {
			st, _ = vault.Open(cfg.VaultPath, pw)
		}
	}
	final, err := tea.NewProgram(newModel(cfg, st), tea.WithAltScreen()).Run()
	if fm, ok := final.(model); ok && fm.clipHash != "" {
		clearClipboardLater(fm.clipHash, fm.clipUntil)
	}
	return err
}

func (m model) Init() tea.Cmd { return tea.Batch(fetchStatus(m.cfg), tick()) }

func tick() tea.Cmd {
	return tea.Tick(3*time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func fetchStatus(cfg settings.Settings) tea.Cmd {
	return func() tea.Msg {
		r, err := agent.Ctl(cfg.Agent.Socket, "status", "")
		return statusMsg{r, err}
	}
}

func (m *model) openForm(kind string, f *form) {
	m.form, m.formKind, m.err, m.notice = f, kind, "", ""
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

func termixWizardForm(t settings.Termix) *form {
	return quickForm("Termix sync (optional)", "Empty URL = skip",
		textField("url", "Termix URL", "", t.URL),
		textField("user", "Username", "", t.Username),
		secretField("secret", "Password or API key", ""))
}

const none = "(none)"

// pick builds the choices for a selector: "(none)" plus the given names.
func pick(names []string) []string { return append([]string{none}, names...) }

func hostForm(m *model, e *vault.Entry) *form {
	var name, hostname, port, user, cred, folder, pats, jump string
	if e != nil {
		name, hostname, user, folder = e.Name, e.Hostname, e.User, e.Folder
		if e.Port != 0 {
			port = strconv.Itoa(e.Port)
		}
		pats = strings.Join(e.Patterns, " ")
		if c := m.st.Doc.Get(e.CredentialID); c != nil && !c.Deleted {
			cred = c.Name
		}
		if j := m.st.Doc.Get(e.JumpHost); j != nil && !j.Deleted {
			jump = j.Name
		}
	}
	var creds, hosts []string
	for _, c := range m.st.Doc.Live(vault.KindCredential) {
		creds = append(creds, c.Name)
	}
	for _, h := range m.st.Doc.Live(vault.KindHost) {
		if e == nil || h.ID != e.ID {
			hosts = append(hosts, h.Name)
		}
	}
	sort.Strings(creds)
	sort.Strings(hosts)
	title := "Add host"
	if e != nil {
		title = "Edit host"
	}
	return newForm(title, "",
		textField("name", "Name", "", name),
		textField("hostname", "Hostname / IP", "", hostname),
		textField("port", "Port", "Empty = 22", port),
		textField("user", "User", "Empty = the credential's username", user),
		choiceField("cred", "Credential", "Keys and passwords (managed on the Credentials tab).", pick(creds), orNone(cred)),
		textField("folder", "Folder / environment", "", folder),
		textField("patterns", "Extra Host patterns", "e.g. *.lan 10.3.0.*", pats),
		choiceField("jump", "Jump host", "Host to connect through (ProxyJump)", pick(hosts), orNone(jump)),
		secretField("sudo", "Sudo password", "Synced to the Termix host, never offered to ssh."+sudoKeep(e)))
}

func sudoKeep(e *vault.Entry) string {
	if e != nil && e.SudoPassword != "" {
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

func credForm(e *vault.Entry) *form {
	var name, user, folder string
	if e != nil {
		name, user, folder = e.Name, e.Username, e.Folder
	}
	title, typ := "Add credential", "key"
	if e != nil {
		title = "Edit credential"
		if e.CredType == vault.CredPassword {
			typ = "password"
		}
	}
	pp := secretField("passphrase", "Key passphrase", "").onlyFor("key").keeps()
	if e != nil && e.Passphrase != "" {
		pp = pp.resettable("remove")
	}
	f := newForm(title, "",
		textField("name", "Name", "", name),
		choiceField("type", "Type", "", []string{"key", "password"}, typ),
		textField("user", "Username", "", user),
		textField("folder", "Folder", "", folder),
		textField("keyfile", "Private key", "Paste the key or a file path.", "").long().generator().onlyFor("key").keeps(),
		choiceField("keytype", "Key type", "", vault.KeyTypes, vault.KeyTypes[0]).onlyFor("key").forGenerate(),
		placeholder(textField("comment", "Comment", "", ""), vault.DefaultComment()).onlyFor("key").forGenerate(),
		pp,
		secretField("password", "Password", "").onlyFor("password").keeps())
	if e != nil {
		f.origType = typ // switching the type is like adding: nothing to keep
	}
	return f
}

func settingsForm(cfg settings.Settings) *form {
	return newForm("Settings", "",
		choiceField("agentMode", "Agent mode", "own: own socket · push: another agent · both", []string{"own", "push", "both"}, cfg.Agent.Mode),
		textField("socket", "Agent socket", "SSH_AUTH_SOCK", tildify(cfg.Agent.Socket)),
		textField("pushTarget", "Push target socket", "", tildify(cfg.Agent.PushTarget)),
		choiceField("keyring", "Unlock via keyring", "Unlocks the daemon at login", []string{"yes", "no"}, yesNo(cfg.KeyringUnlock)),
		choiceField("autoUpdate", "Auto-update", "The daemon installs new releases (no: it only tells you here)", []string{"yes", "no"}, yesNo(cfg.AutoUpdate)),
		choiceField("sudoCommand", "sshvault sudo", "Runs commands as root with the stored sudo password, without showing it", []string{"yes", "no"}, yesNo(cfg.SudoCommand)),
		textField("sshConfig", "ssh config output", "", tildify(cfg.SSHConfigPath)))
}

func moveForm(cfg settings.Settings) *form {
	return quickForm("Move the vault file", "",
		textField("dest", "Move to", "An existing vault there is merged.", tildify(cfg.VaultPath)))
}

func termixForm(cfg settings.Settings) *form {
	t := cfg.Termix
	return newForm("Termix connection", "",
		choiceField("tEnabled", "Termix sync", "", []string{"yes", "no"}, yesNo(t.Enabled)),
		textField("tURL", "Server URL", "", t.URL),
		textField("tUser", "Username", "", t.Username),
		secretField("tSecret", "Password / API key", "Empty = keep"),
		choiceField("tDir", "Sync direction", "push: vault → Termix · pull: Termix → vault", []string{"two-way", "push", "pull"}, t.Direction),
		choiceField("tDel", "Sync deletions", "Deleting on one side deletes on the other", []string{"no", "yes"}, yesNo(t.SyncDeletions)),
		textField("tInterval", "Sync interval (s)", "Minimum 10", strconv.Itoa(t.IntervalSeconds)))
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
		m.w, m.h = msg.Width, msg.Height
	case tickMsg:
		return m, tea.Batch(fetchStatus(m.cfg), tick())
	case statusMsg:
		m.status, m.statusErr = msg.r, ""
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
			m.st = msg.store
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
			res, cmd := m.form.handle(msg)
			switch res {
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
	if err := app.Commit(m.st, m.cfg); err != nil {
		return m.fail(err)
	}
	m.form, m.err, m.notice = nil, "", what
	return m, nil
}

func (m model) submit() (tea.Model, tea.Cmd) {
	f := m.form
	switch m.formKind {
	case "create":
		if f.getRaw("pass") == "" || f.getRaw("pass") != f.getRaw("pass2") {
			return m.fail(fmt.Errorf("passphrases are empty or do not match"))
		}
		st, err := vault.Create(m.cfg.VaultPath, f.getRaw("pass"))
		if err != nil {
			return m.fail(err)
		}
		m.st = st
		app.Unlock(m.cfg, f.getRaw("pass"))
		_ = m.cfg.Save()
		m.openForm("wiz-termix", termixWizardForm(m.cfg.Termix))
	case "unlock":
		st, err := vault.Open(m.cfg.VaultPath, f.getRaw("pass"))
		if err != nil {
			return m.fail(err)
		}
		m.st = st
		app.Unlock(m.cfg, f.getRaw("pass"))
		m.mode, m.form, m.err = modeMain, nil, ""
	case "wiz-termix":
		if u := f.get("url"); u != "" {
			t := m.cfg.Termix
			t.URL, t.Username = strings.TrimRight(u, "/"), f.get("user")
			if t.Username == "" || f.getRaw("secret") == "" {
				return m.fail(fmt.Errorf("username and password/API key are required (or clear the URL to skip)"))
			}
			if err := app.SaveTermixSecret(t, f.getRaw("secret"), nil); err != nil {
				return m.fail(err)
			}
			t.Enabled = true
			m.cfg.Termix = t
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
		next, warn, err := app.MoveVault(m.st, &m.cfg, f.get("dest"))
		if err != nil {
			return m.fail(err)
		}
		m.st, m.form, m.err = next, nil, strings.Join(warn, "; ")
		m.notice = "vault moved to " + tildify(next.Path)
		return m, fetchStatus(m.cfg)
	case "export":
		e := m.st.Doc.Get(m.editID)
		path := expand(f.get("path"))
		if e == nil || path == "" {
			return m.fail(fmt.Errorf("nothing to export"))
		}
		if _, err := os.Stat(path); err == nil {
			return m.fail(fmt.Errorf("%s already exists; choose another path", path))
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return m.fail(err)
		}
		if err := os.WriteFile(path, []byte(e.PrivateKey), 0o600); err != nil {
			return m.fail(err)
		}
		m.form, m.err, m.notice = nil, "", "key written to "+path
	}
	return m, nil
}

func expand(p string) string { return app.ExpandHome(p) }

func (m model) submitHost() (tea.Model, tea.Cmd) {
	f, doc := m.form, m.st.Doc
	name := f.get("name")
	if name == "" {
		return m.fail(fmt.Errorf("name is required"))
	}
	e := doc.Get(m.editID)
	if e == nil {
		if doc.FindKind(vault.KindHost, name) != nil {
			return m.fail(fmt.Errorf("a host named %q already exists", name))
		}
		e = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost}
	} else if o := doc.FindKind(vault.KindHost, name); o != nil && o.ID != e.ID {
		return m.fail(fmt.Errorf("a host named %q already exists", name))
	}
	port := 0
	if p := f.get("port"); p != "" {
		var err error
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return m.fail(fmt.Errorf("port must be 1-65535"))
		}
	}
	e.CredentialID, e.JumpHost = "", ""
	if c := f.get("cred"); c != none {
		ce := doc.FindKind(vault.KindCredential, c)
		if ce == nil {
			return m.fail(fmt.Errorf("no credential named %q", c))
		}
		e.CredentialID = ce.ID
	}
	if j := f.get("jump"); j != none {
		je := doc.FindKind(vault.KindHost, j)
		if je == nil || je.ID == e.ID {
			return m.fail(fmt.Errorf("no other host named %q", j))
		}
		e.JumpHost = je.ID
	}
	hostname, user := f.get("hostname"), f.get("user")
	if hostname == "" {
		return m.fail(fmt.Errorf("hostname is required"))
	}
	if !vault.ValidHostname(hostname) {
		return m.fail(fmt.Errorf("hostname must not contain spaces, quotes, %% or other special characters"))
	}
	if user != "" && !vault.ValidUser(user) {
		return m.fail(fmt.Errorf("user must not contain spaces, quotes, %% or other special characters"))
	}
	pats := strings.Fields(f.get("patterns"))
	for _, p := range pats {
		if !vault.ValidPattern(p) {
			return m.fail(fmt.Errorf("invalid pattern %q", p))
		}
	}
	e.Name, e.Hostname, e.Port, e.User, e.Folder = name, hostname, port, user, f.get("folder")
	e.Patterns = pats
	if sp := f.getRaw("sudo"); sp != "" {
		e.SudoPassword = sp
	}
	doc.Put(e)
	return m.saved("host saved")
}

func (m model) submitCred() (tea.Model, tea.Cmd) {
	f, doc := m.form, m.st.Doc
	name := f.get("name")
	if name == "" {
		return m.fail(fmt.Errorf("name is required"))
	}
	e := doc.Get(m.editID)
	if o := doc.FindKind(vault.KindCredential, name); o != nil && (e == nil || o.ID != e.ID) {
		return m.fail(fmt.Errorf("a credential named %q already exists", name))
	}
	if e == nil {
		e = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindCredential, CredType: vault.CredType(f.typ())}
	}
	switched := f.origType != "" && f.typ() != f.origType
	if f.typ() == "password" {
		pw := f.getRaw("password")
		if pw == "" && (switched || e.Password == "") {
			return m.fail(fmt.Errorf("a password is required"))
		}
		e.Name, e.Username, e.Folder = name, f.get("user"), f.get("folder")
		e.SetType(vault.CredPassword) // a former key is dropped
		if pw != "" {
			e.Password = pw
		}
	} else {
		if switched && f.get("keyfile") == "" && !f.generating {
			return m.fail(fmt.Errorf("paste a private key, give the path of a key file or generate one (ctrl+g)"))
		}
		e.Name, e.Username, e.Folder = name, f.get("user"), f.get("folder")
		if in := f.get("keyfile"); in != "" || f.generating { // UpsertKey makes it a key (dropping a password)
			var raw []byte
			var err error
			if f.generating { // as if the new key had been pasted, encrypted with the passphrase field
				raw, err = vault.GenerateKey(f.get("keytype"), f.get("comment"), f.getRaw("passphrase"))
			} else {
				raw, err = loadKeyInput(in)
			}
			if err != nil {
				return m.fail(fmt.Errorf("private key: %w", err))
			}
			if _, err := doc.UpsertKey(name, raw, f.getRaw("passphrase"), true); err != nil {
				return m.fail(err)
			}
			if x := doc.FindKind(vault.KindCredential, name); x != nil && x.ID != e.ID && doc.Get(e.ID) == nil {
				e = x // new credential created by UpsertKey
			} else if x != nil && x.ID != e.ID {
				return m.fail(fmt.Errorf("internal: name clash"))
			}
			e.Username, e.Folder = f.get("user"), f.get("folder")
			if f.generating {
				c := f.get("comment")
				if c == "" {
					c = vault.DefaultComment()
				}
				e.PublicKey += " " + c // for authorized_keys; the private key holds it too
				doc.Put(e)
				return m.saved("credential saved with a new " + f.get("keytype") + " key")
			}
		} else if e.PrivateKey == "" && e.PublicKey == "" {
			return m.fail(fmt.Errorf("paste a private key, give the path of a key file or generate one (ctrl+g)"))
		} else if pp := f.getRaw("passphrase"); pp != "" || f.cleared("passphrase") {
			if e.PrivateKey != "" {
				if _, err := vault.PublicFromPrivate([]byte(e.PrivateKey), pp); err != nil {
					if pp == "" {
						return m.fail(fmt.Errorf("the key is encrypted and needs its passphrase; type the right one instead of removing it"))
					}
					return m.fail(fmt.Errorf("the key does not open with this passphrase"))
				}
			}
			e.Passphrase = pp
		}
	}
	doc.Put(e)
	return m.saved("credential saved")
}

func (m model) submitSettings() (tea.Model, tea.Cmd) {
	f := m.form
	c := m.cfg
	c.Agent.Mode, c.Agent.Socket, c.Agent.PushTarget = f.get("agentMode"), expand(f.get("socket")), expand(f.get("pushTarget"))
	c.KeyringUnlock, c.SSHConfigPath = f.get("keyring") == "yes", expand(f.get("sshConfig"))
	c.AutoUpdate = f.get("autoUpdate") == "yes"
	c.SudoCommand = f.get("sudoCommand") == "yes"
	if c.Agent.Socket == "" || c.SSHConfigPath == "" {
		return m.fail(fmt.Errorf("agent socket and ssh config path cannot be empty"))
	}
	if err := c.Save(); err != nil {
		return m.fail(err)
	}
	old := m.cfg
	m.cfg, m.form, m.err = c, nil, ""
	return m.apply("settings", old != c)
}

// apply puts saved settings into effect: the daemon reads them at start, so
// it is restarted (and unlocked again) when something changed.
func (m model) apply(what string, changed bool) (tea.Model, tea.Cmd) {
	if !changed {
		m.notice = what + " saved"
		return m, nil
	}
	m.notice = what + " saved, restarting the daemon…"
	cfg, pass := m.cfg, ""
	if m.st != nil {
		pass = m.st.Passphrase
	}
	return m, func() tea.Msg {
		ok, err := restartDaemon(cfg, pass)
		return restartedMsg{what, ok, err}
	}
}

func (m model) submitTermix() (tea.Model, tea.Cmd) {
	f := m.form
	iv, err := strconv.Atoi(f.get("tInterval"))
	if err != nil || iv < 10 {
		return m.fail(fmt.Errorf("sync interval must be a number >= 10"))
	}
	c := m.cfg
	c.Termix = settings.Termix{Enabled: f.get("tEnabled") == "yes", URL: strings.TrimRight(f.get("tURL"), "/"),
		Username: f.get("tUser"), Direction: f.get("tDir"), IntervalSeconds: iv, SyncDeletions: f.get("tDel") == "yes"}
	if c.Termix.Enabled && (c.Termix.URL == "" || c.Termix.Username == "") {
		return m.fail(fmt.Errorf("Termix sync needs a URL and a username"))
	}
	sec := f.getRaw("tSecret")
	if sec != "" {
		if err := app.SaveTermixSecret(c.Termix, sec, nil); err != nil {
			return m.fail(err)
		}
	}
	if err := c.Save(); err != nil {
		return m.fail(err)
	}
	old := m.cfg
	m.cfg, m.form, m.err = c, nil, ""
	if app.InsecureURL(c.Termix.URL) {
		m.err = "warning: the Termix URL uses plain http; use https"
	}
	if old == c && sec != "" && c.Termix.Enabled {
		// only the password / API key changed: the daemon reads it from the
		// keyring on every sync, so no restart is needed; sync right away
		if err := daemonSyncNow(c); err == nil {
			m.notice = "Termix secret saved, syncing now"
			return m, fetchStatus(c)
		}
		m.notice = "Termix secret saved"
		return m, nil
	}
	return m.apply("Termix connection", old != c)
}

// ---------- main-screen keys ----------

func (m model) items() []*vault.Entry {
	kind := vault.KindHost
	if m.tab == tabCreds {
		kind = vault.KindCredential
	}
	var out []*vault.Entry
	for _, e := range m.st.Doc.Live(kind) {
		if m.filter == "" || strings.Contains(strings.ToLower(e.Name+" "+e.Hostname+" "+e.Folder), strings.ToLower(m.filter)) {
			out = append(out, e)
		}
	}
	return out
}

func (m model) selected() *vault.Entry {
	it := m.items()
	c := m.cursor[m.tab-tabHosts]
	if c < 0 || c >= len(it) {
		return nil
	}
	return it[c]
}

func (m model) mainKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	if m.syncing { // the sync works on a copy of the vault: no edits until it is merged back
		switch k {
		case "q", "tab", "shift+tab", "left", "right", "1", "2", "3", "4", "5":
		default:
			return m, nil
		}
	}
	if m.confirm != "" {
		if k == "y" {
			m.st.Doc.Delete(m.confirm)
			m.confirm = ""
			return m.saved("deleted")
		}
		m.confirm, m.notice = "", "cancelled"
		return m, nil
	}
	if m.copyMenu {
		m.copyMenu = false
		if e := m.selected(); e != nil {
			for _, it := range copyItems(e) {
				if it.key == k {
					return m.copy(it)
				}
			}
		}
		return m, nil
	}
	if m.filtering {
		switch k {
		case "enter", "esc":
			m.filtering = false
		case "backspace":
			if r := []rune(m.filter); len(r) > 0 {
				m.filter = string(r[:len(r)-1])
			}
		default:
			if len(msg.Runes) > 0 {
				m.filter += string(msg.Runes)
			}
		}
		return m, nil
	}
	m.notice, m.err = "", ""
	switch k {
	case "q":
		return m, tea.Quit
	case "tab", "right":
		m.tab = (m.tab + 1) % 5
		m.reveal = false
	case "shift+tab", "left":
		m.tab = (m.tab + 4) % 5
		m.reveal = false
	case "1", "2", "3", "4", "5":
		m.tab, m.reveal = tab(k[0]-'1'), false
	}
	switch m.tab {
	case tabHosts, tabCreds:
		return m.listKey(k)
	case tabStatus:
		switch k {
		case "u":
			w, keys, ok := app.Unlock(m.cfg, m.st.Passphrase)
			switch {
			case len(w) > 0:
				m.err = w[0]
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
		switch k {
		case "enter", "e":
			m.openForm("settings", settingsForm(m.cfg))
		case "m":
			m.openForm("move", moveForm(m.cfg))
		}
	case tabSync:
		if k == "e" && !m.syncing {
			m.openForm("termix", termixForm(m.cfg))
			return m, nil
		}
		if (k == "s" || k == "d") && !m.syncing {
			if !m.cfg.Termix.Enabled {
				m.err = "Termix sync is off"
				return m, nil
			}
			m.syncing, m.syncRes = true, nil
			dry := k == "d"
			st, cfg := m.st, m.cfg
			return m, func() tea.Msg {
				res, next, err := app.RunSync(st, cfg, termix.Options{DryRun: dry, Prune: cfg.Termix.SyncDeletions}, nil)
				return syncDoneMsg{res, next, err, dry}
			}
		}
	}
	return m, nil
}

func (m model) listKey(k string) (tea.Model, tea.Cmd) {
	ci := m.tab - tabHosts
	it := m.items()
	switch k {
	case "down", "j":
		if m.cursor[ci] < len(it)-1 {
			m.cursor[ci]++
		}
	case "up", "k":
		if m.cursor[ci] > 0 {
			m.cursor[ci]--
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
		if e := m.selected(); e != nil {
			m.editID = e.ID
			if e.Kind == vault.KindHost {
				m.openForm("host", hostForm(&m, e))
			} else {
				m.openForm("cred", credForm(e))
			}
		}
	case "d":
		if e := m.selected(); e != nil {
			m.confirm = e.ID
		}
	case "v":
		m.reveal = !m.reveal
	case "c":
		if e := m.selected(); e != nil {
			switch items := copyItems(e); len(items) {
			case 0:
				m.err = "nothing to copy"
			case 1:
				return m.copy(items[0])
			default:
				m.copyMenu = true
			}
		}
	case "x":
		if e := m.selected(); e != nil && e.Kind == vault.KindCredential {
			if e.PrivateKey == "" {
				m.err = "this credential has no private key to export"
			} else {
				m.editID = e.ID
				m.openForm("export", exportForm(e.Name))
			}
		}
	}
	return m, nil
}

// ---------- view ----------

func (m model) View() string {
	if m.form != nil {
		body := cBox.Render(m.form.view(m.w))
		if m.err != "" {
			body += "\n" + hang("✗ ", m.err, m.w, cErr)
		}
		if m.notice != "" {
			body += "\n" + hang("", m.notice, m.w, cOK)
		}
		return body + "\n"
	}
	var b strings.Builder
	var tabs []string
	for i, n := range tabNames {
		s := fmt.Sprintf(" %d %s ", i+1, n)
		if tab(i) == m.tab {
			s = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("212")).Render(s)
		} else {
			s = cDim.Render(s)
		}
		tabs = append(tabs, s)
	}
	b.WriteString(strings.Join(tabs, " ") + "\n\n")
	switch m.tab {
	case tabStatus:
		b.WriteString(m.viewStatus())
	case tabHosts, tabCreds:
		b.WriteString(m.viewList())
	case tabSettings:
		b.WriteString(m.viewSettings())
	case tabSync:
		b.WriteString(m.viewSync())
	}
	b.WriteString("\n")
	if m.confirm != "" {
		name := ""
		if e := m.st.Doc.Get(m.confirm); e != nil {
			name = e.Name
		}
		b.WriteString(cErr.Render(fmt.Sprintf("Delete %q? (y = yes, any other key = no)", name)) + "\n")
	}
	if m.err != "" {
		b.WriteString(hang("✗ ", m.err, m.w, cErr) + "\n")
	}
	if m.notice != "" {
		b.WriteString(hang("✓ ", m.notice, m.w, cOK) + "\n")
	}
	b.WriteString(cDim.Render(m.footer()))
	return b.String()
}

func (m model) footer() string {
	if m.copyMenu {
		var opts []string
		if e := m.selected(); e != nil {
			for _, it := range copyItems(e) {
				opts = append(opts, it.key+" "+it.what)
			}
		}
		return "copy: " + strings.Join(opts, " · ")
	}
	common := "tab/1-5 switch · q quit"
	switch m.tab {
	case tabHosts, tabCreds:
		f := "↑↓ select · a add"
		if e := m.selected(); e != nil {
			f += " · e edit · d delete"
			if len(copyItems(e)) > 0 {
				f += " · v reveal · c copy"
			}
			if e.PrivateKey != "" {
				f += " · x export key"
			}
		}
		return f + " · / filter · " + common
	case tabStatus:
		f := "u unlock daemon · l lock daemon · "
		if v := m.updateAvailable(); v != "" {
			f += "U update to " + v + " · "
		}
		return f + common
	case tabSettings:
		return "enter edit settings · m move vault file · " + common
	default:
		return "e edit Termix connection · s sync now · d dry run · " + common
	}
}

func (m model) viewStatus() string {
	var b strings.Builder
	d := m.st.Doc
	w := max(10, m.w-46)
	row := func(name, state, detail string, plain int) {
		// state is pre-colored; plain is its visible width for padding
		b.WriteString(" " + pad(name, 24) + " " + state + strings.Repeat(" ", max(1, 14-plain)) + " " + trunc(detail, w) + "\n")
	}
	row("Vault", cOK.Render("open"), fmt.Sprintf("%s (%d hosts, %d credentials)", tildify(m.cfg.VaultPath), len(d.Live(vault.KindHost)), len(d.Live(vault.KindCredential))), 4)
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
	t := m.cfg.Termix
	if t.Enabled {
		row("Termix", cOK.Render("sync on"), fmt.Sprintf("%s as %s, %s every %ds", t.URL, t.Username, t.Direction, t.IntervalSeconds), 7)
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
	if v := m.updateAvailable(); v != "" {
		verNote = v + " available: press U to update"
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
			card = append(card, cLabel.Render(pad("sync error", 12))+hang("", m.status.SyncErr, max(30, m.w-16), cErr, 12))
		}
	}
	if len(card) > 0 {
		b.WriteString("\n" + cBox.Render(strings.Join(card, "\n")) + "\n")
	}
	return b.String()
}

func trunc(s string, n int) string {
	if r := []rune(s); n > 1 && len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func (m model) viewList() string {
	it := m.items()
	ci := m.tab - tabHosts
	var b strings.Builder
	if m.filtering || m.filter != "" {
		b.WriteString(cLabel.Render("filter: ") + m.filter)
		if m.filtering {
			b.WriteString("▏")
		}
		b.WriteString("\n")
	}
	if len(it) == 0 {
		return b.String() + cDim.Render("  nothing here yet") + "\n"
	}
	cur := m.cursor[ci]
	if cur >= len(it) {
		cur = len(it) - 1
	}
	start := 0
	card := ""
	if e := it[cur]; e != nil {
		card = cBox.Render(m.card(e))
	}
	// keep the list visible: the card only gets what is left of the screen
	rows := max(3, m.h-9-strings.Count(card, "\n")-1)
	if cur >= rows {
		start = cur - rows + 1
	}
	for i := start; i < len(it) && i < start+rows; i++ {
		e := it[i]
		detail := m.detail(e)
		line := fmt.Sprintf("%s %s %s %s", " ", pad(trunc(e.Name, 24), 24), pad(trunc(e.Folder, 12), 12), trunc(detail, max(10, m.w-46)))
		if i == cur {
			line = cSel.Render("▸" + line[1:])
		}
		b.WriteString(line + "\n")
	}
	if card != "" {
		b.WriteString("\n" + card + "\n")
	}
	return b.String()
}

func (m model) detail(e *vault.Entry) string {
	if e.Kind == vault.KindCredential {
		switch {
		case e.CredType == vault.CredPassword:
			return "password · " + e.Username
		case e.PrivateKey == "":
			return "key (public only) · " + e.Username
		}
		return "key · " + e.Username
	}
	d := ""
	if e.Hostname != "" {
		d = fmt.Sprintf("%s@%s:%d", e.User, e.Hostname, max(e.Port, 22))
		if e.Port == 0 {
			d = fmt.Sprintf("%s@%s", e.User, e.Hostname)
		}
	}
	if len(e.Patterns) > 0 {
		d += " [" + strings.Join(e.Patterns, " ") + "]"
	}
	return strings.TrimPrefix(d, "@")
}

func (m model) card(e *vault.Entry) string {
	var l []string
	add := func(k, v string) {
		if v != "" {
			l = append(l, cLabel.Render(pad(k, 14))+v)
		}
	}
	add("name", e.Name)
	add("folder", e.Folder)
	if e.Kind == vault.KindHost {
		add("host", e.Hostname)
		if c := m.st.Doc.Get(e.CredentialID); c != nil && !c.Deleted {
			add("credential", c.Name)
		}
		if j := m.st.Doc.Get(e.JumpHost); j != nil && !j.Deleted {
			add("jump via", j.Name)
		}
		add("patterns", strings.Join(e.Patterns, " "))
		if e.SudoPassword != "" {
			if m.reveal {
				add("sudo password", trunc(e.SudoPassword, max(20, m.w-22)))
			} else {
				add("sudo password", "••••••")
			}
		}
		add("termix id", strconv.Itoa(e.TermixID))
	} else {
		add("type", string(e.CredType))
		add("username", e.Username)
		w := max(20, m.w-22)
		add("public key", trunc(e.PublicKey, w))
		secret := func(s string) string {
			if s == "" {
				return ""
			}
			if m.reveal {
				return trunc(s, w)
			}
			return "••••••"
		}
		if e.CredType == vault.CredPassword {
			add("password", secret(e.Password))
		}
		add("passphrase", secret(e.Passphrase))
		if e.PrivateKey != "" {
			if !m.reveal {
				add("private key", secret(e.PrivateKey))
			} else {
				// a key is dozens of lines: show its shape, keep the list on screen
				ls := strings.Split(strings.TrimSpace(e.PrivateKey), "\n")
				if len(ls) > 5 {
					ls = []string{ls[0], ls[1], ls[2], fmt.Sprintf("… %d more lines", len(ls)-4), ls[len(ls)-1]}
				}
				for i, ln := range ls {
					lab := ""
					if i == 0 {
						lab = "private key"
					}
					l = append(l, cLabel.Render(pad(lab, 14))+trunc(ln, w))
				}
			}
		}
	}
	add("updated", e.UpdatedAt.Local().Format("2006-01-02 15:04"))
	return strings.Join(l, "\n")
}

func (m model) viewSettings() string {
	c := m.cfg
	var b strings.Builder
	w := max(10, m.w-46)
	row := func(name, state, detail string, plain int) {
		b.WriteString(" " + pad(name, 24) + " " + state + strings.Repeat(" ", max(1, 14-plain)) + " " + trunc(detail, w) + "\n")
	}
	if fi, err := os.Stat(c.VaultPath); err == nil {
		size := humanSize(fi.Size())
		row("Vault file", cOK.Render(size), tildify(c.VaultPath), len(size))
	} else {
		row("Vault file", cErr.Render("missing"), tildify(c.VaultPath), 7)
	}
	switch c.Agent.Mode {
	case "push":
		row("Agent", cOK.Render("push"), "keys are loaded into "+tildify(c.Agent.PushTarget), 4)
	case "both":
		row("Agent", cOK.Render("both"), "serves "+tildify(c.Agent.Socket)+", also loads into "+tildify(c.Agent.PushTarget), 4)
	default:
		row("Agent", cOK.Render(c.Agent.Mode), "serves "+tildify(c.Agent.Socket), len(c.Agent.Mode))
	}
	if c.KeyringUnlock {
		row("Keyring unlock", cOK.Render("on"), "unlocks at login", 2)
	} else {
		row("Keyring unlock", cDim.Render("off"), "", 3)
	}
	if c.AutoUpdate {
		row("Auto-update", cOK.Render("on"), "", 2)
	} else {
		row("Auto-update", cDim.Render("off"), "new releases are shown on the Status tab (U installs)", 3)
	}
	if c.SudoCommand {
		row("sshvault sudo", cOK.Render("on"), "sshvault sudo <host> -- <command>", 2)
	} else {
		row("sshvault sudo", cDim.Render("off"), "", 3)
	}
	switch _, err := os.Stat(c.SSHConfigPath); {
	case err != nil:
		row("ssh config", cErr.Render("missing"), tildify(c.SSHConfigPath), 7)
	case sshConfigIncluded(c.SSHConfigPath):
		row("ssh config", cOK.Render("included"), tildify(c.SSHConfigPath), 8)
	default:
		row("ssh config", cErr.Render("not included"), tildify(c.SSHConfigPath), 12)
	}
	card := []string{
		cLabel.Render(pad("settings", 12)) + tildify(settings.Path()),
		cLabel.Render(pad("public keys", 12)) + tildify(settings.PubDir()),
	}
	if !sshConfigIncluded(c.SSHConfigPath) {
		card = append(card, cLabel.Render(pad("next step", 12))+"Include "+tildify(c.SSHConfigPath)+" in ~/.ssh/config")
	}
	if os.Getenv("SSHVAULT_VAULT") != "" || os.Getenv("SSHVAULT_SOCKET") != "" {
		card = append(card, cLabel.Render(pad("note", 12))+"SSHVAULT_VAULT / SSHVAULT_SOCKET override settings")
	}
	b.WriteString("\n" + cBox.Render(strings.Join(card, "\n")) + "\n")
	return b.String()
}

func (m model) viewSync() string {
	var b strings.Builder
	t := m.cfg.Termix
	conn := []string{}
	add := func(k, v string) { conn = append(conn, cLabel.Render(pad(k, 12))+v) }
	if t.Enabled {
		add("server", t.URL)
		add("user", t.Username)
		add("mode", fmt.Sprintf("%s, every %ds", t.Direction, t.IntervalSeconds))
		if t.SyncDeletions {
			add("deletions", "synced")
		} else {
			add("deletions", "kept on the other side")
		}
	} else {
		add("server", cDim.Render("off"))
		if t.URL != "" {
			add("last URL", t.URL+" ("+t.Username+")")
		}
	}
	b.WriteString(cBox.Render(strings.Join(conn, "\n")) + "\n\n")
	if !t.Enabled {
		return b.String()
	}
	if m.syncing {
		return b.String() + cActive.Render("syncing…") + "\n"
	}
	if m.syncRes == nil {
		return b.String()
	}
	if m.syncDry {
		b.WriteString(cTitle.Render("Dry run — nothing was changed") + "\n")
	}
	if m.syncRes.Changes() == 0 {
		b.WriteString(cOK.Render("already in sync") + "\n")
	}
	for i, a := range m.syncRes.Actions {
		if i >= max(5, m.h-16) {
			b.WriteString(cDim.Render(fmt.Sprintf("… and %d more", len(m.syncRes.Actions)-i)) + "\n")
			break
		}
		if a.Info() {
			b.WriteString(cDim.Render("  "+a.String()) + "\n")
		} else {
			b.WriteString("  " + a.String() + "\n")
		}
	}
	for _, e := range m.syncRes.Errors {
		b.WriteString(hang("  ✗ ", e.Error(), m.w, cErr) + "\n")
	}
	return b.String()
}
