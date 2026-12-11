// Package settings loads and saves ~/.config/sshvault/settings.json.
// Precedence: file < environment (SSHVAULT_*) < CLI flags (applied by callers).
package settings

import (
	"encoding/json"
	"os"
	"path/filepath"
)

type Agent struct {
	Mode       string `json:"mode"` // own | push | both
	Socket     string `json:"socket"`
	PushTarget string `json:"pushTarget"` // socket of the agent to push into
}

type Termix struct {
	Enabled         bool   `json:"enabled"`
	URL             string `json:"url"`
	Username        string `json:"username"`
	Direction       string `json:"direction"` // two-way | push | pull
	IntervalSeconds int    `json:"intervalSeconds"`
	SyncDeletions   bool   `json:"syncDeletions"` // deleting on one side deletes on the other (like sync --prune)
	AllowHTTP       bool   `json:"allowHttp"`     // permit a plain http URL to another machine
}

type Settings struct {
	VaultPath     string `json:"vaultPath"`
	Agent         Agent  `json:"agent"`
	KeyringUnlock bool   `json:"keyringUnlock"`
	SSHConfigPath string `json:"sshConfigPath"`
	Termix        Termix `json:"termix"`
	AutoUpdate    bool   `json:"autoUpdate"`  // the daemon installs new releases by itself (else it only reports them)
	SudoCommand   bool   `json:"sudoCommand"` // `sshvault sudo` may use stored sudo passwords
}

func ConfigDir() string {
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "sshvault")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".config", "sshvault")
}

func DataDir() string {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "sshvault")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".local", "share", "sshvault")
}

// PubDir holds the public key files referenced by the generated ssh config.
func PubDir() string { return filepath.Join(DataDir(), "pub") }

func Path() string { return filepath.Join(ConfigDir(), "settings.json") }

func Default() Settings {
	h, _ := os.UserHomeDir()
	sock := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "ssh-agent.socket")
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		sock = filepath.Join(DataDir(), "agent.sock")
	}
	return Settings{
		VaultPath:     filepath.Join(DataDir(), "vault.svlt"),
		Agent:         Agent{Mode: "own", Socket: sock},
		KeyringUnlock: true,
		SSHConfigPath: filepath.Join(h, ".ssh", "config.d", "sshvault.conf"),
		Termix:        Termix{Direction: "two-way", IntervalSeconds: 300},
		AutoUpdate:    false, // the daemon reports new releases; installing is the user's call
		SudoCommand:   true,
	}
}

// Load reads the settings file over the defaults, then applies env overrides.
func Load() (Settings, error) { return load(true) }

// LoadFile is Load without the environment overrides: what is persisted on
// disk (used by install, which writes settings into a systemd unit).
func LoadFile() (Settings, error) { return load(false) }

func load(applyEnv bool) (Settings, error) {
	s := Default()
	data, err := os.ReadFile(Path())
	if err != nil && !os.IsNotExist(err) {
		return s, err
	}
	if err == nil {
		if err := json.Unmarshal(data, &s); err != nil {
			return s, err
		}
	}
	if !applyEnv {
		return s, nil
	}
	if v := os.Getenv("SSHVAULT_VAULT"); v != "" {
		s.VaultPath = v
	}
	if v := os.Getenv("SSHVAULT_SOCKET"); v != "" {
		s.Agent.Socket = v
	}
	return s, nil
}

func (s Settings) Save() error {
	if err := os.MkdirAll(ConfigDir(), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(Path(), append(data, '\n'), 0o600)
}
