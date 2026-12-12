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
	// AgentKeysForAllHosts lets ssh offer every agent key to hosts that are not
	// in the vault (off: the generated config ends with Host * IdentitiesOnly).
	AgentKeysForAllHosts bool `json:"agentKeysForAllHosts"`
}

func ConfigDir() string {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "sshvault")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "sshvault")
}

func DataDir() string {
	if dir := os.Getenv("XDG_DATA_HOME"); dir != "" {
		return filepath.Join(dir, "sshvault")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "sshvault")
}

// PubDir holds the public key files referenced by the generated ssh config.
func PubDir() string { return filepath.Join(DataDir(), "pub") }

func Path() string { return filepath.Join(ConfigDir(), "settings.json") }

func Default() Settings {
	home, _ := os.UserHomeDir()
	socket := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "ssh-agent.socket")
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		socket = filepath.Join(DataDir(), "agent.sock")
	}
	return Settings{
		VaultPath:     filepath.Join(DataDir(), "vault.svlt"),
		Agent:         Agent{Mode: "own", Socket: socket},
		KeyringUnlock: true,
		SSHConfigPath: filepath.Join(home, ".ssh", "config.d", "sshvault.conf"),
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
	loaded := Default()
	data, err := os.ReadFile(Path())
	if err != nil && !os.IsNotExist(err) {
		return loaded, err
	}
	if err == nil {
		if err := json.Unmarshal(data, &loaded); err != nil {
			return loaded, err
		}
	}
	if !applyEnv {
		return loaded, nil
	}
	if vaultPath := os.Getenv("SSHVAULT_VAULT"); vaultPath != "" {
		loaded.VaultPath = vaultPath
	}
	if socket := os.Getenv("SSHVAULT_SOCKET"); socket != "" {
		loaded.Agent.Socket = socket
	}
	return loaded, nil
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
