package tui

import (
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aymanbagabas/go-osc52/v2"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// clipboardWrite puts s on the clipboard ("" clears it). It uses wl-copy,
// xclip or xsel when available and falls back to the terminal (OSC 52, which
// also works over ssh). Replaced in tests.
var clipboardWrite = func(s string) error {
	run := func(name string, args ...string) (bool, error) {
		p, err := exec.LookPath(name)
		if err != nil {
			return false, nil
		}
		c := exec.Command(p, args...)
		c.Stdin = strings.NewReader(s)
		return true, c.Run()
	}
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		args := []string{}
		if s == "" {
			args = []string{"--clear"}
		}
		if ok, err := run("wl-copy", args...); ok {
			return err
		}
	}
	if os.Getenv("DISPLAY") != "" {
		if ok, err := run("xclip", "-selection", "clipboard"); ok {
			return err
		}
		if ok, err := run("xsel", "--clipboard", "--input"); ok {
			return err
		}
	}
	seq := osc52.New(s)
	if s == "" {
		seq = osc52.Clear()
	}
	if os.Getenv("TMUX") != "" {
		seq = seq.Tmux()
	}
	_, err := seq.WriteTo(os.Stdout)
	return err
}

// clipClearAfter is how long a copied secret stays on the clipboard.
const clipClearAfter = 30 * time.Second

type clipClearMsg int

type copyItem struct {
	key, what, val string
	secret         bool
}

// copyItems lists what can be copied from an entry, with the key that copies it.
func copyItems(e *vault.Entry) []copyItem {
	var out []copyItem
	add := func(k, what, v string, secret bool) {
		if v != "" {
			out = append(out, copyItem{k, what, v, secret})
		}
	}
	if e.Kind == vault.KindHost {
		add("s", "sudo password", e.SudoPassword, true)
		return out
	}
	add("k", "private key", e.PrivateKey, true)
	add("p", "public key", e.PublicKey, false)
	add("s", "passphrase", e.Passphrase, true)
	if e.CredType == vault.CredPassword {
		add("w", "password", e.Password, true)
	}
	return out
}

func (m model) copy(it copyItem) (tea.Model, tea.Cmd) {
	m.copyMenu = false
	if err := clipboardWrite(it.val); err != nil {
		return m.fail(err)
	}
	m.notice = it.what + " copied"
	if !it.secret {
		return m, nil
	}
	m.clipSeq++
	m.notice += ", the clipboard is cleared in 30 s"
	seq := m.clipSeq
	return m, tea.Tick(clipClearAfter, func(time.Time) tea.Msg { return clipClearMsg(seq) })
}
