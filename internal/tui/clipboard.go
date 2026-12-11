package tui

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/aymanbagabas/go-osc52/v2"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// clipboardWrite puts text on the clipboard ("" clears it). It uses wl-copy,
// xclip or xsel when available and falls back to the terminal (OSC 52, which
// also works over ssh). sensitive asks clipboard managers not to keep it in
// their history (wl-copy --sensitive; KDE's password hint for xclip).
// Replaced in tests.
var clipboardWrite = func(text string, sensitive bool) error {
	run := func(name string, args ...string) (bool, error) {
		path, err := exec.LookPath(name)
		if err != nil {
			return false, nil
		}
		cmd := exec.Command(path, args...)
		cmd.Stdin = strings.NewReader(text)
		return true, cmd.Run()
	}
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		switch {
		case text == "":
			if ok, err := run("wl-copy", "--clear"); ok {
				return err
			}
		case sensitive:
			if ok, err := run("wl-copy", "--sensitive"); ok && err == nil {
				return nil
			} else if ok { // older wl-copy without --sensitive
				_, err = run("wl-copy")
				return err
			}
		default:
			if ok, err := run("wl-copy"); ok {
				return err
			}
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
	seq := osc52.New(text)
	if text == "" {
		seq = osc52.Clear()
	}
	if os.Getenv("TMUX") != "" {
		seq = seq.Tmux()
	}
	_, err := seq.WriteTo(os.Stdout)
	return err
}

// clipboardRead returns the clipboard text; ok is false when it cannot be
// read (terminal clipboard only). Replaced in tests.
var clipboardRead = func() (string, bool) {
	run := func(name string, args ...string) (string, bool) {
		path, err := exec.LookPath(name)
		if err != nil {
			return "", false
		}
		out, err := exec.Command(path, args...).Output()
		if err != nil {
			return "", true // empty or not text: certainly not our secret
		}
		return string(out), true
	}
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		if text, ok := run("wl-paste", "--no-newline"); ok {
			return text, true
		}
	}
	if os.Getenv("DISPLAY") != "" {
		if text, ok := run("xclip", "-selection", "clipboard", "-o"); ok {
			return text, true
		}
		if text, ok := run("xsel", "--clipboard", "--output"); ok {
			return text, true
		}
	}
	return "", false
}

func clipHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// clearIfOurs clears the clipboard if it still holds the secret with this
// hash, so whatever the user copied since is left alone. A clipboard that
// cannot be read is cleared anyway.
func clearIfOurs(hash string) {
	if current, ok := clipboardRead(); ok && clipHash(current) != hash {
		return
	}
	_ = clipboardWrite("", false)
}

// clearClipboardLater makes sure a copied secret is cleared when the TUI exits
// before the timer: a detached helper (this binary) waits out the rest of the
// time. The hash travels on its stdin, not in argv, which others can read.
// Without a readable clipboard the helper could not check what it clears, so
// the clipboard is cleared right away.
func clearClipboardLater(hash string, at time.Time) {
	if _, ok := clipboardRead(); !ok {
		clearIfOurs(hash)
		return
	}
	exe, err := os.Executable()
	if err == nil {
		helper := exec.Command(exe, ClipClearCommand)
		helper.Stdin = strings.NewReader(fmt.Sprintf("%s %d\n", hash, at.Unix()))
		helper.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err = helper.Start(); err == nil {
			_ = helper.Process.Release()
			return
		}
	}
	clearIfOurs(hash)
}

// ClipClearCommand is the hidden CLI command that runs ClipClearHelper.
const ClipClearCommand = "__clip-clear"

// ClipClearHelper reads "<hash> <unix time>" from stdin, waits until then and
// clears the clipboard if it still holds that secret.
func ClipClearHelper() error {
	var hash string
	var at int64
	if _, err := fmt.Fscan(os.Stdin, &hash, &at); err != nil {
		return err
	}
	if remaining := time.Until(time.Unix(at, 0)); remaining > 0 {
		time.Sleep(min(remaining, clipClearAfter))
	}
	clearIfOurs(hash)
	return nil
}

// clipClearAfter is how long a copied secret stays on the clipboard.
const clipClearAfter = 30 * time.Second

type clipClearMsg int

type copyItem struct {
	key, what, value string
	secret           bool
}

// copyItems lists what can be copied from an entry, with the key that copies it.
func copyItems(entry *vault.Entry) []copyItem {
	var out []copyItem
	add := func(key, what, value string, secret bool) {
		if value != "" {
			out = append(out, copyItem{key, what, value, secret})
		}
	}
	if entry.Kind == vault.KindHost {
		add("s", "sudo password", entry.SudoPassword, true)
		return out
	}
	add("k", "private key", entry.PrivateKey, true)
	add("p", "public key", entry.PublicKey, false)
	add("s", "passphrase", entry.Passphrase, true)
	if entry.CredType == vault.CredPassword {
		add("w", "password", entry.Password, true)
	}
	return out
}

func (m model) copy(item copyItem) (tea.Model, tea.Cmd) {
	m.copyMenu = false
	if err := clipboardWrite(item.value, item.secret); err != nil {
		return m.fail(err)
	}
	m.notice = item.what + " copied"
	if !item.secret {
		return m, nil
	}
	m.clipSeq++
	m.clipHash, m.clipUntil = clipHash(item.value), time.Now().Add(clipClearAfter)
	m.notice += ", the clipboard is cleared in 30 s"
	seq := m.clipSeq
	return m, tea.Tick(clipClearAfter, func(time.Time) tea.Msg { return clipClearMsg(seq) })
}
