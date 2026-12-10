package tui

import (
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// field is one labelled input: free text, a secret (masked) or a choice.
type field struct {
	key, label, help string
	in               textinput.Model
	choices          []string
	ci               int
}

func textField(key, label, help, val string) field {
	in := textinput.New()
	in.Prompt = ""
	in.CharLimit = 8192
	in.Width = 56
	in.SetValue(val)
	return field{key: key, label: label, help: help, in: in}
}

func secretField(key, label, help string) field {
	f := textField(key, label, help, "")
	f.in.EchoMode = textinput.EchoPassword
	f.in.EchoCharacter = '•'
	return f
}

func choiceField(key, label, help string, choices []string, cur string) field {
	f := field{key: key, label: label, help: help, choices: choices}
	for i, c := range choices {
		if c == cur {
			f.ci = i
		}
	}
	return f
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (f field) value() string {
	if f.choices != nil {
		return f.choices[f.ci]
	}
	return strings.TrimSpace(f.in.Value())
}

// raw returns the value without trimming (passwords may have spaces).
func (f field) raw() string {
	if f.choices != nil {
		return f.choices[f.ci]
	}
	return f.in.Value()
}

type formResult int

const (
	formNone formResult = iota
	formSubmit
	formCancel
)

type form struct {
	title, intro string
	fields       []field
	idx          int
}

func newForm(title, intro string, fields ...field) *form {
	f := &form{title: title, intro: intro, fields: fields}
	f.focus()
	return f
}

func (f *form) focus() {
	for i := range f.fields {
		if f.fields[i].choices != nil {
			continue
		}
		if i == f.idx {
			f.fields[i].in.Focus()
		} else {
			f.fields[i].in.Blur()
		}
	}
}

func (f *form) get(key string) string {
	for _, fl := range f.fields {
		if fl.key == key {
			return fl.value()
		}
	}
	return ""
}

func (f *form) getRaw(key string) string {
	for _, fl := range f.fields {
		if fl.key == key {
			return fl.raw()
		}
	}
	return ""
}

func (f *form) handle(msg tea.KeyMsg) (formResult, tea.Cmd) {
	cur := &f.fields[f.idx]
	switch msg.String() {
	case "esc":
		return formCancel, nil
	case "ctrl+s":
		return formSubmit, nil
	case "tab", "down":
		f.idx = (f.idx + 1) % len(f.fields)
		f.focus()
		return formNone, nil
	case "shift+tab", "up":
		f.idx = (f.idx - 1 + len(f.fields)) % len(f.fields)
		f.focus()
		return formNone, nil
	case "enter":
		if f.idx == len(f.fields)-1 {
			return formSubmit, nil
		}
		f.idx++
		f.focus()
		return formNone, nil
	case "left", "right", " ":
		if cur.choices != nil {
			d := 1
			if msg.String() == "left" {
				d = -1
			}
			cur.ci = (cur.ci + d + len(cur.choices)) % len(cur.choices)
			return formNone, nil
		}
	}
	if cur.choices != nil {
		return formNone, nil
	}
	var cmd tea.Cmd
	cur.in, cmd = cur.in.Update(msg)
	return formNone, cmd
}

var (
	cTitle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("212"))
	cLabel  = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	cActive = lipgloss.NewStyle().Foreground(lipgloss.Color("86")).Bold(true)
	cHelp   = lipgloss.NewStyle().Foreground(lipgloss.Color("244")).Italic(true)
	cErr    = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	cOK     = lipgloss.NewStyle().Foreground(lipgloss.Color("114"))
	cDim    = lipgloss.NewStyle().Foreground(lipgloss.Color("241"))
	cSel    = lipgloss.NewStyle().Background(lipgloss.Color("238")).Bold(true)
	cBox    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("240")).Padding(0, 1)
)

func (f *form) view() string {
	var b strings.Builder
	b.WriteString(cTitle.Render(f.title) + "\n")
	if f.intro != "" {
		b.WriteString(cHelp.Render(f.intro) + "\n")
	}
	b.WriteString("\n")
	for i, fl := range f.fields {
		lab := cLabel.Render(pad(fl.label, 24))
		if i == f.idx {
			lab = cActive.Render(pad(fl.label, 24))
		}
		var val string
		if fl.choices != nil {
			val = "‹ " + fl.choices[fl.ci] + " ›"
			if i == f.idx {
				val = cActive.Render(val)
			}
		} else {
			val = fl.in.View()
		}
		b.WriteString(lab + " " + val + "\n")
		if i == f.idx && fl.help != "" {
			b.WriteString(cHelp.Render("  "+strings.Repeat(" ", 24)+fl.help) + "\n")
		}
	}
	b.WriteString("\n" + cDim.Render("tab/↑↓ move · ←→ change choice · ctrl+s or enter on last field = save · esc = cancel"))
	return b.String()
}

func pad(s string, n int) string {
	if r := []rune(s); len(r) < n {
		return s + strings.Repeat(" ", n-len(r))
	}
	return s
}
