package tui

import (
	"fmt"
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
	when             string // show only when the form's type equals this ("" = always)
	summarize        bool   // long values render as "N characters" instead of their tail
	clearable        string // non-empty: ctrl+r marks the stored value for removal; text of the button
	cleared          bool
	genButton        bool // ctrl+g switches the form to generating a new key instead of this value
	genOnly          bool // shown only while generating
	keepHint         bool // editing without a type change: "Empty = keep"
}

// keeps marks a secret field whose stored value stays when left empty.
func (f field) keeps() field { f.keepHint = true; return f }

// generator gives a field the "ctrl+g generate" button.
func (f field) generator() field { f.genButton = true; return f }

// forGenerate shows a field only while a new key is being generated.
func (f field) forGenerate() field { f.genOnly = true; return f }

func placeholder(f field, p string) field { f.in.Placeholder = p; return f }

// onlyFor marks a field as relevant for one credential type only.
func (f field) onlyFor(typ string) field { f.when = typ; return f }

// long marks a field whose value is usually a big pasted blob (a private key).
func (f field) long() field { f.summarize = true; return f }

// resettable adds a "remove the stored value" button, shown while the field has focus.
func (f field) resettable(what string) field { f.clearable = what; return f }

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
	fixedType    string // type of an entry being edited (no Type field then)
	origType     string // credential type when editing started ("" when adding)

	// quick forms (unlock, one-line prompts) submit with enter on the last
	// field and cancel without asking. Edit forms save with ctrl+s only.
	quick   bool
	initial []string // values when opened, to detect unsaved changes
	asking  bool     // "discard changes?" is shown

	generating bool // ctrl+g on the private key: a new key is generated on save

	picking    bool // the list of the focused choice field is open
	pickFilter string
	pickIdx    int // index into the filtered list
}

// typ is the credential type that decides which fields are shown.
func (f *form) typ() string {
	for _, fl := range f.fields {
		if fl.key == "type" {
			return fl.value()
		}
	}
	return f.fixedType
}

func (f *form) visible(i int) bool {
	if f.fields[i].genOnly && !f.generating {
		return false
	}
	w := f.fields[i].when
	return w == "" || w == f.typ()
}

// step moves the focus to the next visible field in direction d (+1/-1).
func (f *form) step(d int) {
	if d == 0 && f.visible(f.idx) {
		f.focus()
		return
	}
	if d == 0 {
		d = 1
	}
	for range f.fields {
		f.idx = (f.idx + d + len(f.fields)) % len(f.fields)
		if f.visible(f.idx) {
			break
		}
	}
	f.focus()
}

func (f *form) lastVisible() int {
	for i := len(f.fields) - 1; i >= 0; i-- {
		if f.visible(i) {
			return i
		}
	}
	return 0
}

func newForm(title, intro string, fields ...field) *form {
	f := &form{title: title, intro: intro, fields: fields}
	for _, fl := range fields {
		f.initial = append(f.initial, fl.raw())
	}
	f.step(0)
	return f
}

// quickForm is a short prompt: enter submits, esc leaves without asking.
func quickForm(title, intro string, fields ...field) *form {
	f := newForm(title, intro, fields...)
	f.quick = true
	return f
}

// dirty reports whether anything was changed since the form was opened.
func (f *form) dirty() bool {
	if f.generating {
		return true
	}
	for i, fl := range f.fields {
		if fl.cleared || fl.raw() != f.initial[i] {
			return true
		}
	}
	return false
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

func (f *form) field(key string) *field {
	for i := range f.fields {
		if f.fields[i].key == key {
			return &f.fields[i]
		}
	}
	return nil
}

func (f *form) get(key string) string {
	if fl := f.field(key); fl != nil {
		return fl.value()
	}
	return ""
}

func (f *form) getRaw(key string) string {
	if fl := f.field(key); fl != nil {
		return fl.raw()
	}
	return ""
}

// cleared reports whether the reset button of a field was pressed.
func (f *form) cleared(key string) bool {
	fl := f.field(key)
	return fl != nil && fl.cleared
}

// filtered returns the indexes of the choices matching the picker filter.
func (f *form) filtered() []int {
	var out []int
	q := strings.ToLower(f.pickFilter)
	for i, c := range f.fields[f.idx].choices {
		if q == "" || strings.Contains(strings.ToLower(c), q) {
			out = append(out, i)
		}
	}
	return out
}

func (f *form) openPicker() {
	f.picking, f.pickFilter, f.pickIdx = true, "", f.fields[f.idx].ci
}

func (f *form) handlePick(msg tea.KeyMsg) {
	list := f.filtered()
	switch msg.String() {
	case "esc":
		f.picking = false
	case "enter":
		if len(list) > 0 {
			f.fields[f.idx].ci = list[min(f.pickIdx, len(list)-1)]
			f.picking = false
			f.step(0) // a type change shows other fields; keep focus on a visible one
		}
	case "up", "shift+tab", "ctrl+p":
		if f.pickIdx > 0 {
			f.pickIdx--
		}
	case "down", "tab", "ctrl+n":
		if f.pickIdx < len(list)-1 {
			f.pickIdx++
		}
	case "backspace":
		if r := []rune(f.pickFilter); len(r) > 0 {
			f.pickFilter, f.pickIdx = string(r[:len(r)-1]), 0
		}
	default:
		if len(msg.Runes) > 0 {
			f.pickFilter, f.pickIdx = f.pickFilter+string(msg.Runes), 0
		}
	}
}

func (f *form) handle(msg tea.KeyMsg) (formResult, tea.Cmd) {
	if f.asking {
		f.asking = false
		if msg.String() == "y" {
			return formCancel, nil
		}
		return formNone, nil
	}
	if f.picking {
		f.handlePick(msg)
		return formNone, nil
	}
	cur := &f.fields[f.idx]
	switch msg.String() {
	case "esc":
		if f.quick || !f.dirty() {
			return formCancel, nil
		}
		f.asking = true
		return formNone, nil
	case "ctrl+s":
		return formSubmit, nil
	case "tab", "down":
		f.step(1)
		return formNone, nil
	case "shift+tab", "up":
		f.step(-1)
		return formNone, nil
	case "enter":
		switch {
		case cur.choices != nil:
			f.openPicker()
		case f.quick && f.idx == f.lastVisible():
			return formSubmit, nil
		default:
			f.step(1)
		}
		return formNone, nil
	case "ctrl+r":
		if cur.clearable != "" {
			cur.cleared = !cur.cleared
			cur.in.SetValue("")
			return formNone, nil
		}
	case "ctrl+g":
		if cur.genButton {
			f.generating = !f.generating
			cur.in.SetValue("")
			return formNone, nil
		}
	}
	if cur.choices != nil {
		return formNone, nil
	}
	var cmd tea.Cmd
	cur.in, cmd = cur.in.Update(msg)
	if cur.in.Value() != "" {
		cur.cleared = false // typing a new value replaces the removal
		if cur.genButton {
			f.generating = false // a pasted key replaces the generated one
		}
	}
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
	cButton = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("245"))
)

const labelW = 24

// view renders the form for a terminal of the given width.
func (f *form) view(width int) string {
	inner := max(40, width-4) // box border + padding
	valW := max(20, inner-labelW-1)
	indent, helpW := strings.Repeat(" ", labelW+1), valW
	if valW < 30 { // narrow terminal: hints use the full width
		indent, helpW = "  ", inner-2
	}
	var b strings.Builder
	b.WriteString(cTitle.Render(f.title) + "\n")
	if f.intro != "" {
		b.WriteString(cHelp.Width(inner).Render(f.intro) + "\n")
	}
	b.WriteString("\n")
	for i := range f.fields {
		if !f.visible(i) {
			continue
		}
		fl := &f.fields[i]
		focused := i == f.idx
		lab := cLabel.Render(pad(fl.label, labelW))
		if focused {
			lab = cActive.Render(pad(fl.label, labelW))
		}
		btn := ""
		if focused {
			switch {
			case fl.genButton && f.generating:
				btn = " ctrl+g undo "
			case fl.genButton:
				btn = " ctrl+g generate "
			case fl.clearable != "" && fl.cleared:
				btn = " ctrl+r undo "
			case fl.clearable != "":
				btn = " ctrl+r " + fl.clearable + " "
			}
		}
		var val string
		switch n := len([]rune(fl.in.Value())); {
		case fl.choices != nil:
			val = fl.choices[fl.ci] + " ▾"
			if focused {
				val = cActive.Render(val)
			}
		case fl.cleared:
			val = cErr.Render("‹ removed on save ›")
		case fl.genButton && f.generating:
			val = cOK.Render("‹ new key, generated on save ›")
		case fl.summarize && n > 50:
			val = cOK.Render(fmt.Sprintf("‹ %d characters entered ›", n)) + cDim.Render("  ctrl+u clears")
		default:
			fl.in.Width = max(10, valW-len(btn)-3)
			val = fl.in.View()
		}
		if btn != "" {
			val = lipgloss.NewStyle().Width(max(10, valW-lipgloss.Width(btn)-1)).Render(val) + " " + cButton.Render(btn)
		}
		b.WriteString(lab + " " + val + "\n")
		if focused && f.picking {
			b.WriteString(f.pickerView(indent, helpW))
		} else if help := f.help(fl); focused && help != "" {
			for _, ln := range strings.Split(cHelp.Width(helpW).Render(help), "\n") {
				b.WriteString(indent + ln + "\n")
			}
		}
	}
	b.WriteString("\n")
	switch {
	case f.asking:
		b.WriteString(cErr.Render("Discard your changes? y = discard · any other key = keep editing"))
	case f.picking:
		b.WriteString(cDim.Render("type to filter · ↑↓ move · enter select · esc close"))
	case f.quick:
		b.WriteString(cDim.Render("tab/↑↓ move · enter continue · esc cancel"))
	default:
		b.WriteString(cDim.Render("tab/↑↓ move · enter open list · ctrl+s save · esc cancel"))
	}
	return b.String()
}

// help is the hint of a field, with "Empty = keep" while editing a
// credential without changing its type.
func (f *form) help(fl *field) string {
	if !fl.keepHint || f.origType == "" || f.origType != f.typ() {
		return fl.help
	}
	if fl.help == "" {
		return "Empty = keep"
	}
	return fl.help + " Empty = keep"
}

// pickerView lists the choices of the focused field (at most 8, scrolled).
func (f *form) pickerView(indent string, w int) string {
	var b strings.Builder
	b.WriteString(indent + cLabel.Render("filter: ") + f.pickFilter + "▏\n")
	list := f.filtered()
	if len(list) == 0 {
		return b.String() + indent + cDim.Render("  no match") + "\n"
	}
	const rows = 8
	sel := min(f.pickIdx, len(list)-1)
	start := 0
	if sel >= rows {
		start = sel - rows + 1
	}
	if start > 0 {
		b.WriteString(indent + cDim.Render(fmt.Sprintf("  ↑ %d more", start)) + "\n")
	}
	for j := start; j < len(list) && j < start+rows; j++ {
		name := trunc(f.fields[f.idx].choices[list[j]], w-2)
		if j == sel {
			b.WriteString(indent + cSel.Render("▸ "+pad(name, w-2)) + "\n")
		} else {
			b.WriteString(indent + "  " + name + "\n")
		}
	}
	if rest := len(list) - start - rows; rest > 0 {
		b.WriteString(indent + cDim.Render(fmt.Sprintf("  ↓ %d more", rest)) + "\n")
	}
	return b.String()
}

func pad(s string, n int) string {
	if r := []rune(s); len(r) < n {
		return s + strings.Repeat(" ", n-len(r))
	}
	return s
}
