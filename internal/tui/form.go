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
	input            textinput.Model
	choices          []string
	choice           int    // index of the selected choice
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

func placeholder(f field, text string) field { f.input.Placeholder = text; return f }

// onlyFor marks a field as relevant for one credential type only.
func (f field) onlyFor(typ string) field { f.when = typ; return f }

// long marks a field whose value is usually a big pasted blob (a private key).
func (f field) long() field { f.summarize = true; return f }

// resettable adds a "remove the stored value" button, shown while the field has focus.
func (f field) resettable(what string) field { f.clearable = what; return f }

func textField(key, label, help, value string) field {
	input := textinput.New()
	input.Prompt = ""
	input.CharLimit = 8192
	input.Width = 56
	input.SetValue(value)
	return field{key: key, label: label, help: help, input: input}
}

func secretField(key, label, help string) field {
	secret := textField(key, label, help, "")
	secret.input.EchoMode = textinput.EchoPassword
	secret.input.EchoCharacter = '•'
	return secret
}

func choiceField(key, label, help string, choices []string, selected string) field {
	choice := field{key: key, label: label, help: help, choices: choices}
	for i, option := range choices {
		if option == selected {
			choice.choice = i
		}
	}
	return choice
}

func yesNo(on bool) string {
	if on {
		return "yes"
	}
	return "no"
}

func (f field) value() string {
	if f.choices != nil {
		return f.choices[f.choice]
	}
	return strings.TrimSpace(f.input.Value())
}

// raw returns the value without trimming (passwords may have spaces).
func (f field) raw() string {
	if f.choices != nil {
		return f.choices[f.choice]
	}
	return f.input.Value()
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
	focusIdx     int    // index of the focused field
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
	for _, item := range f.fields {
		if item.key == "type" {
			return item.value()
		}
	}
	return f.fixedType
}

func (f *form) visible(i int) bool {
	if f.fields[i].genOnly && !f.generating {
		return false
	}
	when := f.fields[i].when
	return when == "" || when == f.typ()
}

// step moves the focus to the next visible field in direction dir (+1/-1).
// 0 keeps the focus where it is if that field is visible, else moves forward.
func (f *form) step(dir int) {
	if dir == 0 && f.visible(f.focusIdx) {
		f.focus()
		return
	}
	if dir == 0 {
		dir = 1
	}
	for range f.fields {
		f.focusIdx = (f.focusIdx + dir + len(f.fields)) % len(f.fields)
		if f.visible(f.focusIdx) {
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
	created := &form{title: title, intro: intro, fields: fields}
	for _, item := range fields {
		created.initial = append(created.initial, item.raw())
	}
	created.step(0)
	return created
}

// quickForm is a short prompt: enter submits, esc leaves without asking.
func quickForm(title, intro string, fields ...field) *form {
	created := newForm(title, intro, fields...)
	created.quick = true
	return created
}

// dirty reports whether anything was changed since the form was opened.
func (f *form) dirty() bool {
	if f.generating {
		return true
	}
	for i, item := range f.fields {
		if item.cleared || item.raw() != f.initial[i] {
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
		if i == f.focusIdx {
			f.fields[i].input.Focus()
		} else {
			f.fields[i].input.Blur()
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
	if found := f.field(key); found != nil {
		return found.value()
	}
	return ""
}

func (f *form) getRaw(key string) string {
	if found := f.field(key); found != nil {
		return found.raw()
	}
	return ""
}

// cleared reports whether the reset button of a field was pressed.
func (f *form) cleared(key string) bool {
	found := f.field(key)
	return found != nil && found.cleared
}

// filtered returns the indexes of the choices matching the picker filter.
func (f *form) filtered() []int {
	var out []int
	query := strings.ToLower(f.pickFilter)
	for i, option := range f.fields[f.focusIdx].choices {
		if query == "" || strings.Contains(strings.ToLower(option), query) {
			out = append(out, i)
		}
	}
	return out
}

func (f *form) openPicker() {
	f.picking, f.pickFilter, f.pickIdx = true, "", f.fields[f.focusIdx].choice
}

func (f *form) handlePick(msg tea.KeyMsg) {
	list := f.filtered()
	switch msg.String() {
	case "esc":
		f.picking = false
	case "enter":
		if len(list) > 0 {
			f.fields[f.focusIdx].choice = list[min(f.pickIdx, len(list)-1)]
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
		if runes := []rune(f.pickFilter); len(runes) > 0 {
			f.pickFilter, f.pickIdx = string(runes[:len(runes)-1]), 0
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
	focused := &f.fields[f.focusIdx]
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
		case focused.choices != nil:
			f.openPicker()
		case f.quick && f.focusIdx == f.lastVisible():
			return formSubmit, nil
		default:
			f.step(1)
		}
		return formNone, nil
	case "ctrl+r":
		if focused.clearable != "" {
			focused.cleared = !focused.cleared
			focused.input.SetValue("")
			return formNone, nil
		}
	case "ctrl+g":
		if focused.genButton {
			f.generating = !f.generating
			focused.input.SetValue("")
			return formNone, nil
		}
	}
	if focused.choices != nil {
		return formNone, nil
	}
	var cmd tea.Cmd
	focused.input, cmd = focused.input.Update(msg)
	if focused.input.Value() != "" {
		focused.cleared = false // typing a new value replaces the removal
		if focused.genButton {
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
	var out strings.Builder
	out.WriteString(cTitle.Render(f.title) + "\n")
	if f.intro != "" {
		out.WriteString(cHelp.Width(inner).Render(f.intro) + "\n")
	}
	out.WriteString("\n")
	for i := range f.fields {
		if !f.visible(i) {
			continue
		}
		current := &f.fields[i]
		focused := i == f.focusIdx
		label := cLabel.Render(pad(current.label, labelW))
		if focused {
			label = cActive.Render(pad(current.label, labelW))
		}
		button := ""
		if focused {
			switch {
			case current.genButton && f.generating:
				button = " ctrl+g undo "
			case current.genButton:
				button = " ctrl+g generate "
			case current.clearable != "" && current.cleared:
				button = " ctrl+r undo "
			case current.clearable != "":
				button = " ctrl+r " + current.clearable + " "
			}
		}
		var value string
		switch length := len([]rune(current.input.Value())); {
		case current.choices != nil:
			value = current.choices[current.choice] + " ▾"
			if focused {
				value = cActive.Render(value)
			}
		case current.cleared:
			value = cErr.Render("‹ removed on save ›")
		case current.genButton && f.generating:
			value = cOK.Render("‹ new key, generated on save ›")
		case current.summarize && length > 50:
			value = cOK.Render(fmt.Sprintf("‹ %d characters entered ›", length)) + cDim.Render("  ctrl+u clears")
		default:
			current.input.Width = max(10, valW-len(button)-3)
			value = current.input.View()
		}
		if button != "" {
			value = lipgloss.NewStyle().Width(max(10, valW-lipgloss.Width(button)-1)).Render(value) + " " + cButton.Render(button)
		}
		out.WriteString(label + " " + value + "\n")
		if focused && f.picking {
			out.WriteString(f.pickerView(indent, helpW))
		} else if help := f.help(current); focused && help != "" {
			for _, line := range strings.Split(cHelp.Width(helpW).Render(help), "\n") {
				out.WriteString(indent + line + "\n")
			}
		}
	}
	out.WriteString("\n")
	switch {
	case f.asking:
		out.WriteString(cErr.Render("Discard your changes? y = discard · any other key = keep editing"))
	case f.picking:
		out.WriteString(cDim.Render("type to filter · ↑↓ move · enter select · esc close"))
	case f.quick:
		out.WriteString(cDim.Render("tab/↑↓ move · enter continue · esc cancel"))
	default:
		out.WriteString(cDim.Render("tab/↑↓ move · enter open list · ctrl+s save · esc cancel"))
	}
	return out.String()
}

// help is the hint of a field, with "Empty = keep" while editing a
// credential without changing its type.
func (f *form) help(target *field) string {
	if !target.keepHint || f.origType == "" || f.origType != f.typ() {
		return target.help
	}
	if target.help == "" {
		return "Empty = keep"
	}
	return target.help + " Empty = keep"
}

// pickerView lists the choices of the focused field (at most 8, scrolled).
func (f *form) pickerView(indent string, width int) string {
	var out strings.Builder
	out.WriteString(indent + cLabel.Render("filter: ") + f.pickFilter + "▏\n")
	list := f.filtered()
	if len(list) == 0 {
		return out.String() + indent + cDim.Render("  no match") + "\n"
	}
	const rows = 8
	selected := min(f.pickIdx, len(list)-1)
	start := 0
	if selected >= rows {
		start = selected - rows + 1
	}
	if start > 0 {
		out.WriteString(indent + cDim.Render(fmt.Sprintf("  ↑ %d more", start)) + "\n")
	}
	for j := start; j < len(list) && j < start+rows; j++ {
		name := trunc(f.fields[f.focusIdx].choices[list[j]], width-2)
		if j == selected {
			out.WriteString(indent + cSel.Render("▸ "+pad(name, width-2)) + "\n")
		} else {
			out.WriteString(indent + "  " + name + "\n")
		}
	}
	if rest := len(list) - start - rows; rest > 0 {
		out.WriteString(indent + cDim.Render(fmt.Sprintf("  ↓ %d more", rest)) + "\n")
	}
	return out.String()
}

func pad(s string, n int) string {
	if runes := []rune(s); len(runes) < n {
		return s + strings.Repeat(" ", n-len(runes))
	}
	return s
}
