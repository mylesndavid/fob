package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"fob/internal/broker"
	"fob/internal/catalog"
	"fob/internal/prompt"
	"fob/internal/vault"
)

// The password manager screen. This file is the logic: keys go in, a picture
// comes out. terminal.go connects it to a real terminal and the vault.

type key struct {
	name string // up, down, left, right, enter, esc, tab, back, clear, quit, generate, paste, text
	text string
}

type page int

const (
	pagePlug page = iota
	pageLogin
	pageList
	pageForm
	pageDelete
	pageGuarded // asking for the break-glass password
	pageHelp
)

type field struct {
	label, hint, value string
	hidden             bool
	choice             bool // left and right switch between the two drawers
}

type manager struct {
	ask func(broker.Request, any) error // talks to the vault
	now func() time.Time

	page    page
	owner   string
	pass    string // being typed; cleared as soon as it is used
	token   string
	entries []vault.Entry
	warned  int

	search    string
	searching bool
	at        int

	fields  []field
	on      int
	replace string       // the key being replaced, or "" for a new one
	file    *vault.Entry // the file being saved, if it is one

	then  func(pass string) error // what the break-glass password is for
	shown string
	value string

	note     string
	bad      bool
	lentName string
	lentTill time.Time
	done     bool
}

func (m *manager) say(format string, a ...any) { m.note, m.bad = fmt.Sprintf(format, a...), false }

func (m *manager) fail(err error) {
	m.note, m.bad = prompt.Sentence(err), true
	var ee exitError
	if errors.As(err, &ee) && ee.code == broker.CodeLocked || strings.Contains(err.Error(), "enter your password again") {
		m.lock()
		m.note, m.bad = "Your Fob locked itself. Type your password to carry on.", false
	}
}

func (m *manager) lock() {
	m.page, m.pass, m.token, m.entries, m.fields = pageLogin, "", "", nil, nil
	m.file = nil
	m.shown, m.value, m.search, m.searching, m.then, m.at = "", "", "", false, nil, 0
}

func (m *manager) refresh() error {
	var l broker.Listing
	if err := m.ask(broker.Request{Op: "list", Token: m.token}, &l); err != nil {
		return err
	}
	m.entries, m.warned = l.Entries, len(l.Warnings)
	m.at = max(0, min(m.at, len(m.visible())-1))
	return nil
}

func (m *manager) visible() []vault.Entry {
	q := strings.ToLower(strings.TrimSpace(m.search))
	if q == "" {
		return m.entries
	}
	type hit struct {
		e    vault.Entry
		rank int
	}
	var hits []hit
	for _, e := range m.entries {
		switch {
		case strings.HasPrefix(e.Name, q):
			hits = append(hits, hit{e, 0})
		case strings.Contains(strings.ToLower(e.Name+" "+e.Service+" "+e.Account+" "+e.Note+" "+strings.Join(e.Hosts, " ")), q):
			hits = append(hits, hit{e, 1})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].rank < hits[j].rank })
	out := make([]vault.Entry, len(hits))
	for i, h := range hits {
		out[i] = h.e
	}
	return out
}

func (m *manager) selected() (vault.Entry, bool) {
	v := m.visible()
	if m.at < 0 || m.at >= len(v) {
		return vault.Entry{}, false
	}
	return v[m.at], true
}

func (m *manager) press(k key) {
	if k.name == "quit" {
		m.done = true
		return
	}
	if k.name != "paste" {
		k.text = strings.Map(func(r rune) rune {
			if r < 32 || r == 127 {
				return -1
			}
			return r
		}, k.text)
	}
	switch m.page {
	case pagePlug:
		if k.name == "esc" || k.text == "q" {
			m.done = true
		}
	case pageLogin:
		m.typePassword(k, func() {
			var token string
			pass := m.pass
			m.pass = ""
			if err := m.ask(broker.Request{Op: "session", Pass: pass}, &token); err != nil {
				if strings.Contains(err.Error(), vault.ErrPasscode.Error()) {
					err = prompt.ErrWrongPassword
				}
				m.note, m.bad = prompt.Sentence(err), true
				return
			}
			m.token, m.page, m.note = token, pageList, ""
			if err := m.refresh(); err != nil {
				m.fail(err)
			}
		}, func() { m.done = true })
	case pageGuarded:
		m.typePassword(k, func() {
			pass := m.pass
			m.pass = ""
			err := m.then(pass)
			if err != nil && strings.Contains(err.Error(), vault.ErrPasscode.Error()) {
				m.note, m.bad = prompt.Sentence(prompt.ErrWrongPassword), true
				return
			}
			m.then, m.page = nil, pageList
			if err != nil {
				m.fail(err)
			}
		}, func() { m.pass, m.then, m.page, m.note = "", nil, pageList, "" })
	case pageList:
		m.pressList(k)
	case pageForm:
		m.pressForm(k)
	case pageDelete:
		e, ok := m.selected()
		m.page, m.note = pageList, ""
		if ok && strings.EqualFold(k.text, "y") {
			m.guarded(e, func(pass string) error {
				if err := m.ask(broker.Request{Op: "remove", Name: e.Name, Token: m.token, Pass: pass}, nil); err != nil {
					return err
				}
				m.say("Deleted %s. It still works until you cancel it where it was made.", e.Name)
				return m.refresh()
			})
		}
	case pageHelp:
		m.page = pageList
	}
}

func (m *manager) typePassword(k key, enter, esc func()) {
	switch k.name {
	case "text", "paste":
		m.pass += strings.TrimRight(k.text, "\r\n")
		m.note = ""
	case "back":
		m.pass = chop(m.pass)
	case "clear":
		m.pass = ""
	case "enter":
		if m.pass != "" {
			enter()
		}
	case "esc":
		esc()
	}
}

func chop(s string) string {
	if r := []rune(s); len(r) > 0 {
		return string(r[:len(r)-1])
	}
	return ""
}

// guarded runs do now, or after the break-glass password if this key needs it.
func (m *manager) guarded(e vault.Entry, do func(pass string) error) {
	if e.Drawer == vault.Breakglass {
		m.page, m.then, m.pass, m.note = pageGuarded, do, "", ""
		return
	}
	if err := do(""); err != nil {
		m.fail(err)
	}
}

func (m *manager) pressList(k key) {
	hide := func() { m.shown, m.value = "", "" }
	switch k.name {
	case "up", "down":
		hide()
		m.note = ""
		if n := len(m.visible()); n > 0 {
			step := 1
			if k.name == "up" {
				step = n - 1
			}
			m.at = (m.at + step) % n
		}
		return
	case "enter":
		if e, ok := m.selected(); ok {
			m.searching = false
			m.guarded(e, func(pass string) error {
				if err := m.ask(broker.Request{Op: "copy", Name: e.Name, Token: m.token, Pass: pass}, nil); err != nil {
					return err
				}
				m.note, m.lentName, m.lentTill = "", e.Name, m.now().Add(30*time.Second)
				return nil
			})
		}
		return
	case "paste":
		if m.searching {
			m.search += strings.TrimSpace(strings.ReplaceAll(k.text, "\n", " "))
			m.at = 0
			return
		}
		m.openForm("")
		m.fields[secretField].value = strings.TrimSpace(k.text)
		m.pasted(k.text)
		return
	case "esc":
		hide()
		m.searching, m.search, m.note, m.at = false, "", "", 0
		return
	case "back":
		if m.searching {
			m.search, m.at = chop(m.search), 0
		}
		return
	case "clear":
		m.search, m.at = "", 0
		return
	case "text":
	default:
		return
	}
	if m.searching {
		m.search, m.at = m.search+k.text, 0
		return
	}
	m.note = ""
	switch k.text {
	case "/":
		m.searching = true
	case "n", "a":
		m.openForm("")
	case "r":
		if e, ok := m.selected(); ok {
			m.openForm(e.Name)
		}
	case "s":
		if e, ok := m.selected(); ok && e.File != "" {
			m.guarded(e, func(pass string) error {
				if err := m.ask(broker.Request{Op: "show", Name: e.Name, Token: m.token, Pass: pass}, &e.Value); err != nil {
					return err
				}
				if err := writeCopy(e); err != nil {
					return err
				}
				m.say("Saved %s in this folder. Delete it when you’re done.", e.File)
				return nil
			})
		}
	case "d":
		if _, ok := m.selected(); ok {
			m.page = pageDelete
		}
	case "v", " ":
		e, ok := m.selected()
		if !ok {
			return
		}
		if m.shown == e.Name {
			hide()
			return
		}
		if e.Binary {
			m.say("That file isn’t text. Press s to save a copy of it.")
			return
		}
		m.guarded(e, func(pass string) error {
			var v string
			if err := m.ask(broker.Request{Op: "show", Name: e.Name, Token: m.token, Pass: pass}, &v); err != nil {
				return err
			}
			m.shown, m.value = e.Name, v
			return nil
		})
	case "l":
		if err := m.ask(broker.Request{Op: "lock"}, nil); err != nil {
			m.fail(err)
			return
		}
		m.lock()
		m.say("Locked.")
	case "?":
		m.page = pageHelp
	case "q":
		m.done = true
	}
}

// secretField is where the secret goes in the form for something new.
const secretField = 2

const secretLabel = "Password or key"

func (m *manager) openForm(replace string) {
	m.shown, m.value, m.note = "", "", ""
	m.page, m.replace, m.on, m.file = pageForm, replace, 0, nil
	what := field{label: secretLabel, hint: "paste it, or press Ctrl-G to make one", hidden: true}
	if e, ok := m.selected(); ok && replace != "" && e.File != "" {
		what = field{label: "New file", hint: "drag it in here", hidden: true}
	}
	if replace != "" {
		m.fields = []field{what}
		return
	}
	m.fields = []field{{label: "Name", hint: "like github or netflix"}, {label: "Username", hint: "optional"}, what,
		{label: "Keep in", value: vault.Daily, choice: true}}
}

// pasted looks at what was just put in the secret field. A file dragged into the
// terminal arrives as its path.
func (m *manager) pasted(text string) {
	path, ok := droppedFile(text)
	if !ok {
		m.recognise()
		return
	}
	e, err := loadFile(path)
	if err != nil {
		m.fail(err)
		return
	}
	at := &m.fields[m.on]
	if m.replace == "" {
		at = &m.fields[secretField]
	}
	if e.File == "" { // just a key, in a file
		at.value = e.Value
		m.recognise()
		return
	}
	m.file = &e
	if m.replace != "" {
		at.label, at.value, at.hidden = "New file", e.File, false
		return
	}
	name := m.fields[0]
	if name.value == "" {
		name.value = m.free(fileName(path))
	}
	m.fields, m.on = []field{name, m.fields[len(m.fields)-1]}, 0
}

// recognise fills in the name when the key's format gives it away.
func (m *manager) recognise() {
	if m.replace != "" || m.file != nil || m.fields[0].value != "" {
		return
	}
	if id := catalog.Detect(strings.TrimSpace(m.fields[secretField].value)); id != "" {
		m.fields[0].value = m.free(id)
		s, _ := catalog.Get(id)
		m.say("That looks like a key for %s.", s.Title)
	}
}

func (m *manager) free(name string) string {
	taken := map[string]bool{}
	for _, e := range m.entries {
		taken[e.Name] = true
	}
	out := name
	for n := 2; taken[out]; n++ {
		out = fmt.Sprintf("%s-%d", name, n)
	}
	return out
}

func (m *manager) pressForm(k key) {
	f := &m.fields[m.on]
	last := len(m.fields) - 1
	switch k.name {
	case "esc":
		m.page, m.fields, m.file, m.note = pageList, nil, nil, ""
	case "up":
		m.on = max(0, m.on-1)
	case "down", "tab":
		m.on = (m.on + 1) % len(m.fields)
	case "left", "right":
		if f.choice {
			f.toggle()
		}
	case "enter":
		if m.on < last {
			m.on++
			return
		}
		m.save()
	case "back":
		if !f.choice {
			f.value = chop(f.value)
		}
	case "clear":
		if !f.choice {
			f.value = ""
		}
	case "generate":
		for i := range m.fields {
			if m.fields[i].label == secretLabel {
				m.fields[i].value, m.on = generate(), i
				m.say("Made a strong one. Save it, then press Enter on it to copy.")
			}
		}
	case "text", "paste":
		switch {
		case f.choice:
			if k.text == " " {
				f.toggle()
			}
		case f.hidden:
			f.value += k.text
			if k.name == "paste" {
				f.value = strings.TrimSpace(f.value)
				m.pasted(k.text)
			}
		default:
			f.value += strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(k.text, "\n", " "))+keepSpace(k.text), "\r", "")
		}
	}
}

func keepSpace(s string) string {
	if s == " " {
		return " "
	}
	return ""
}

func (f *field) toggle() {
	if f.value == vault.Daily {
		f.value = vault.Breakglass
	} else {
		f.value = vault.Daily
	}
}

func (m *manager) save() {
	stop := func(at int, msg string) { m.on, m.note, m.bad = at, msg, true }
	if m.replace != "" {
		v := strings.TrimSpace(m.fields[0].value)
		if v == "" {
			stop(0, "Paste the new one first.")
			return
		}
		e := vault.Entry{Value: v}
		if m.file != nil {
			e = *m.file
		}
		if err := m.ask(broker.Request{Op: "rotate", Name: m.replace, Token: m.token, Entry: &e}, nil); err != nil {
			m.fail(err)
			return
		}
		m.page, m.fields = pageList, nil
		m.say("Replaced %s. Now cancel the old one where it was made.", m.replace)
		return
	}
	name, drawer := slug(m.fields[0].value), m.fields[len(m.fields)-1].value
	var user, secret string
	if m.file == nil {
		user, secret = strings.TrimSpace(m.fields[1].value), strings.TrimSpace(m.fields[secretField].value)
	}
	if name == "" {
		stop(0, "Give it a name.")
		return
	}
	if m.file == nil && secret == "" {
		stop(secretField, "Paste the password or key, or press Ctrl-G to make one.")
		return
	}
	for _, e := range m.entries {
		if e.Name == name {
			stop(0, "You already have one called "+name+". Pick another name, or use Replace.")
			return
		}
	}
	e := entryFor(name, user, secret, drawer)
	if m.file != nil {
		e = *m.file
		e.Service, e.Name, e.Drawer, e.Ask = catalog.SavedFile, name, drawer, "writes"
	}
	if err := m.ask(broker.Request{Op: "add", Token: m.token, Entry: &e}, nil); err != nil {
		m.fail(err)
		return
	}
	m.page, m.fields, m.search, m.searching = pageList, nil, "", false
	m.say("Saved %s.", name)
	if m.file != nil {
		m.say("Saved %s. The original file is still where it was.", name)
	}
	m.file = nil
	if err := m.refresh(); err != nil {
		m.fail(err)
		return
	}
	for i, x := range m.entries {
		if x.Name == name {
			m.at = i
		}
	}
}

// entryFor gives keys their service's rules, so agents can use them, and leaves
// plain logins as something only a person can copy.
func entryFor(name, user, secret, drawer string) vault.Entry {
	login := vault.Entry{Service: name, Name: name, Ask: "writes", Account: user, Value: secret, Drawer: drawer}
	id := catalog.Detect(secret)
	if s, known := catalog.Get(name); id == "" && known {
		if user != "" || drawer == vault.Breakglass {
			login.RotateURL = s.RotateURL
			return login
		}
		id = name
	}
	if id == "" {
		return login
	}
	s, _ := catalog.Get(id)
	e := s.Entry()
	e.Name, e.Account, e.Value, e.Drawer = name, user, secret, drawer
	return e
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-._")
	return out[:min(len(out), 64)]
}

// generate makes a 24-character password that most sites accept.
func generate() string {
	const lower, upper, digits, marks = "abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "-_.!@#%"
	pick := func(set string) byte {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			panic(err)
		}
		return set[n.Int64()]
	}
	for {
		b := make([]byte, 24)
		for i := range b {
			b[i] = pick(lower + upper + digits + marks)
		}
		if s := string(b); strings.ContainsAny(s, lower) && strings.ContainsAny(s, upper) && strings.ContainsAny(s, digits) && strings.ContainsAny(s, marks) {
			return s
		}
	}
}

// --- drawing ---

const (
	teal  = "\x1b[38;5;79m"
	amber = "\x1b[38;5;215m"
	dim   = "\x1b[38;5;245m"
	bold  = "\x1b[1m"
	reset = "\x1b[0m"
)

func pad(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		if n < 1 {
			return ""
		}
		return string(r[:n-1]) + "…"
	}
	return s + strings.Repeat(" ", n-len(r))
}

func dots(s string) string { return strings.Repeat("•", min(len([]rune(s)), 32)) }

// view draws the whole screen, one string per line, never taller than height.
func (m *manager) view(width, height int) []string {
	w := max(40, min(width, 92)) - 4
	var body []string
	add := func(s string) { body = append(body, "  "+s) }
	right := ""
	if m.token != "" {
		right = fmt.Sprintf("%d saved", len(m.entries))
	}
	add(teal + bold + "◆ Fob" + reset + dim + strings.Repeat(" ", max(1, w-5-len(right))) + right + reset)
	add("")

	foot := ""
	switch m.page {
	case pagePlug:
		add("Plug in your Fob to begin.")
		foot = "Esc quit"
	case pageLogin, pageGuarded:
		if m.page == pageLogin {
			hello := "Welcome back"
			if m.owner != "" {
				hello += ", " + m.owner
			}
			add(bold + hello + reset)
		} else {
			add(bold + "This one is in your break-glass drawer" + reset)
			add(dim + "Type your break-glass password to use it once." + reset)
		}
		add("")
		add("Password  " + teal + dots(m.pass) + "▏" + reset)
		foot = "Enter continue   Esc " + map[bool]string{true: "quit", false: "go back"}[m.page == pageLogin]
	case pageForm:
		title := "New"
		if m.replace != "" {
			title = "Replace " + m.replace
		} else if m.file != nil {
			title = "New file"
		}
		add(bold + title + reset)
		add("")
		for i, f := range m.fields {
			mark, tone, caret := "  ", dim, ""
			if i == m.on {
				mark, tone, caret = teal+"› "+reset, teal, teal+"▏"+reset
			}
			v := f.value
			switch {
			case f.choice:
				v, caret = "Everyday", ""
				if f.value == vault.Breakglass {
					v = "Break-glass (needs its own password every time)"
				}
				if i == m.on {
					v = "‹ " + v + " ›"
				}
			case f.hidden && v != "":
				v = dots(v) + dim + fmt.Sprintf("  %d characters", len([]rune(f.value))) + reset
			case v == "":
				v = dim + f.hint + reset
				if i == m.on {
					v, caret = caret+v, ""
				}
			default:
				v = pad(v, min(len([]rune(v)), w-22))
			}
			add(mark + tone + pad(f.label, 17) + reset + v + caret)
		}
		foot = "↑↓ move   Enter next   Ctrl-G generate   Esc cancel"
		if m.file != nil {
			foot = "↑↓ move   Enter next   Esc cancel"
		}
		if m.on == len(m.fields)-1 {
			foot = "↑↓ move   Enter save   Esc cancel"
			if m.fields[m.on].choice {
				foot = "←→ change   " + foot
			}
		}
	case pageHelp:
		for _, l := range [][2]string{{"↑ ↓", "move"}, {"Enter", "copy; the clipboard clears after 30 seconds"}, {"paste", "add what you pasted, or a file you drag in"}, {"n", "new"},
			{"v", "view or hide"}, {"s", "save a copy of a file into this folder"}, {"r", "replace with a new one"}, {"d", "delete"}, {"/", "search"}, {"l", "lock now"}, {"q", "quit; your Fob stays unlocked for agents"}} {
			add(teal + pad(l[0], 8) + reset + l[1])
		}
		foot = "Any key goes back"
	default:
		list := m.visible()
		if m.searching || m.search != "" {
			caret := ""
			if m.searching {
				caret = teal + "▏" + reset
			}
			add(teal + "/ " + reset + m.search + caret)
			add("")
		}
		switch {
		case len(m.entries) == 0:
			add("Nothing here yet.")
			add(dim + "Paste a key or password, or drag in a file, to add your first one." + reset)
		case len(list) == 0:
			add(dim + "Nothing matches." + reset)
		}
		room := max(1, height-len(body)-5)
		if m.shown != "" {
			room = max(1, room-min(8, strings.Count(m.value, "\n")+1))
		}
		from := max(0, min(m.at-room/2, len(list)-room))
		name := min(30, w/2)
		for i := from; i < len(list) && i < from+room; i++ {
			e := list[i]
			where := "login"
			if e.File != "" {
				where = "file"
			} else if len(e.Hosts) > 0 {
				where = places(e)
			} else if e.Env != "" {
				where = "for programs"
			}
			if e.Drawer == vault.Breakglass {
				where = "break-glass"
			}
			side := max(0, (w-2-name)/2)
			row := pad(e.Name, name) + dim + pad(prompt.Clean(e.Account, 60), side) + pad(where, max(0, w-2-name-side)) + reset
			if i == m.at {
				row = teal + "› " + bold + row
			} else {
				row = "  " + row
			}
			add(row)
			if m.shown == e.Name {
				for n, l := range strings.Split(m.value, "\n") {
					if n == 8 {
						break
					}
					add("    " + amber + pad(prompt.Clean(l, 4096), min(len([]rune(l)), w-6)) + reset)
				}
			}
		}
		if m.warned > 0 {
			add(amber + fmt.Sprintf("%d damaged files on the drive were skipped.", m.warned) + reset)
		}
		foot = "Enter copy   paste/n add   v view   r replace   d delete   / find   ? help"
		if e, ok := m.selected(); ok && e.File != "" {
			foot = "Enter copy   s save a copy   v view   r replace   d delete   / find   ? help"
			if e.Binary {
				foot = "s save a copy   paste/n add   r replace   d delete   / find   ? help"
			}
		}
		if m.searching {
			foot = "type to search   Enter copy   Esc clear"
		}
		if m.page == pageDelete {
			e, _ := m.selected()
			foot = ""
			m.note, m.bad = "Delete "+e.Name+" from your Fob for good?  y yes   any other key no", true
		}
	}

	note := ""
	switch {
	case m.note != "" && m.bad:
		note = amber + pad(m.note, min(len([]rune(m.note)), w)) + reset
	case m.note != "":
		note = teal + pad(m.note, min(len([]rune(m.note)), w)) + reset
	case m.now().Before(m.lentTill) && m.page == pageList:
		note = teal + fmt.Sprintf("Copied %s. Clears in %ds.", m.lentName, int(m.lentTill.Sub(m.now()).Seconds())+1) + reset
	}
	add("")
	add(note)
	add("")
	if r := []rune(foot); len(r) > w {
		foot = string(r[:w])
	}
	add(dim + foot + reset)
	if len(body) > height {
		body = body[:height]
	}
	return body
}
