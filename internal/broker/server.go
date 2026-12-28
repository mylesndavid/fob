package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"fob/internal/catalog"
	"fob/internal/prompt"
	"fob/internal/vault"
)

// The time limits apply only when confirming is on. Otherwise the vault stays open
// until the drive is pulled or the computer sleeps.
const (
	IdleLimit   = 30 * time.Minute
	MaxSession  = 8 * time.Hour
	GrantWindow = 15 * time.Minute
	windowLabel = "Allow 15 min"
	poll        = 500 * time.Millisecond
)

var errDenied = errors.New("denied by the person at the computer")
var errLocked = errors.New("the vault is locked")

type Server struct {
	Root   string
	Prompt prompt.Prompter
	Clip   prompt.Clip
	Client *http.Client
	Exit   func() // called once, after locking
	Files  string // folder for files while a program uses them; see files.go

	ctx    context.Context
	cancel context.CancelFunc
	ln     net.Listener
	work   sync.WaitGroup
	once   sync.Once

	asking sync.Mutex // one question on screen at a time

	mu      sync.Mutex
	v       *vault.Vault
	started time.Time
	opened  time.Time
	used    time.Time
	busy    int
	grants  map[string]time.Time
	confirm bool
	opening chan struct{} // closed once the vault is open

	sessions map[string]time.Time
	told     map[string]time.Time // when each kind of use last happened
	notices  []notice
	telling  bool
	lent     string // on the clipboard now
	unlend   *time.Timer
}

func NewServer(root string, p prompt.Prompter) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		Root: root, Prompt: p, Clip: prompt.Clipboard(), Client: DefaultClient(), Exit: func() { os.Exit(0) },
		ctx: ctx, cancel: cancel, started: time.Now(), grants: map[string]time.Time{},
		opening: make(chan struct{}), sessions: map[string]time.Time{}, told: map[string]time.Time{},
	}
}

// Serve accepts connections until the vault locks.
func (s *Server) Serve(ln net.Listener) {
	s.ln = ln
	os.RemoveAll(s.Files)
	go s.watch()
	for {
		c, err := ln.Accept()
		if err != nil {
			<-s.ctx.Done()
			return
		}
		go s.handle(c)
	}
}

// watch locks the vault when the drive goes, the computer sleeps, or time is up.
func (s *Server) watch() {
	id, err := vault.ReadID(s.Root)
	if err != nil {
		s.Lock("drive not readable")
		return
	}
	last := time.Now().Round(0) // wall clock: it keeps counting during sleep
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(poll):
		}
		now := time.Now().Round(0)
		slept := now.Sub(last) > 30*time.Second
		last = now

		s.mu.Lock()
		open, busy, limits := s.v != nil, s.busy > 0, s.confirm
		started, opened, used := s.started.Round(0), s.opened.Round(0), s.used.Round(0)
		s.mu.Unlock()

		switch {
		case !present(s.Root, id):
			s.Lock("drive removed")
		case slept:
			s.Lock("computer slept")
		case !open && now.Sub(started) > 5*time.Minute:
			s.Lock("never unlocked")
		case open && limits && now.Sub(opened) > MaxSession:
			s.Lock("session limit")
		case open && limits && !busy && now.Sub(used) > IdleLimit:
			s.Lock("idle")
		}
	}
}

// present reports whether the same vault is still at root. A yanked drive can
// leave a read hanging, so no answer counts as gone.
func present(root, id string) bool {
	ok := make(chan bool, 1)
	go func() {
		got, err := vault.ReadID(root)
		ok <- err == nil && got == id
	}()
	select {
	case r := <-ok:
		return r
	case <-time.After(3 * time.Second):
		return false
	}
}

// Lock stops all work, forgets the key and ends the process.
func (s *Server) Lock(reason string) {
	s.once.Do(func() {
		s.cancel()
		s.takeBack()
		s.mu.Lock()
		v := s.v
		s.v = nil
		s.mu.Unlock()
		if s.ln != nil {
			s.ln.Close()
		}
		done := make(chan struct{})
		go func() {
			s.work.Wait()
			if v != nil && present(s.Root, v.ID) {
				v.Record(vault.Event{Action: "lock", Detail: reason, Result: "ok"})
			}
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
		}
		os.RemoveAll(s.Files)
		s.Exit()
	})
}

func (s *Server) vault() (*vault.Vault, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v == nil {
		return nil, errLocked
	}
	s.used = time.Now()
	return s.v, nil
}

type conn struct {
	s   *Server
	ctx context.Context
	req Request
	in  chan Frame

	clip   string // clipboard text used by this request
	person bool   // came from the password manager screen, after a password

	mu  sync.Mutex
	enc *json.Encoder
}

func (c *conn) send(f Frame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enc.Encode(f)
}

func (c *conn) result(x any) error {
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	return c.send(Frame{T: "result", JSON: b})
}

type frameWriter struct {
	c *conn
	t string
}

func (w frameWriter) Write(p []byte) (int, error) {
	return len(p), w.c.send(Frame{T: w.t, Data: p})
}

func (s *Server) handle(nc net.Conn) {
	defer nc.Close()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	dec := json.NewDecoder(nc)
	c := &conn{s: s, ctx: ctx, in: make(chan Frame), enc: json.NewEncoder(nc)}
	if err := dec.Decode(&c.req); err != nil {
		return
	}
	// If the caller goes away, so does whatever it asked for.
	go func() {
		defer cancel()
		defer close(c.in)
		for {
			var f Frame
			if dec.Decode(&f) != nil {
				return
			}
			select {
			case c.in <- f:
			case <-ctx.Done():
				return
			}
		}
	}()

	s.mu.Lock()
	s.busy++
	s.mu.Unlock()
	s.work.Add(1)
	code, err := c.dispatch()
	s.work.Done()
	s.mu.Lock()
	s.busy--
	s.mu.Unlock()

	if err != nil {
		if s.ctx.Err() != nil {
			err = errLocked
		}
		c.send(Frame{T: "fail", Msg: err.Error(), Code: codeFor(err)})
	} else {
		c.send(Frame{T: "exit", Code: code})
	}
	if c.req.Op == "lock" && err == nil {
		go s.Lock("requested")
	}
}

func codeFor(err error) int {
	switch {
	case errors.Is(err, errDenied), errors.Is(err, prompt.ErrCancelled), errors.Is(err, prompt.ErrTimeout), errors.Is(err, prompt.ErrNoScreen):
		return CodeDenied
	case errors.Is(err, errLocked):
		return CodeLocked
	}
	return CodeError
}

func (c *conn) dispatch() (int, error) {
	switch c.req.Op {
	case "status":
		return 0, c.status()
	case "unlock":
		return 0, c.unlock()
	case "session":
		return 0, c.session()
	case "lock":
		return 0, nil
	}
	c.person = c.checkSession()
	if c.req.Token != "" && !c.person {
		return 0, errSession
	}
	v, err := c.s.vault()
	if err != nil {
		return 0, err
	}
	switch c.req.Op {
	case "list":
		l, w, err := v.List()
		if err != nil {
			return 0, err
		}
		cfg, err := v.Config()
		if err != nil {
			return 0, err
		}
		c.result(cfg)
		for i := range l {
			l[i] = catalog.Fill(l[i])
		}
		return 0, c.result(Listing{Entries: l, Warnings: w})
	case "add":
		return 0, c.add(v)
	case "save":
		return 0, c.save(v)
	case "rotate":
		return 0, c.rotate(v)
	case "remove":
		return 0, c.remove(v)
	case "reveal":
		return 0, c.reveal(v)
	case "copy":
		return 0, c.copy(v)
	case "show":
		return 0, c.show(v)
	case "http":
		return c.http(v)
	case "run":
		return c.run(v)
	case "log":
		h, err := v.History()
		if err != nil {
			return 0, err
		}
		return 0, c.result(h)
	case "password":
		return 0, c.password(v)
	case "clone":
		return 0, c.clone(v)
	case "move":
		return 0, c.move(v)
	case "confirm":
		return 0, c.setConfirm(v)
	}
	return 0, fmt.Errorf("unknown request %q", c.req.Op)
}

func (c *conn) status() error {
	s := c.s
	s.mu.Lock()
	v, used, opened, confirm := s.v, s.used, s.opened, s.confirm
	s.mu.Unlock()
	st := Status{Unlocked: v != nil, Root: s.Root}
	if v != nil {
		l, w, err := v.List()
		if err != nil {
			return err
		}
		st.Keys, st.Warnings = len(l), w
		st.Confirm = confirm
		if !confirm {
			return c.result(st)
		}
		st.LocksAfter = max(0, time.Until(used.Add(IdleLimit))).Round(time.Minute).String()
		st.LocksAt = opened.Add(MaxSession).Format(time.RFC3339)
	}
	return c.result(st)
}

var noCancel = context.Background()

// wrong turns a failed password check into something kind to read.
func wrong(check func(string) error) func(string) error {
	return func(p string) error {
		err := check(p)
		if errors.Is(err, vault.ErrPasscode) {
			return prompt.ErrWrongPassword
		}
		return err
	}
}

func (c *conn) unlock() error {
	s := c.s
	if _, err := s.vault(); err == nil {
		return nil
	}
	if c.req.Pass != "" {
		_, err := c.openWith(c.req.Pass)
		return err
	}
	s.asking.Lock()
	defer s.asking.Unlock()
	// If the password is typed somewhere else first, this window goes away.
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	go func() {
		select {
		case <-s.opening:
			cancel()
		case <-ctx.Done():
		}
	}()
	text := "Something on this Mac wants to use your Fob."
	if c.req.Why == "plugged in" {
		text = "You just plugged in your Fob."
	} else if c.req.Why != "" {
		text = "A command on this Mac wants to use your Fob:\n" + prompt.Clean(c.req.Why, 80)
	}
	_, err := s.Prompt.Hidden(ctx, prompt.Ask{Kind: prompt.Password, Title: "Welcome back{name}", Text: text, Button: "Unlock",
		Check: wrong(func(p string) error { _, err := c.openWith(p); return err })})
	if _, open := s.vault(); open == nil {
		return nil
	}
	return err
}

func (c *conn) openWith(pass string) (*vault.Vault, error) {
	s := c.s
	v, err := vault.Open(s.Root, pass)
	if err != nil {
		return nil, err
	}
	cfg, err := v.Config()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return nil, errLocked
	}
	if s.v != nil {
		v = s.v
		s.mu.Unlock()
		return v, nil
	}
	s.confirm = cfg.Confirm
	s.v, s.opened, s.used = v, time.Now(), time.Now()
	close(s.opening)
	s.mu.Unlock()
	return v, v.Record(vault.Event{Action: "unlock", Result: "ok"})
}

// approve asks the human. A non-empty grant lets them allow repeats of the same
// thing for a short while; covers explains in plain words what that includes.
func (c *conn) approve(text, grant, covers string) error {
	if c.person {
		return c.ctx.Err()
	}
	s := c.s
	s.asking.Lock()
	defer s.asking.Unlock()
	if err := c.ctx.Err(); err != nil {
		return err
	}
	if grant != "" {
		s.mu.Lock()
		until, ok := s.grants[grant]
		s.mu.Unlock()
		if ok && time.Now().Round(0).Before(until) {
			return nil
		}
		text += "\n\n“" + windowLabel + "” also covers " + covers + "."
	}
	label := ""
	if grant != "" {
		label = windowLabel
	}
	d, err := s.Prompt.Approve(c.ctx, "Allow this?", text, label)
	switch {
	case err != nil:
		return err
	case d == prompt.Once:
		return nil
	case d == prompt.Window && grant != "":
		s.mu.Lock()
		s.grants[grant] = time.Now().Round(0).Add(GrantWindow)
		s.mu.Unlock()
		return nil
	}
	return errDenied
}

func (s *Server) confirming() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.confirm
}

// check asks the human only if they chose to confirm changes.
func (c *conn) check(text string) error {
	if !c.s.confirming() {
		return c.ctx.Err()
	}
	return c.approve(text, "", "")
}

func (c *conn) setConfirm(v *vault.Vault) (err error) {
	defer func() { c.record(v, "confirm", "", fmt.Sprint(c.req.On), err) }()
	// Turning this off always asks, or an agent could simply switch it off.
	if !c.req.On && c.s.confirming() {
		if err := c.approve("Stop asking before each change?\n\nAgents will be able to use every everyday key freely while the drive is plugged in.", "", ""); err != nil {
			return err
		}
	}
	if err := v.SetConfirm(c.req.On); err != nil {
		return err
	}
	c.s.mu.Lock()
	c.s.confirm = c.req.On
	clear(c.s.grants)
	c.s.mu.Unlock()
	return nil
}

// move switches a key between drawers. Taking one out of break-glass needs that
// password, once.
func (c *conn) move(v *vault.Vault) (err error) {
	e, err := v.Find(c.req.Name)
	if err != nil {
		return err
	}
	to := c.req.Drawer
	if to != vault.Daily && to != vault.Breakglass {
		return errors.New("drawer must be daily or breakglass")
	}
	if e.Drawer == to {
		return fmt.Errorf("%q is already there", e.Name)
	}
	defer func() { c.record(v, "move", e.Name, to, err) }()
	full, err := c.open(v, e, "Move “"+e.Name+"” to your everyday keys? After this, it works whenever the drive is unlocked, without this password.")
	if err != nil {
		return err
	}
	full.Ask = "writes"
	if to == vault.Breakglass {
		full.Ask = "always"
	}
	return v.Move(full, to)
}

func (c *conn) hidden(q prompt.Ask) (string, error) {
	c.s.asking.Lock()
	defer c.s.asking.Unlock()
	return c.s.Prompt.Hidden(c.ctx, q)
}

func (c *conn) why() string {
	if c.req.Why == "" {
		return "Reason: none given"
	}
	return "Reason given: " + prompt.Clean(c.req.Why, 200)
}

// open returns the full entry, asking for the break-glass password if needed.
func (c *conn) open(v *vault.Vault, e vault.Entry, what string) (vault.Entry, error) {
	if e.Drawer != vault.Breakglass {
		return v.Reveal(e, "")
	}
	if c.person {
		return v.Reveal(e, c.req.Pass)
	}
	var full vault.Entry
	var failed error // not about the password, so asking again will not help
	_, err := c.hidden(prompt.Ask{Kind: prompt.Password, Title: "Break-glass key", Text: what + "\n\nYour break-glass password allows this once.", Button: "Allow once",
		Check: wrong(func(p string) error {
			full, failed = v.Reveal(e, p)
			if errors.Is(failed, vault.ErrPasscode) {
				return failed
			}
			return nil
		})})
	if err = errors.Join(err, failed); err == nil {
		err = c.ctx.Err()
	}
	if err != nil {
		return vault.Entry{}, err
	}
	return full, nil
}

func (c *conn) record(v *vault.Vault, action, key, detail string, err error) {
	r := "ok"
	if err != nil {
		r = "failed"
		if codeFor(err) == CodeDenied {
			r = "denied"
		}
	}
	c.recordResult(v, action, key, detail, r)
}

func (c *conn) recordResult(v *vault.Vault, action, key, detail, result string) {
	if e := v.Record(vault.Event{Action: action, Key: key, Detail: detail, Result: result}); e != nil && c.ctx.Err() == nil {
		c.send(Frame{T: "err", Data: []byte("fob: could not write the activity log: " + e.Error() + "\n")})
	}
}

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	envRE    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	headerRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	hostRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)
)

func validate(e *vault.Entry) error {
	if !nameRE.MatchString(e.Name) || !nameRE.MatchString(e.Service) {
		return errors.New("names use lowercase letters, digits, dots and dashes")
	}
	if e.Drawer != vault.Daily && e.Drawer != vault.Breakglass {
		return errors.New("drawer must be daily or breakglass")
	}
	for i, h := range e.Hosts {
		if h == catalog.Anywhere && len(e.Hosts) == 1 {
			break
		}
		h = strings.ToLower(strings.TrimSpace(h))
		if !hostRE.MatchString(h) || strings.Contains(h, "..") {
			return fmt.Errorf("%q is not an exact host name (wildcards and paths are not allowed)", h)
		}
		e.Hosts[i] = h
	}
	switch e.Auth.Type {
	case "bearer", "basic", "":
	case "header", "query":
		if !headerRE.MatchString(strings.ReplaceAll(e.Auth.Name, "_", "-")) {
			return errors.New("this auth type needs a valid name, such as header:X-Api-Key")
		}
	default:
		return fmt.Errorf("unknown auth type %q", e.Auth.Type)
	}
	if e.Env != "" && !envRE.MatchString(e.Env) {
		return fmt.Errorf("%q is not a valid environment variable name", e.Env)
	}
	if e.Ask != "writes" && e.Ask != "always" && e.Ask != "never" {
		return errors.New("ask must be writes, always or never")
	}
	if e.File != "" && (e.File != filepath.Base(e.File) || strings.Trim(e.File, ".") == "" || e.File != prompt.Clean(e.File, 255)) {
		return errors.New("that file name can’t be used")
	}
	if e.File != "" && len(e.Hosts) > 0 {
		return errors.New("a file is given to programs, not sent to websites, so leave out --host")
	}
	if e.File == "" && e.Binary {
		return errors.New("that isn’t text")
	}
	return nil
}

func rules(e vault.Entry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Name: %s   (%s drawer)\n", e.Name, e.Drawer)
	e = catalog.Fill(e)
	if e.File != "" {
		b.WriteString("A file, given to programs an agent runs with it.\n")
	} else if len(e.Hosts) == 1 && e.Hosts[0] == catalog.Anywhere {
		b.WriteString("Can be sent to any website an agent uses it with.\n")
	} else if len(e.Hosts) > 0 {
		fmt.Fprintf(&b, "Will only ever be sent to: %s\n", strings.Join(e.Hosts, ", "))
	} else {
		b.WriteString("Will not be sent to any website by Fob.\n")
	}
	if e.File == "" && e.Env != "" {
		fmt.Fprintf(&b, "Programs you approve can receive it as: %s\n", e.Env)
	}
	switch {
	case e.Drawer == vault.Breakglass:
		b.WriteString("Every use needs your break-glass password.")
	case e.Ask == "always":
		b.WriteString("Asks you before every request.")
	default:
		b.WriteString("Agents can use it while the drive is unlocked.")
	}
	return b.String()
}

func (c *conn) add(v *vault.Vault) (err error) {
	if c.req.Entry == nil {
		return errors.New("nothing to add")
	}
	e := *c.req.Entry
	e.ID = ""
	if err := validate(&e); err != nil {
		return err
	}
	if _, err := v.Find(e.Name); err == nil {
		if e.File != "" {
			return fmt.Errorf("%q already exists; use “fob rotate %s --file PATH” to replace it, or --name to save another", e.Name, e.Name)
		}
		return fmt.Errorf("%q already exists; use “fob rotate %s” to replace its value", e.Name, e.Name)
	}
	defer func() { c.record(v, "add", e.Name, strings.Join(e.Hosts, ","), err) }()
	if e.Value, err = c.value("Add a key", rules(e), e); err != nil {
		return err
	}
	saved, err := v.Put(e)
	if err != nil {
		return err
	}
	c.clearClipboard()
	return c.result(saved)
}

// save stores whatever key is on the clipboard with its service's standard
// rules. There is no window: the format proves which service the key belongs to,
// the caller cannot choose the rules, and nothing already saved is replaced.
func (c *conn) save(v *vault.Vault) (err error) {
	raw, err := c.s.Clip.Read(c.ctx)
	if err != nil {
		return err
	}
	key := strings.TrimSpace(raw)
	if key == "" {
		return errors.New("the clipboard has no text in it; copy the key first")
	}
	id := catalog.Detect(key)
	if id == "" {
		return errors.New("Fob does not recognise the key on your clipboard. Say what it is for, " +
			"such as “fob save cloudflare” or “fob save acme --host api.acme.com”")
	}
	s, _ := catalog.Get(id)
	e := s.Entry()
	e.Value = key
	list, _, err := v.List()
	if err != nil {
		return err
	}
	taken := map[string]bool{}
	for _, old := range list {
		taken[old.Name] = true
		if old.Drawer == vault.Daily && old.Service == id {
			if full, err := v.Reveal(old, ""); err == nil && strings.TrimSpace(full.Value) == key {
				c.clip = raw
				c.clearClipboard()
				return c.result(Saved{Name: old.Name, Service: s.Title, Already: true})
			}
		}
	}
	for n := 2; taken[e.Name]; n++ {
		e.Name = fmt.Sprintf("%s-%d", id, n)
	}
	defer func() { c.record(v, "save", e.Name, strings.Join(e.Hosts, ","), err) }()
	if _, err := v.Put(e); err != nil {
		return err
	}
	c.clip = raw
	c.clearClipboard()
	return c.result(Saved{Name: e.Name, Service: s.Title, Another: e.Name != id})
}

const maxSecret = 64 << 10

// describe helps the human check the clipboard holds what they think it does,
// without putting the secret on screen.
func describe(s string) string {
	n := len([]rune(s))
	if lines := strings.Count(s, "\n") + 1; lines > 1 {
		return fmt.Sprintf("%d lines, %d characters", lines, n)
	}
	if n >= 32 {
		return fmt.Sprintf("%d characters, starting with “%s”", n, prompt.Clean(string([]rune(s)[:5]), 5))
	}
	return fmt.Sprintf("%d characters", n)
}

func (c *conn) fromClipboard(heading, about string) (string, error) {
	raw, err := c.s.Clip.Read(c.ctx)
	if err != nil {
		return "", err
	}
	got := strings.TrimSpace(raw)
	if got == "" {
		return "", errors.New("the clipboard has no text in it; copy the key first")
	}
	if len(got) > maxSecret {
		return "", errors.New("the clipboard holds more than 64 KB")
	}
	// This exact text is what gets saved, even if the clipboard changes while
	// the window is open.
	c.clip = raw
	return got, c.check(heading + " from your clipboard\n\nCopied: " + describe(got) + "\n\n" + about +
		"\n\nYour clipboard is cleared once it is saved.")
}

func (c *conn) clearClipboard() {
	if c.clip == "" {
		return
	}
	if err := c.s.Clip.Clear(c.ctx, c.clip); err != nil {
		c.send(Frame{T: "err", Data: []byte("fob: saved, but the clipboard could not be cleared\n")})
	}
}

// value gets a secret from the caller, the clipboard, or the human.
func (c *conn) value(heading, about string, given vault.Entry) (string, error) {
	switch {
	case c.req.Clipboard:
		return c.fromClipboard(heading, about)
	case given.File != "" && given.Value != "":
		if b, err := given.Bytes(); err != nil || len(b) > vault.MaxFile {
			return "", errors.New("files can be up to 1 MB")
		}
		return given.Value, c.check(heading + " from the file " + given.File + "\n\n" + about)
	case given.Value != "":
		return strings.TrimSpace(given.Value), c.check(heading + " that was piped in\n\n" + about)
	}
	got, err := c.hidden(prompt.Ask{Kind: prompt.Secret, Title: heading, Text: about, Button: "Save"})
	return strings.TrimSpace(got), err
}

func (c *conn) rotate(v *vault.Vault) (err error) {
	e, err := v.Find(c.req.Name)
	if err != nil {
		return err
	}
	defer func() { c.record(v, "rotate", e.Name, "", err) }()
	given := vault.Entry{}
	if c.req.Entry != nil {
		given = *c.req.Entry
	}
	if e.File != "" {
		e.Binary = given.Binary
		if given.File != "" {
			e.File = given.File
		}
	} else if given.Binary {
		return fmt.Errorf("%q is not a file, so it can only be replaced with text", e.Name)
	} else {
		given.File = ""
	}
	if err := validate(&e); err != nil {
		return err
	}
	if e.Value, err = c.value("Replace a key", rules(e), given); err != nil {
		return err
	}
	if _, err = v.Put(e); err == nil {
		c.clearClipboard()
	}
	return err
}

func (c *conn) remove(v *vault.Vault) (err error) {
	e, err := v.Find(c.req.Name)
	if err != nil {
		return err
	}
	defer func() { c.record(v, "remove", e.Name, "", err) }()
	text := "Permanently delete this key from the drive?\n\n" + rules(e) + "\n\n" + c.why()
	if e.Drawer == vault.Breakglass {
		_, err = c.open(v, e, text)
	} else {
		err = c.approve(text, "", "")
	}
	if err != nil {
		return err
	}
	return v.Remove(e)
}

func (c *conn) reveal(v *vault.Vault) (err error) {
	e, err := v.Find(c.req.Name)
	if err != nil {
		return err
	}
	if e.Binary {
		return errNotText
	}
	defer func() { c.record(v, "reveal", e.Name, "", err) }()
	full, err := c.secret(v, e, "Your password shows “"+e.Name+"” on this screen. Agents that can see your screen could read it.")
	if err != nil {
		return err
	}
	c.s.asking.Lock()
	defer c.s.asking.Unlock()
	return c.s.Prompt.Show(c.ctx, e.Name, strings.TrimSpace(prompt.Clean(e.Note, 200)+" Closes after two minutes."), full.Value)
}

func (c *conn) password(v *vault.Vault) (err error) {
	d := c.req.Drawer
	if d != vault.Daily && d != vault.Breakglass {
		return errors.New("drawer must be daily or breakglass")
	}
	defer func() { c.record(v, "password", "", d, err) }()
	c.s.asking.Lock()
	defer c.s.asking.Unlock()
	old, err := c.s.Prompt.Hidden(c.ctx, prompt.Ask{Kind: prompt.Password, Title: "Change a password", Text: "First, your current " + drawerName(d) + " password.",
		Button: "Next", Check: wrong(func(p string) error { return v.CheckPasscode(d, p) })})
	if err != nil {
		return err
	}
	fresh, err := AskNew(c.ctx, c.s.Prompt, d, old)
	if err != nil {
		return err
	}
	return v.ChangePasscode(d, old, fresh)
}

func drawerName(d string) string {
	if d == vault.Breakglass {
		return "break-glass"
	}
	return "everyday"
}

// AskNew gets a new password from the human, twice, and checks its strength.
func AskNew(ctx context.Context, p prompt.Prompter, drawer, not string) (string, error) {
	q := prompt.Ask{Kind: prompt.New, Title: "Choose your password", Button: "Save", Suggest: vault.Suggest(5),
		Text: "You’ll type it once each time you plug in. Nobody can reset it, so keep it somewhere safe."}
	if drawer == vault.Breakglass {
		q.Title, q.Suggest = "Choose a break-glass password", vault.Suggest(6)
		q.Text = "This one guards owner logins and recovery codes. Write it on paper and keep it away from the drive. Nobody can reset it."
	}
	q.Check = func(p string) error {
		if p == not {
			return errors.New("that must be different from your other password")
		}
		return vault.CheckStrength(p)
	}
	return p.Hidden(ctx, q)
}

// clone copies the encrypted vault to a second drive.
func (c *conn) clone(v *vault.Vault) (err error) {
	dest := filepath.Clean(c.req.Path)
	if !filepath.IsAbs(dest) {
		return errors.New("the backup location must be a full path")
	}
	if st, err := os.Stat(dest); err != nil || !st.IsDir() {
		return fmt.Errorf("%s is not a folder", dest)
	}
	if rel, err := filepath.Rel(v.Root, dest); err != nil || !strings.HasPrefix(rel, "..") {
		return errors.New("choose a different drive for the backup")
	}
	if id, err := vault.ReadID(dest); err == nil && id != v.ID {
		return errors.New("that drive already holds a different vault")
	} else if err != nil {
		if _, err := os.Stat(filepath.Join(dest, "keys")); err == nil {
			return errors.New("that folder already has a “keys” folder in it")
		}
	}
	if err := c.check("Copy this vault, still encrypted, to:\n" + prompt.Clean(dest, 300) + "\n\nThe same passwords will open the copy."); err != nil {
		return err
	}
	defer func() { c.record(v, "clone", "", dest, err) }()
	if err := CopyTree(v.Root, dest); err != nil {
		return err
	}
	if err := v.MarkCloned(); err != nil {
		return err
	}
	return copyFile(filepath.Join(v.Root, "config.age"), filepath.Join(dest, "config.age"))
}

// CopyTree mirrors a vault and reads every file back to check it.
func CopyTree(src, dest string) error {
	var last string
	for _, item := range []string{"keys", "secrets", "breakglass", "log", "bin", "config.age", "SKILL.md", "START-HERE.txt", "fob", vault.Marker} {
		last = filepath.Join(src, item)
		st, err := os.Stat(last)
		if os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if !st.IsDir() {
			if err := copyFile(last, filepath.Join(dest, item)); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Join(dest, item), 0o700); err != nil {
			return err
		}
		files, err := os.ReadDir(last)
		if err != nil {
			return err
		}
		keep := map[string]bool{}
		for _, f := range files {
			if f.IsDir() || strings.HasPrefix(f.Name(), ".") {
				continue
			}
			keep[f.Name()] = true
			if err := copyFile(filepath.Join(last, f.Name()), filepath.Join(dest, item, f.Name())); err != nil {
				return err
			}
		}
		// Drop entries deleted since the last backup; keep old logs.
		if item == "secrets" || item == "breakglass" {
			old, _ := os.ReadDir(filepath.Join(dest, item))
			for _, f := range old {
				if !keep[f.Name()] && strings.HasSuffix(f.Name(), ".age") {
					os.Remove(filepath.Join(dest, item, f.Name()))
				}
			}
		}
	}
	return nil
}

func copyFile(src, dest string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(dest), ".tmp-"+filepath.Base(dest))
	defer os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		return err
	}
	if !bytes.Equal(b, got) {
		return fmt.Errorf("%s did not copy correctly", filepath.Base(dest))
	}
	return nil
}
