package main

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"fob/internal/broker"
	"fob/internal/vault"
)

var gh = "ghp_" + strings.Repeat("a1", 18)

type pretend struct {
	entries []vault.Entry
	log     []string
	added   vault.Entry
}

func (p *pretend) ask(r broker.Request, out any) error {
	p.log = append(p.log, r.Op+" "+r.Name)
	if r.Op == "session" {
		if r.Pass != "right" {
			return vault.ErrPasscode
		}
		*out.(*string) = "tok"
		return nil
	}
	if r.Token != "tok" && r.Op != "lock" {
		return errors.New("no session")
	}
	for _, e := range p.entries {
		if e.Name == r.Name && e.Drawer == vault.Breakglass && r.Pass != "glass" {
			return vault.ErrPasscode
		}
	}
	switch r.Op {
	case "list":
		out.(*broker.Listing).Entries = p.entries
	case "add":
		p.added = *r.Entry
		p.entries = append(p.entries, p.added)
	case "show":
		*out.(*string) = "the-value"
	case "remove":
		for i, e := range p.entries {
			if e.Name == r.Name {
				p.entries = append(p.entries[:i:i], p.entries[i+1:]...)
			}
		}
	}
	return nil
}

func start(entries ...vault.Entry) (*manager, *pretend) {
	p := &pretend{entries: entries}
	return &manager{ask: p.ask, now: time.Now, page: pageLogin, owner: "Sam"}, p
}

func (m *manager) typed(s string) {
	ks, _ := parseKeys([]byte(s))
	for _, k := range ks {
		m.press(k)
	}
}

var codes = regexp.MustCompile("\x1b\\[[0-9;]*m")

func (m *manager) screen() string {
	return codes.ReplaceAllString(strings.Join(m.view(80, 24), "\n"), "")
}

func paste(s string) string { return pasteStart + s + pasteEnd }

func TestManager(t *testing.T) {
	m, p := start(vault.Entry{Name: "github", Account: "work", Drawer: vault.Daily, Hosts: []string{"api.github.com"}},
		vault.Entry{Name: "netflix", Drawer: vault.Daily}, vault.Entry{Name: "bank", Drawer: vault.Breakglass})
	want := func(what string, parts ...string) {
		t.Helper()
		for _, x := range parts {
			if !strings.Contains(m.screen(), x) {
				t.Fatalf("%s: no %q on screen:\n%s", what, x, m.screen())
			}
		}
	}
	want("login", "Welcome back, Sam")
	m.typed("wrong\r")
	want("wrong password", "didn’t match")
	if strings.Contains(m.screen(), "github") || m.pass != "" {
		t.Fatal("something showed before the password")
	}
	m.typed("righ")
	if strings.Contains(m.screen(), "righ") {
		t.Fatal("the password is visible")
	}
	m.typed("t\r")
	want("list", "? help", "› github", "netflix", "break-glass", "3 saved")

	m.typed("\x1b[B\r")
	want("copy", "Copied netflix. Clears in 30s.")
	m.typed("v")
	want("view", "the-value")
	m.typed("v")
	if strings.Contains(m.screen(), "the-value") || m.value != "" {
		t.Fatal("still visible")
	}
	m.typed("\x1b[B\r")
	want("break-glass", "break-glass password")
	m.typed("right\r")
	want("everyday password is not enough", "didn’t match")
	m.typed("glass\r")
	want("break-glass copy", "Copied bank")

	// Paste anywhere, Enter through, saved with the right rules.
	m.typed(paste(gh+"\n") + "")
	want("paste", "looks like a key for GitHub", "github-2", "40 characters")
	if strings.Contains(m.screen(), "a1a1") {
		t.Fatal("the pasted key is visible")
	}
	m.typed("\r\r\r\r")
	want("saved", "Saved github-2.", "› github-2")
	if p.added.Value != gh || p.added.Hosts[0] != "api.github.com" || p.added.Service != "github" {
		t.Fatalf("%+v", p.added)
	}

	m.typed("nMy Bank Login\rsam@example.com\r\x07\r\r")
	want("login entry", "Saved my-bank-login.")
	if a := p.added; a.Account != "sam@example.com" || len(a.Value) != 24 || len(a.Hosts) != 0 || a.Env != "" {
		t.Fatalf("%+v", a)
	}

	m.typed("/net")
	want("search", "› netflix")
	if strings.Contains(m.screen(), "github") {
		t.Fatal("search did not narrow the list")
	}
	m.typed("\x1b")
	m.typed("/netflix\r\x1b")
	m.typed("/netf")
	m.searching = false
	m.typed("dn")
	if len(p.entries) != 5 {
		t.Fatal("deleted without a yes")
	}
	m.typed("dy")
	want("delete", "Deleted netflix")
	if len(p.entries) != 4 {
		t.Fatal("not deleted")
	}
	m.typed("l")
	if m.token != "" || m.entries != nil || m.page != pageLogin {
		t.Fatal("lock left something behind")
	}
	m.typed("\x03")
	if !m.done {
		t.Fatal("Ctrl-C should quit")
	}
}

func TestScreenFits(t *testing.T) {
	var many []vault.Entry
	for i := 0; i < 60; i++ {
		many = append(many, vault.Entry{Name: strings.Repeat("long", 12) + string(rune('a'+i%26)), Account: "sneaky\x1b[2Jname", Drawer: vault.Daily})
	}
	m, _ := start(many...)
	m.typed("right\r")
	for _, size := range [][2]int{{80, 24}, {40, 12}, {200, 60}, {50, 9}} {
		for _, keys := range []string{"", "\x1b[A", "v", "n", "\x1b", "?", " ", "/lo", "\x1b"} {
			m.typed(keys)
			lines := m.view(size[0], size[1])
			if len(lines) > size[1] {
				t.Errorf("%v after %q: %d lines", size, keys, len(lines))
			}
			for _, l := range lines {
				if strings.Contains(l, "\x1b[2J") {
					t.Fatal("a stored name can control the terminal")
				}
				if n := len([]rune(codes.ReplaceAllString(l, ""))); n > size[0] && size[0] >= 80 {
					t.Errorf("%v after %q: %d wide: %s", size, keys, n, l)
				}
			}
		}
	}
}

func TestParseKeys(t *testing.T) {
	names := func(b string) string {
		ks, rest := parseKeys([]byte(b))
		out := ""
		for _, k := range ks {
			out += k.name + "(" + k.text + ")"
		}
		return out + "|" + string(rest)
	}
	for in, want := range map[string]string{
		"a\r": "text(a)enter()|", "\x1b": "esc()|", "\x1b[A\x1bOB": "up()down()|", "\x1b[3~x": "text(x)|", "é": "text(é)|", "\xc3": "|\xc3",
		pasteStart + "a\r\nb" + pasteEnd + "c": "paste(a\nb)text(c)|", pasteStart + "half": "|" + pasteStart + "half",
	} {
		if got := names(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestGenerate(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 500; i++ {
		g := generate()
		if len(g) != 24 || seen[g] || vault.CheckStrength(g) != nil {
			t.Fatal(g)
		}
		seen[g] = true
	}
}
