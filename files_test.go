package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fob/internal/vault"
)

func TestDroppedFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "my key (1).pem")
	os.WriteFile(p, []byte("x"), 0o600)
	esc := strings.NewReplacer(" ", `\ `, "(", `\(`, ")", `\)`).Replace(p)
	for _, s := range []string{p, esc, esc + " ", "'" + p + "'", `"` + p + `"`, "file://" + strings.ReplaceAll(p, " ", "%20")} {
		if got, ok := droppedFile(s); !ok || got != p {
			t.Errorf("%q: %q %v", s, got, ok)
		}
	}
	for _, s := range []string{"", dir, "my key", "/no/such/file", "sk-ant-api03-abc", p + "\n" + p} {
		if got, ok := droppedFile(s); ok {
			t.Errorf("%q was taken for the file %q", s, got)
		}
	}
}

func TestDragAFileIn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shop")
	os.Mkdir(dir, 0o700)
	t.Chdir(t.TempDir())
	put := func(name, text string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(text), 0o600)
		return p
	}
	m, p := start(vault.Entry{Name: "github", Drawer: vault.Daily, Hosts: []string{"api.github.com"}})
	want := func(parts ...string) {
		t.Helper()
		for _, x := range parts {
			if !strings.Contains(m.screen(), x) {
				t.Fatalf("no %q on screen:\n%s", x, m.screen())
			}
		}
	}
	m.typed("right\r")
	m.typed(paste(put(".env", "A=hunter2\n")))
	want("New file", "shop.env", "Everyday")
	m.typed("\r\r")
	want("Saved shop.env. The original file is still where it was.", "file", "s save a copy")
	if a := p.added; a.File != ".env" || a.Value != "A=hunter2\n" || a.Service != "saved-file" || a.Drawer != vault.Daily {
		t.Fatalf("%+v", a)
	}
	// Starting with "new" and then dragging works too, and keeps a name already typed.
	m.typed("nmine\r\r" + paste(put("cert.p12", "\x00\xff\x01")))
	want("New file", "mine")
	m.typed("\r\x1b[C\r")
	if a := p.added; a.Name != "mine" || !a.Binary || a.Drawer != vault.Breakglass {
		t.Fatalf("%+v", a)
	}
	// A file that is only a key is saved as that key, so it works with websites.
	m.typed(paste(put("token.txt", gh+"\n")))
	want("looks like a key for GitHub")
	m.typed("\r\r\r\r")
	if a := p.added; a.File != "" || a.Value != gh || len(a.Hosts) == 0 {
		t.Fatalf("%+v", a)
	}
	// Saving a copy never replaces a file.
	m.typed("/shop\r")
	m.searching = false
	m.typed("s")
	want("Saved .env in this folder")
	if b, _ := os.ReadFile(".env"); string(b) != "the-value" {
		t.Fatalf("%q", b)
	}
	m.typed("s")
	want("This folder already has a file called .env")
	for _, l := range strings.Split(m.screen(), "\n") {
		if len([]rune(l)) > 80 {
			t.Errorf("too wide: %s", l)
		}
	}
	m.typed("r" + paste(put("new.env", "A=2")))
	want("Replace shop.env", "new.env")
	m.typed("\r")
	want("Replaced shop.env")
}
