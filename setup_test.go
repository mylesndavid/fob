package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func (p *picker) screen(w, h int) string {
	return codes.ReplaceAllString(strings.Join(p.view(w, h), "\n"), "")
}

func TestPicker(t *testing.T) {
	p := &picker{}
	if !strings.Contains(p.screen(80, 24), "Plug in a USB drive") {
		t.Fatal(p.screen(80, 24))
	}
	p.press(key{name: "enter"}) // nothing to choose yet
	if p.chosen != nil {
		t.Fatal("chose a drive that is not there")
	}
	stick := drive{path: "/Volumes/STICK", bytes: 61.7e9}
	old := drive{path: "/Volumes/FOB", bytes: 62e9, items: 7, fob: true}
	full := drive{path: "/Volumes/BACKUP\x1b[2J", bytes: 2e12, items: 14}
	p.update([]drive{old, stick})
	s := p.screen(80, 24)
	for _, w := range []string{"› STICK", "62 GB", "empty", "already a Fob; update"} {
		if !strings.Contains(s, w) {
			t.Fatalf("no %q:\n%s", w, s)
		}
	}
	// Plugging in another drive must not move the choice to a different one.
	p.update([]drive{old, full, stick})
	if s = p.screen(80, 24); !strings.Contains(s, "› STICK") || !strings.Contains(s, "14 items on it, which stay") || !strings.Contains(s, "2.0 TB") {
		t.Fatal(s)
	}
	if strings.Contains(strings.Join(p.view(80, 24), ""), "\x1b[2J") {
		t.Fatal("a drive's name can control the terminal")
	}
	p.press(key{name: "down"})
	p.press(key{name: "down"})
	p.press(key{name: "enter"})
	if p.chosen == nil || p.chosen.path != "/Volumes/FOB" {
		t.Fatal(p.chosen)
	}
	p.update(nil) // pulled out
	if !strings.Contains(p.screen(80, 24), "Plug in") {
		t.Fatal("a drive that left is still shown")
	}
	var many []drive
	for i := 0; i < 40; i++ {
		many = append(many, drive{path: "/Volumes/" + strings.Repeat("x", 30) + string(rune('a'+i%26)) + string(rune('a'+i/26))})
	}
	p.update(many)
	for i := 0; i < 39; i++ {
		p.press(key{name: "down"})
	}
	if s = p.screen(80, 24); strings.Count(s, "\n")+1 > 24 || !strings.Contains(s, "›") {
		t.Fatalf("does not fit:\n%s", s)
	}
}

func TestLookAt(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".hidden"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "photo.jpg"), nil, 0o600)
	d, err := lookAt(dir)
	if err != nil || d.items != 1 || d.bytes == 0 || d.fob {
		t.Fatal(d, err)
	}
}
