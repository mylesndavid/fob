package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

const dp, bp = "daily password one", "breakglass password two"

func init() { WorkFactor = 10 }

func fresh(t *testing.T) *Vault {
	t.Helper()
	d := t.TempDir()
	if err := Create(d, dp, bp); err != nil {
		t.Fatal(err)
	}
	v, err := Open(d, dp)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func put(t *testing.T, v *Vault, name, drawer, value string) Entry {
	t.Helper()
	e, err := v.Put(Entry{Name: name, Service: name, Drawer: drawer, Hosts: []string{"api.example.com"}, Ask: "always", Value: value})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPasscodes(t *testing.T) {
	v := fresh(t)
	for _, p := range []string{"", "wrong password", bp} {
		if _, err := Open(v.Root, p); !errors.Is(err, ErrPasscode) {
			t.Errorf("Open(%q) = %v", p, err)
		}
	}
	e := put(t, v, "root", Breakglass, "owner-secret")
	for _, p := range []string{"", dp} {
		if _, err := v.Reveal(e, p); !errors.Is(err, ErrPasscode) {
			t.Errorf("break-glass opened with %q: %v", p, err)
		}
	}
	if full, err := v.Reveal(e, bp); err != nil || full.Value != "owner-secret" {
		t.Fatal(full, err)
	}
}

func TestNothingReadableOnDisk(t *testing.T) {
	v := fresh(t)
	put(t, v, "supersecretname", Daily, "VALUE-one-two-three")
	put(t, v, "ownersecretname", Breakglass, "VALUE-four-five-six")
	v.Record(Event{Action: "http", Key: "supersecretname", Result: "ok"})
	c, _ := v.Config()
	filepath.Walk(v.Root, func(p string, st os.FileInfo, _ error) error {
		if st.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, s := range []string{"VALUE", "secretname", "api.example.com", "AGE-SECRET-KEY", v.ids[0].Recipient().String(), c.BreakglassRecipient} {
			if bytes.Contains(b, []byte(s)) || strings.Contains(p, "secretname") {
				t.Errorf("%s exposes %q", p, s)
			}
		}
		return nil
	})
}

// Someone who can write to the drive must not be able to change where a key goes.
func TestTampering(t *testing.T) {
	v := fresh(t)
	a := put(t, v, "a", Breakglass, "value-a")
	b := put(t, v, "b", Breakglass, "value-b")
	av, am := v.paths(a.ID, Breakglass)
	bv, _ := v.paths(b.ID, Breakglass)

	raw, _ := os.ReadFile(bv)
	orig, _ := os.ReadFile(av)
	os.WriteFile(av, raw, 0o600)
	if _, err := v.Reveal(a, bp); !errors.Is(err, ErrTampered) {
		t.Errorf("swapped values: %v", err)
	}
	os.WriteFile(av, orig, 0o600)

	// Changed rules in the label no longer match the rules sealed with the value.
	evil := a
	evil.Hosts = []string{"evil.example"}
	if _, err := v.Reveal(evil, bp); !errors.Is(err, ErrTampered) {
		t.Errorf("changed host: %v", err)
	}

	// An entry encrypted to any other key is ignored and reported.
	id, _ := age.GenerateX25519Identity()
	if err := v.save(am, evil, id.Recipient()); err != nil {
		t.Fatal(err)
	}
	l, w, err := v.List()
	if err != nil || len(l) != 1 || len(w) != 1 {
		t.Errorf("forged label: %v %v %v", l, w, err)
	}
}

func TestDamageAndLitterDoNotHideOtherKeys(t *testing.T) {
	v := fresh(t)
	put(t, v, "good", Daily, "value")
	os.WriteFile(filepath.Join(v.Root, "secrets", "0011223344556677.age"), []byte("junk"), 0o600)
	os.WriteFile(filepath.Join(v.Root, "secrets", "._x.age"), []byte("mac litter"), 0o600)
	l, w, err := v.List()
	if err != nil || len(l) != 1 || len(w) != 1 {
		t.Fatal(l, w, err)
	}
}

func TestChangePasscode(t *testing.T) {
	v := fresh(t)
	d := put(t, v, "d", Daily, "daily-value")
	b := put(t, v, "b", Breakglass, "bg-value")
	v.Record(Event{Action: "x", Result: "ok"})
	oldKey := v.ids[0]
	if err := v.ChangePasscode(Daily, "nope", "another long one"); !errors.Is(err, ErrPasscode) {
		t.Fatal(err)
	}
	if err := v.ChangePasscode(Daily, dp, "new daily password"); err != nil {
		t.Fatal(err)
	}
	if err := v.ChangePasscode(Breakglass, bp, "new bg password"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(v.Root, dp); !errors.Is(err, ErrPasscode) {
		t.Fatal("old password still works")
	}
	v2, err := Open(v.Root, "new daily password")
	if err != nil {
		t.Fatal(err)
	}
	if f, err := v2.Reveal(d, ""); err != nil || f.Value != "daily-value" {
		t.Fatal(err)
	}
	if f, err := v2.Reveal(b, "new bg password"); err != nil || f.Value != "bg-value" {
		t.Fatal(err)
	}
	if h, err := v2.History(); err != nil || len(h) != 1 || h[0].Action != "x" {
		t.Fatal(h, err)
	}
	// A stolen copy of the old key must not open the new files.
	p, _ := v.paths(d.ID, Daily)
	if _, err := decryptFile(p, oldKey); err == nil {
		t.Fatal("old key still opens entries")
	}
}

// Pulling the drive partway through a change must not lose anything.
func TestInterruptedPasscodeChange(t *testing.T) {
	v := fresh(t)
	d := put(t, v, "d", Daily, "daily-value")
	next, _ := age.GenerateX25519Identity()
	if err := writeKey(v.Root, Daily, "new daily password", next, v.ids[0]); err != nil {
		t.Fatal(err)
	}
	v2, err := Open(v.Root, "new daily password")
	if err != nil {
		t.Fatal(err)
	}
	if f, err := v2.Reveal(d, ""); err != nil || f.Value != "daily-value" {
		t.Fatal(err)
	}
	put(t, v2, "e", Daily, "later")
	if err := v2.ChangePasscode(Daily, "new daily password", "third daily password"); err != nil {
		t.Fatal(err)
	}
	if l, w, _ := v2.List(); len(l) != 2 || len(w) != 0 {
		t.Fatal(l, w)
	}
}

func TestStrength(t *testing.T) {
	for _, p := range []string{"short", "aaaaaaaaaaaaaaaa", "Password12345!", "ababababababab"} {
		if CheckStrength(p) == nil {
			t.Errorf("accepted %q", p)
		}
	}
	for i := 0; i < 200; i++ {
		if s := Suggest(5); CheckStrength(s) != nil || len(strings.Fields(s)) != 5 {
			t.Errorf("rejected its own suggestion %q", s)
		}
	}
}
