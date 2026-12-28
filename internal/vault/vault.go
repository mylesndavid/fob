// Package vault stores secrets on a removable drive.
//
// Everything secret is a standard age file (https://age-encryption.org), so a
// vault can always be opened with the stock `age` tool if Fob disappears.
//
// There are two drawers, each with its own key and its own password:
//
//	daily       everyday tokens; one password unlocks them for a session
//	breakglass  owner/root credentials; password is needed for every single use
//
// The daily public key is never written in the clear. age files do not reveal
// their recipient, so someone who can write to the drive but has not unlocked it
// cannot forge an entry (for example, one that redirects a token to their host).
package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"filippo.io/age"
)

const (
	Daily      = "daily"
	Breakglass = "breakglass"

	Marker  = "fob.json"
	format  = 1
	maxFile = 8 << 20 // room for MaxFile however it is escaped
)

// WorkFactor is the scrypt cost (2^n) for passwords. 18 needs 256 MiB per guess.
var WorkFactor = 18

var (
	ErrPasscode = errors.New("wrong password")
	ErrNotFound = errors.New("no such key")
	ErrTampered = errors.New("this entry does not match its record; the drive may have been tampered with")
)

// Auth says how a secret is attached to an HTTP request.
type Auth struct {
	Type string `json:"type"`           // bearer, header, basic, query
	Name string `json:"name,omitempty"` // header or query parameter name
}

// Entry is one secret plus the rules for using it. The rules are encrypted
// together with the value, so neither can be changed without the other.
type Entry struct {
	Kind      string    `json:"kind"`
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Service   string    `json:"service"`
	Drawer    string    `json:"drawer"`
	Account   string    `json:"account,omitempty"`
	Hosts     []string  `json:"hosts,omitempty"`
	Auth      Auth      `json:"auth"`
	Env       string    `json:"env,omitempty"`
	Ask       string    `json:"ask"`             // writes, always, never
	Guard     []string  `json:"guard,omitempty"` // path fragments that always ask
	Note      string    `json:"note,omitempty"`
	RotateURL string    `json:"rotate_url,omitempty"`
	Created   time.Time `json:"created"`
	Rotated   time.Time `json:"rotated"`
	Value     string    `json:"value,omitempty"`

	File   string `json:"file,omitempty"`   // its file name, if this is a file
	Binary bool   `json:"binary,omitempty"` // the file is not text, so Value is base64
}

// MaxFile is the largest file that can be saved.
const MaxFile = 1 << 20

// SetFile makes b the entry's value.
func (e *Entry) SetFile(name string, b []byte) {
	e.File, e.Value, e.Binary = name, string(b), false
	odd := func(r rune) bool { return r < 32 && r != '\n' && r != '\r' && r != '\t' }
	if !utf8.Valid(b) || strings.ContainsFunc(e.Value, odd) {
		e.Value, e.Binary = base64.StdEncoding.EncodeToString(b), true
	}
}

// Bytes returns the value exactly as it was saved.
func (e Entry) Bytes() ([]byte, error) {
	if e.Binary {
		return base64.StdEncoding.DecodeString(e.Value)
	}
	return []byte(e.Value), nil
}

// Config is vault-wide state, encrypted to the daily key.
type Config struct {
	Kind                string    `json:"kind"`
	BreakglassRecipient string    `json:"breakglass_recipient"`
	Created             time.Time `json:"created"`
	LastClone           time.Time `json:"last_clone,omitzero"`
	Confirm             bool      `json:"confirm,omitempty"` // ask before each change
}

type Event struct {
	Time   time.Time `json:"time"`
	Action string    `json:"action"`
	Key    string    `json:"key,omitempty"`
	Detail string    `json:"detail,omitempty"`
	Result string    `json:"result"`
}

type Vault struct {
	Root string
	ID   string

	mu     sync.Mutex
	ids    []*age.X25519Identity // current identity first
	events []Event
	logOut string
}

type marker struct {
	Format int    `json:"format"`
	ID     string `json:"id"`
}

func keyPath(root, drawer string) string { return filepath.Join(root, "keys", drawer+".age") }

func randomID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ReadID returns the vault ID at root, or an error if root is not a vault.
func ReadID(root string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, Marker))
	if err != nil {
		return "", err
	}
	var m marker
	if err := json.Unmarshal(b, &m); err != nil {
		return "", err
	}
	if m.Format != format {
		return "", fmt.Errorf("vault format %d is not supported by this version", m.Format)
	}
	if raw, err := hex.DecodeString(m.ID); err != nil || len(raw) != 8 {
		return "", errors.New("bad vault id")
	}
	return m.ID, nil
}

// Create makes a new empty vault at root.
func Create(root, dailyPass, breakglassPass string) error {
	if _, err := os.Stat(filepath.Join(root, Marker)); err == nil {
		return errors.New("there is already a vault here")
	}
	if dailyPass == breakglassPass {
		return errors.New("the two passwords must be different")
	}
	for _, d := range []string{"keys", "secrets", "breakglass", "log"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			return err
		}
	}
	daily, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	bg, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	if err := writeKey(root, Daily, dailyPass, daily); err != nil {
		return err
	}
	if err := writeKey(root, Breakglass, breakglassPass, bg); err != nil {
		return err
	}
	v := &Vault{Root: root, ids: []*age.X25519Identity{daily}}
	if err := v.saveConfig(Config{BreakglassRecipient: bg.Recipient().String(), Created: time.Now().UTC()}); err != nil {
		return err
	}
	// The marker goes last: a half-made vault is never mistaken for a real one.
	b, _ := json.Marshal(marker{format, randomID()})
	return writeAtomic(filepath.Join(root, Marker), append(b, '\n'))
}

func writeKey(root, drawer, pass string, ids ...*age.X25519Identity) error {
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		return err
	}
	r.SetWorkFactor(WorkFactor)
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Fob %s key\n", drawer)
	for _, id := range ids {
		sb.WriteString(id.String() + "\n")
	}
	return encryptFile(keyPath(root, drawer), []byte(sb.String()), r)
}

func readKey(root, drawer, pass string) ([]*age.X25519Identity, error) {
	if pass == "" {
		return nil, ErrPasscode
	}
	si, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	b, err := decryptFile(keyPath(root, drawer), si)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return nil, ErrPasscode
		}
		return nil, err
	}
	parsed, err := age.ParseIdentities(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	var out []*age.X25519Identity
	for _, p := range parsed {
		x, ok := p.(*age.X25519Identity)
		if !ok {
			return nil, errors.New("unexpected key type")
		}
		out = append(out, x)
	}
	return out, nil
}

// Open unlocks the daily drawer.
func Open(root, pass string) (*Vault, error) {
	id, err := ReadID(root)
	if err != nil {
		return nil, err
	}
	ids, err := readKey(root, Daily, pass)
	if err != nil {
		return nil, err
	}
	v := &Vault{Root: root, ID: id, ids: ids}
	if _, err := v.Config(); err != nil {
		return nil, fmt.Errorf("vault settings: %w", err)
	}
	return v, nil
}

// CheckPasscode reports whether pass opens drawer.
func (v *Vault) CheckPasscode(drawer, pass string) error {
	_, err := readKey(v.Root, drawer, pass)
	return err
}

func (v *Vault) Config() (Config, error) {
	var c Config
	err := v.load(filepath.Join(v.Root, "config.age"), &c, v.ids)
	if err == nil && c.Kind != "config" {
		err = ErrTampered
	}
	return c, err
}

func (v *Vault) saveConfig(c Config) error {
	c.Kind = "config"
	return v.save(filepath.Join(v.Root, "config.age"), c, v.ids[0].Recipient())
}

// MarkCloned records that a backup was just made.
func (v *Vault) MarkCloned() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, err := v.Config()
	if err != nil {
		return err
	}
	c.LastClone = time.Now().UTC()
	return v.saveConfig(c)
}

// SetConfirm turns asking before each change on or off.
func (v *Vault) SetConfirm(on bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, err := v.Config()
	if err != nil {
		return err
	}
	c.Confirm = on
	return v.saveConfig(c)
}

func (v *Vault) save(path string, x any, r age.Recipient) error {
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	return encryptFile(path, b, r)
}

func (v *Vault) load(path string, x any, ids []*age.X25519Identity) error {
	list := make([]age.Identity, len(ids))
	for i, id := range ids {
		list[i] = id
	}
	b, err := decryptFile(path, list...)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, x)
}

func (v *Vault) paths(id, drawer string) (value, meta string) {
	if drawer == Breakglass {
		d := filepath.Join(v.Root, "breakglass")
		return filepath.Join(d, id+".age"), filepath.Join(d, id+".meta.age")
	}
	p := filepath.Join(v.Root, "secrets", id+".age")
	return p, p
}

// List returns every entry without its value. Unreadable files are reported as
// warnings so one damaged file cannot hide the rest.
func (v *Vault) List() (entries []Entry, warnings []string, err error) {
	for _, d := range []struct{ dir, suffix, drawer string }{
		{"secrets", ".age", Daily},
		{"breakglass", ".meta.age", Breakglass},
	} {
		files, err := os.ReadDir(filepath.Join(v.Root, d.dir))
		if err != nil {
			return nil, nil, err
		}
		for _, f := range files {
			// macOS leaves "._name" files on exFAT drives.
			if strings.HasPrefix(f.Name(), ".") || !strings.HasSuffix(f.Name(), d.suffix) {
				continue
			}
			var e Entry
			if err := v.load(filepath.Join(v.Root, d.dir, f.Name()), &e, v.ids); err != nil {
				warnings = append(warnings, fmt.Sprintf("%s/%s could not be read", d.dir, f.Name()))
				continue
			}
			if e.Kind != "entry" || e.Drawer != d.drawer || e.ID+d.suffix != f.Name() {
				warnings = append(warnings, fmt.Sprintf("%s/%s does not match its contents", d.dir, f.Name()))
				continue
			}
			e.Value = ""
			entries = append(entries, e)
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		return entries[i].ID < entries[j].ID
	})
	return entries, warnings, nil
}

// Find returns the entry called name, without its value.
func (v *Vault) Find(name string) (Entry, error) {
	list, _, err := v.List()
	if err != nil {
		return Entry{}, err
	}
	for _, e := range list {
		if e.Name == name {
			return e, nil
		}
	}
	return Entry{}, fmt.Errorf("%w: %q", ErrNotFound, name)
}

// Reveal decrypts the full entry. Break-glass entries need that drawer's password.
func (v *Vault) Reveal(e Entry, breakglassPass string) (Entry, error) {
	ids := v.ids
	if e.Drawer == Breakglass {
		var err error
		if ids, err = readKey(v.Root, Breakglass, breakglassPass); err != nil {
			return Entry{}, err
		}
	}
	value, _ := v.paths(e.ID, e.Drawer)
	var full Entry
	if err := v.load(value, &full, ids); err != nil {
		return Entry{}, err
	}
	// What the human was shown must be exactly what is about to be used.
	bare := full
	bare.Value = ""
	if !reflect.DeepEqual(normal(bare), normal(e)) {
		return Entry{}, ErrTampered
	}
	return full, nil
}

func normal(e Entry) Entry {
	b, _ := json.Marshal(e)
	var out Entry
	json.Unmarshal(b, &out)
	return out
}

// Put stores a new or replacement entry. e.Value must be set.
func (v *Vault) Put(e Entry) (Entry, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if e.Value == "" {
		return Entry{}, errors.New("the secret is empty")
	}
	if e.Drawer != Daily && e.Drawer != Breakglass {
		return Entry{}, fmt.Errorf("unknown drawer %q", e.Drawer)
	}
	e.Kind = "entry"
	if old, err := v.Find(e.Name); err == nil && old.ID != e.ID {
		return Entry{}, fmt.Errorf("%q already exists", e.Name)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if e.ID == "" {
		e.ID = randomID()
		e.Created = now
	}
	e.Rotated = now
	return v.store(e)
}

// Move puts a fully revealed entry in the other drawer. The new copy is written
// before the old one goes, so an interruption cannot lose the key.
func (v *Vault) Move(full Entry, drawer string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	oldValue, oldMeta := v.paths(full.ID, full.Drawer)
	if full.Drawer == drawer {
		return fmt.Errorf("%q is already there", full.Name)
	}
	full.Drawer = drawer
	if _, err := v.store(full); err != nil {
		return err
	}
	err := os.Remove(oldValue)
	if oldMeta != oldValue {
		err = errors.Join(err, os.Remove(oldMeta))
	}
	return err
}

func (v *Vault) store(e Entry) (Entry, error) {
	value, meta := v.paths(e.ID, e.Drawer)
	bare := e
	bare.Value = ""
	if e.Drawer == Daily {
		return bare, v.save(value, e, v.ids[0].Recipient())
	}
	c, err := v.Config()
	if err != nil {
		return Entry{}, err
	}
	r, err := age.ParseX25519Recipient(c.BreakglassRecipient)
	if err != nil {
		return Entry{}, err
	}
	if err := v.save(value, e, r); err != nil {
		return Entry{}, err
	}
	return bare, v.save(meta, bare, v.ids[0].Recipient())
}

func (v *Vault) Remove(e Entry) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	value, meta := v.paths(e.ID, e.Drawer)
	err := os.Remove(value)
	if meta != value {
		err = errors.Join(err, os.Remove(meta))
	}
	return err
}

// ChangePasscode sets a new password and a new underlying key, then re-encrypts
// the drawer. During the change the key file holds both keys, so pulling the
// drive halfway through leaves a vault that still opens with the new password.
func (v *Vault) ChangePasscode(drawer, oldPass, newPass string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	old, err := readKey(v.Root, drawer, oldPass)
	if err != nil {
		return err
	}
	fresh, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	both := append([]*age.X25519Identity{fresh}, old...)
	if err := writeKey(v.Root, drawer, newPass, both...); err != nil {
		return err
	}
	var files []string
	if drawer == Daily {
		v.ids = both
		files = append(files, filepath.Join(v.Root, "config.age"))
		for _, g := range []string{"secrets/*.age", "breakglass/*.meta.age", "log/*.age"} {
			m, _ := filepath.Glob(filepath.Join(v.Root, filepath.FromSlash(g)))
			files = append(files, m...)
		}
	} else {
		c, err := v.Config()
		if err != nil {
			return err
		}
		c.BreakglassRecipient = fresh.Recipient().String()
		if err := v.saveConfig(c); err != nil {
			return err
		}
		m, _ := filepath.Glob(filepath.Join(v.Root, "breakglass", "*.age"))
		for _, f := range m {
			if !strings.HasSuffix(f, ".meta.age") {
				files = append(files, f)
			}
		}
	}
	list := make([]age.Identity, len(both))
	for i, id := range both {
		list[i] = id
	}
	for _, f := range files {
		if strings.HasPrefix(filepath.Base(f), ".") {
			continue
		}
		b, err := decryptFile(f, list...)
		if err != nil {
			return fmt.Errorf("%s: %w (nothing is lost; both keys are kept)", filepath.Base(f), err)
		}
		if err := encryptFile(f, b, fresh.Recipient()); err != nil {
			return err
		}
	}
	if err := writeKey(v.Root, drawer, newPass, fresh); err != nil {
		return err
	}
	if drawer == Daily {
		v.ids = []*age.X25519Identity{fresh}
	}
	return nil
}

// Record appends to this session's encrypted activity log.
func (v *Vault) Record(ev Event) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	ev.Time = time.Now().UTC().Truncate(time.Second)
	if v.logOut == "" {
		v.logOut = filepath.Join(v.Root, "log", ev.Time.Format("20060102-150405")+"-"+randomID()[:4]+".age")
	}
	v.events = append(v.events, ev)
	return v.save(v.logOut, v.events, v.ids[0].Recipient())
}

// History returns all recorded events, oldest first.
func (v *Vault) History() ([]Event, error) {
	files, err := os.ReadDir(filepath.Join(v.Root, "log"))
	if err != nil {
		return nil, err
	}
	var all []Event
	for _, f := range files {
		if strings.HasPrefix(f.Name(), ".") || !strings.HasSuffix(f.Name(), ".age") {
			continue
		}
		var evs []Event
		if err := v.load(filepath.Join(v.Root, "log", f.Name()), &evs, v.ids); err != nil {
			all = append(all, Event{Action: "log", Detail: f.Name(), Result: "unreadable"})
			continue
		}
		all = append(all, evs...)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Time.Before(all[j].Time) })
	return all, nil
}

func encryptFile(path string, plain []byte, r age.Recipient) error {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		return err
	}
	if _, err := w.Write(plain); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return writeAtomic(path, buf.Bytes())
}

func decryptFile(path string, ids ...age.Identity) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := age.Decrypt(io.LimitReader(f, maxFile), ids...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
