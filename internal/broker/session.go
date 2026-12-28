package broker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"fob/internal/prompt"
	"fob/internal/vault"
)

// A session is what the password manager screen holds after the person types
// their password into it. It lets that screen, and nothing else, copy and show
// secrets. Agents have no way to get one, because they do not know the password.
const sessionIdle = 10 * time.Minute

const clearAfter = 30 * time.Second

var errSession = errors.New("please enter your password again")

// session checks the password, unlocking the vault with it if needed.
func (c *conn) session() error {
	s := c.s
	v, err := s.vault()
	if err != nil {
		if v, err = c.openWith(c.req.Pass); err != nil {
			return err
		}
	} else if err := v.CheckPasscode(vault.Daily, c.req.Pass); err != nil {
		return err
	}
	b := make([]byte, 16)
	rand.Read(b)
	token := hex.EncodeToString(b)
	s.mu.Lock()
	s.sessions[token] = time.Now().Add(sessionIdle)
	s.mu.Unlock()
	c.recordResult(v, "manager", "", "", "opened")
	return c.result(token)
}

func (c *conn) checkSession() bool {
	if c.req.Token == "" {
		return false
	}
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.sessions[c.req.Token]
	if !ok || time.Now().After(until) {
		delete(s.sessions, c.req.Token)
		return false
	}
	s.sessions[c.req.Token] = time.Now().Add(sessionIdle)
	return true
}

// secret returns a value for a person: straight away inside a session, or after
// their password in a window. Break-glass always needs its own password.
func (c *conn) secret(v *vault.Vault, e vault.Entry, what string) (vault.Entry, error) {
	if c.person {
		return v.Reveal(e, c.req.Pass)
	}
	if e.Drawer == vault.Breakglass {
		return c.open(v, e, what)
	}
	_, err := c.hidden(prompt.Ask{Kind: prompt.Password, Title: "Is that you{name}?", Text: what, Button: "Continue",
		Check: wrong(func(p string) error { return v.CheckPasscode(vault.Daily, p) })})
	if err != nil {
		return vault.Entry{}, err
	}
	return v.Reveal(e, "")
}

// copy puts a secret on the clipboard and takes it off again soon after.
func (c *conn) copy(v *vault.Vault) (err error) {
	e, err := v.Find(c.req.Name)
	if err != nil {
		return err
	}
	if e.Binary {
		return errNotText
	}
	defer func() { c.record(v, "copy", e.Name, "", err) }()
	full, err := c.secret(v, e, "Your password copies “"+e.Name+"” to the clipboard for 30 seconds.")
	if err != nil {
		return err
	}
	return c.s.lend(full.Value)
}

func (s *Server) lend(value string) error {
	if err := s.Clip.Write(s.ctx, value); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unlend != nil {
		s.unlend.Stop()
	}
	s.lent = value
	s.unlend = time.AfterFunc(clearAfter, s.takeBack)
	return nil
}

// takeBack clears the clipboard if it still holds what was copied.
func (s *Server) takeBack() {
	s.mu.Lock()
	value := s.lent
	s.lent = ""
	s.mu.Unlock()
	if value != "" {
		s.Clip.Clear(noCancel, value)
	}
}

// show returns the value itself, so it exists only inside a session.
func (c *conn) show(v *vault.Vault) (err error) {
	if !c.person {
		return errSession
	}
	e, err := v.Find(c.req.Name)
	if err != nil {
		return err
	}
	defer func() { c.record(v, "show", e.Name, "", err) }()
	full, err := c.secret(v, e, "")
	if err != nil {
		return err
	}
	return c.result(full.Value)
}
