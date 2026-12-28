package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"fob/internal/broker"
)

const managerIdle = 10 * time.Minute

func interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("TERM") != "dumb"
}

// runManager is what plain "fob" does in a terminal.
func runManager() error {
	fd := int(os.Stdin.Fd())
	old, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	// Alternate screen, so nothing shown here stays in the scrollback.
	fmt.Print("\x1b[?1049h\x1b[?25l\x1b[?2004h")
	defer func() {
		fmt.Print("\x1b[?2004l\x1b[?25h\x1b[?1049l")
		term.Restore(fd, old)
	}()

	m := &manager{ask: askVault, now: time.Now, owner: ownerName(), page: pageLogin}
	keys := make(chan key)
	go readKeys(keys)
	size := make(chan os.Signal, 1)
	signal.Notify(size, syscall.SIGWINCH)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGHUP)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	last := time.Now()
	for !m.done {
		if _, err := findRoot(); err != nil {
			if m.page != pagePlug {
				gone := m.token != ""
				m.lock()
				m.page, m.note = pagePlug, ""
				if gone {
					m.say("Unplugged. Everything is locked.")
				}
			}
		} else if m.page == pagePlug {
			m.page, m.note = pageLogin, ""
		}
		draw(m)
		select {
		case k, ok := <-keys:
			if !ok {
				return nil
			}
			last = time.Now()
			if k.name == "enter" && (m.page == pageLogin || m.page == pageGuarded) && m.pass != "" {
				m.say("Checking…")
				draw(m)
				m.note = ""
			}
			m.press(k)
		case <-size:
		case <-stop:
			return nil
		case <-tick.C:
			if m.token != "" && time.Since(last) > managerIdle {
				m.lock()
				m.say("Closed after 10 minutes without use.")
			}
		}
	}
	return nil
}

func draw(m *manager) {
	w, h, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		w, h = 80, 24
	}
	var b bytes.Buffer
	b.WriteString("\x1b[H\r\n")
	for _, l := range m.view(w, h-2) {
		b.WriteString(l + "\x1b[K\r\n")
	}
	b.WriteString("\x1b[J")
	os.Stdout.Write(b.Bytes())
}

func ownerName() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	b, err := exec.Command("/usr/bin/id", "-F").Output()
	if f := strings.Fields(string(b)); err == nil && len(f) > 0 {
		return f[0]
	}
	return ""
}

// askVault sends one request without ever opening a window.
func askVault(req broker.Request, out any) error {
	if req.Op == "session" {
		root, err := findRoot()
		if err != nil {
			return err
		}
		if err := ensureDaemon(root); err != nil {
			return err
		}
	}
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.Close()
	first := req.Op == "list" // its first reply is settings
	_, err = exchange(c, req, func(f broker.Frame) error {
		if first {
			first = false
			return nil
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal(f.JSON, out)
	}, nil)
	if err != nil && req.Op == "session" {
		return errors.New(err.Error()) // a wrong password is not a lock
	}
	return err
}

func readKeys(out chan<- key) {
	defer close(out)
	buf := make([]byte, 64<<10)
	var held []byte
	for {
		n, err := os.Stdin.Read(buf)
		if err != nil {
			return
		}
		held = append(held, buf[:n]...)
		var ks []key
		ks, held = parseKeys(held)
		for _, k := range ks {
			out <- k
		}
	}
}

var sequences = map[string]string{
	"\x1b[A": "up", "\x1b[B": "down", "\x1b[C": "right", "\x1b[D": "left",
	"\x1bOA": "up", "\x1bOB": "down", "\x1bOC": "right", "\x1bOD": "left", "\x1b[Z": "up",
}

const pasteStart, pasteEnd = "\x1b[200~", "\x1b[201~"

// parseKeys turns terminal input into keys, returning any unfinished paste.
func parseKeys(b []byte) (ks []key, rest []byte) {
	s := string(b)
	for s != "" {
		if strings.HasPrefix(s, pasteStart) {
			text, after, ended := strings.Cut(s[len(pasteStart):], pasteEnd)
			if !ended {
				return ks, []byte(s)
			}
			text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
			ks, s = append(ks, key{name: "paste", text: text}), after
			continue
		}
		if s[0] == 0x1b {
			if len(s) >= 3 {
				if name, ok := sequences[s[:3]]; ok {
					ks, s = append(ks, key{name: name}), s[3:]
					continue
				}
			}
			if len(s) > 1 && (s[1] == '[' || s[1] == 'O') { // some other special key
				i := 2
				for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
					i++
				}
				s = s[min(i+1, len(s)):]
				continue
			}
			ks, s = append(ks, key{name: "esc"}), s[1:]
			continue
		}
		if name, ok := map[byte]string{'\r': "enter", '\n': "enter", '\t': "tab", 127: "back", 8: "back", 21: "clear", 3: "quit", 4: "quit", 7: "generate"}[s[0]]; ok {
			ks, s = append(ks, key{name: name}), s[1:]
			continue
		}
		if s[0] < 32 {
			s = s[1:]
			continue
		}
		if !utf8.FullRuneInString(s) {
			return ks, []byte(s)
		}
		_, n := utf8.DecodeRuneInString(s)
		ks, s = append(ks, key{name: "text", text: s[:n]}), s[n:]
	}
	return ks, nil
}
