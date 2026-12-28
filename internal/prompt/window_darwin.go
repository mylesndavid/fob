//go:build !fobtest

package prompt

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Holds Fob.app.tar when scripts/window.sh has run. Without it, plain macOS
// dialogs are used.
//
//go:embed window
var files embed.FS

// App installs Fob.app in ~/.fob if it is missing or altered, and returns the
// path of its program.
func App() (string, error) {
	packed, err := files.ReadFile("window/Fob.app.tar")
	if err != nil {
		return "", errors.New("this build has no windows")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".fob")
	program := filepath.Join(dir, "Fob.app", "Contents", "MacOS", "Fob")
	if same, _ := eachFile(packed, dir, matches); same {
		return program, nil
	}
	tmp, err := os.MkdirTemp(dir, ".app-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	if _, err := eachFile(packed, tmp, write); err != nil {
		return "", err
	}
	if err := os.RemoveAll(filepath.Join(dir, "Fob.app")); err != nil {
		return "", err
	}
	return program, os.Rename(filepath.Join(tmp, "Fob.app"), filepath.Join(dir, "Fob.app"))
}

func eachFile(packed []byte, dir string, do func(path string, mode os.FileMode, b []byte) (bool, error)) (bool, error) {
	t := tar.NewReader(bytes.NewReader(packed))
	for {
		h, err := t.Next()
		if err == io.EOF {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if !filepath.IsLocal(h.Name) {
			return false, errors.New("bad path in the app archive")
		}
		b, err := io.ReadAll(t)
		if err != nil {
			return false, err
		}
		if ok, err := do(filepath.Join(dir, h.Name), h.FileInfo().Mode().Perm(), b); err != nil || !ok {
			return false, err
		}
	}
}

func matches(path string, _ os.FileMode, b []byte) (bool, error) {
	got, err := os.ReadFile(path)
	return err == nil && bytes.Equal(got, b), nil
}

func write(path string, mode os.FileMode, b []byte) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	return true, os.WriteFile(path, b, mode)
}

type windows struct{ plain dialogs }

func Desktop() Prompter { return windows{} }

type question struct {
	Kind    string `json:"kind"`
	Title   string `json:"title"`
	Text    string `json:"text"`
	Button  string `json:"button,omitempty"`
	Suggest string `json:"suggest,omitempty"`
	Window  string `json:"window,omitempty"`
	Value   string `json:"value,omitempty"`
}

type answer struct{ Action, Value string }

var errNoWindow = errors.New("the window could not open")

// converse shows one window. Everything travels over pipes, so nothing appears
// in the process list. check may reject an answer and leave the window open.
func converse(ctx context.Context, wait time.Duration, q question, check func(string) error) (answer, error) {
	program, err := App()
	if err != nil {
		return answer{}, errNoWindow
	}
	limit, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	cmd := exec.CommandContext(limit, program, "ask")
	in, err := cmd.StdinPipe()
	if err != nil {
		return answer{}, errNoWindow
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return answer{}, errNoWindow
	}
	if err := cmd.Start(); err != nil {
		return answer{}, errNoWindow
	}
	// On success this lets the window finish saying goodbye without holding up the caller.
	defer func() {
		in.Close()
		go func() {
			t := time.AfterFunc(3*time.Second, func() { cmd.Process.Kill() })
			defer t.Stop()
			cmd.Wait()
		}()
	}()
	enc := json.NewEncoder(in)
	if err := enc.Encode(q); err != nil {
		return answer{}, errNoWindow
	}
	lines := bufio.NewReader(out)
	for {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			switch {
			case ctx.Err() != nil:
				return answer{}, ctx.Err()
			case limit.Err() != nil:
				return answer{}, ErrTimeout
			}
			// It opened and went away without answering, which is a no.
			return answer{}, ErrCancelled
		}
		var a answer
		if json.Unmarshal(line, &a) != nil {
			return answer{}, errNoWindow
		}
		if a.Action != "submit" {
			return a, nil
		}
		if check != nil {
			if bad := check(a.Value); bad != nil {
				enc.Encode(map[string]string{"error": Sentence(bad)})
				continue
			}
		}
		enc.Encode(map[string]string{})
		// The window reads end of input only after this reply, so it stays up.
		return a, nil
	}
}

func (w windows) Hidden(ctx context.Context, q Ask) (string, error) {
	a, err := converse(ctx, 3*time.Minute, question{Kind: string(q.Kind), Title: q.Title, Text: q.Text, Button: q.Button, Suggest: q.Suggest}, q.Check)
	switch {
	case errors.Is(err, errNoWindow):
		return w.plain.Hidden(ctx, q)
	case err != nil:
		return "", err
	case a.Action != "submit":
		return "", ErrCancelled
	}
	return a.Value, nil
}

func (w windows) Approve(ctx context.Context, title, text, window string) (Decision, error) {
	a, err := converse(ctx, 2*time.Minute, question{Kind: "approve", Title: title, Text: text, Window: window}, nil)
	switch {
	case errors.Is(err, errNoWindow):
		return w.plain.Approve(ctx, title, text, window)
	case err != nil:
		return Deny, err
	case a.Action == "once":
		return Once, nil
	case a.Action == "window" && window != "":
		return Window, nil
	}
	return Deny, nil
}

func (w windows) Show(ctx context.Context, title, text, value string) error {
	_, err := converse(ctx, 2*time.Minute, question{Kind: "show", Title: title, Text: text, Value: value}, nil)
	if errors.Is(err, errNoWindow) {
		return w.plain.Show(ctx, title, text, value)
	}
	return err
}

func (w windows) Notify(ctx context.Context, title, text string, bad bool) {
	program, err := App()
	if err == nil {
		b, _ := json.Marshal(map[string]any{"title": title, "text": text, "bad": bad})
		limit, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(limit, program, "notify")
		cmd.Stdin = bytes.NewReader(b)
		err = cmd.Run()
	}
	if err != nil && ctx.Err() == nil {
		w.plain.Notify(ctx, title, text, bad)
	}
}

// copyConcealed copies text marked so that clipboard history apps skip it.
func copyConcealed(ctx context.Context, value string) error {
	program, err := App()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, program, "copy")
	cmd.Stdin = strings.NewReader(value)
	return cmd.Run()
}
