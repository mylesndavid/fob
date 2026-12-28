//go:build fobtest

package prompt

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// The scripted prompter exists only in test builds. It takes the next line of
// $HOME/answers for each question and records what was asked in $HOME/asked.
type scripted struct{}

func Desktop() Prompter { return scripted{} }

func next(kind, title, text string) string {
	home := os.Getenv("HOME")
	f, _ := os.OpenFile(home+"/asked", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	fmt.Fprintf(f, "== %s | %s\n%s\n", kind, title, text)
	f.Close()
	b, _ := os.ReadFile(home + "/answers")
	line, rest, _ := strings.Cut(string(b), "\n")
	os.WriteFile(home+"/answers", []byte(rest), 0o600)
	return line
}

func (scripted) Hidden(_ context.Context, q Ask) (string, error) {
	return q.Loop(func(title, text string) (string, error) {
		if a := next("hidden", title, text); a != "" {
			return a, nil
		}
		return "", ErrCancelled
	})
}

func (scripted) Approve(_ context.Context, title, text, window string) (Decision, error) {
	switch next("approve", title, text) {
	case "once":
		return Once, nil
	case "window":
		if window != "" {
			return Window, nil
		}
	}
	return Deny, nil
}

func (scripted) Show(_ context.Context, title, text, value string) error {
	next("show", title, text+"\n"+value)
	return nil
}

func (scripted) Notify(_ context.Context, title, text string, _ bool) {
	f, err := os.OpenFile(os.Getenv("HOME")+"/told", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		fmt.Fprintf(f, "%s | %s\n", title, text)
		f.Close()
	}
}

// The scripted clipboard is the file $HOME/clip.
func Clipboard() Clip { return scripted{} }

func (scripted) Read(context.Context) (string, error) {
	b, _ := os.ReadFile(os.Getenv("HOME") + "/clip")
	return string(b), nil
}

func (scripted) Write(_ context.Context, v string) error {
	return os.WriteFile(os.Getenv("HOME")+"/clip", []byte(v), 0o600)
}

func (scripted) Clear(context.Context, string) error {
	return os.WriteFile(os.Getenv("HOME")+"/clip", nil, 0o600)
}
