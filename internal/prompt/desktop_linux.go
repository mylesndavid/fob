//go:build !fobtest

package prompt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type desktop struct{}

func Desktop() Prompter { return desktop{} }

func run(ctx context.Context, stdin string, args ...string) (string, int, error) {
	const zenity = "/usr/bin/zenity"
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return "", 0, ErrNoScreen
	}
	if _, err := os.Stat(zenity); err != nil {
		return "", 0, fmt.Errorf("%w: install zenity", ErrNoScreen)
	}
	cmd := exec.CommandContext(ctx, zenity, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", 0, ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ee.ExitCode() == 5 {
			return "", 0, ErrTimeout
		}
		return strings.TrimSuffix(out.String(), "\n"), ee.ExitCode(), nil
	}
	return strings.TrimSuffix(out.String(), "\n"), 0, err
}

func (desktop) Hidden(ctx context.Context, q Ask) (string, error) {
	return q.Loop(func(title, text string) (string, error) { return hidden(ctx, "Fob: "+title, text) })
}

func hidden(ctx context.Context, title, text string) (string, error) {
	out, code, err := run(ctx, "", "--entry", "--hide-text", "--title="+title, "--text="+text, "--timeout=180")
	if err == nil && code != 0 {
		err = ErrCancelled
	}
	return out, err
}

func (desktop) Approve(ctx context.Context, title, text, window string) (Decision, error) {
	args := []string{"--question", "--no-markup", "--default-cancel", "--title=" + title, "--text=" + text,
		"--ok-label=Allow once", "--cancel-label=Deny", "--timeout=120"}
	if window != "" {
		args = append(args, "--extra-button="+window)
	}
	out, code, err := run(ctx, "", args...)
	switch {
	case err != nil:
		return Deny, err
	case code == 0:
		return Once, nil
	case window != "" && out == window:
		return Window, nil
	}
	return Deny, nil
}

func (desktop) Show(ctx context.Context, title, text, value string) error {
	_, _, err := run(ctx, text+"\n\n"+value+"\n", "--text-info", "--title="+title, "--timeout=120")
	return err
}

func (desktop) Notify(ctx context.Context, title, text string, _ bool) {
	exec.CommandContext(ctx, "notify-send", "--app-name=Fob", "--expire-time=4000", "--", title, text).Run()
}
