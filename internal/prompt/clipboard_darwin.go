//go:build !fobtest

package prompt

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

type pasteboard struct{ name string }

func Clipboard() Clip { return pasteboard{"general"} }

func (p pasteboard) Read(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/pbpaste", "-pboard", p.name, "-Prefer", "txt")
	cmd.Env = []string{"LC_CTYPE=UTF-8"}
	b, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoClipboard, err)
	}
	return string(b), nil
}

func (p pasteboard) Write(ctx context.Context, value string) error {
	if p.name == "general" && copyConcealed(ctx, value) == nil {
		return nil
	}
	return p.set(ctx, value)
}

func (p pasteboard) set(ctx context.Context, value string) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/pbcopy", "-pboard", p.name)
	cmd.Env = []string{"LC_CTYPE=UTF-8"}
	cmd.Stdin = strings.NewReader(value)
	return cmd.Run()
}

func (p pasteboard) Clear(ctx context.Context, value string) error {
	if now, err := p.Read(ctx); err != nil || now != value {
		return err
	}
	return p.set(ctx, "")
}
