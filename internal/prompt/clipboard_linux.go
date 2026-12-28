//go:build !fobtest

package prompt

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type clipboard struct{}

func Clipboard() Clip { return clipboard{} }

func tool(paste bool) ([]string, error) {
	const wlPaste, wlCopy, xclip = "/usr/bin/wl-paste", "/usr/bin/wl-copy", "/usr/bin/xclip"
	if _, err := os.Stat(wlPaste); err == nil && os.Getenv("WAYLAND_DISPLAY") != "" {
		if paste {
			return []string{wlPaste, "--no-newline", "--type", "text"}, nil
		}
		return []string{wlCopy, "--clear"}, nil
	}
	if _, err := os.Stat(xclip); err == nil && os.Getenv("DISPLAY") != "" {
		if paste {
			return []string{xclip, "-selection", "clipboard", "-out"}, nil
		}
		return []string{xclip, "-selection", "clipboard", "-in"}, nil
	}
	return nil, fmt.Errorf("%w: install wl-clipboard or xclip", ErrNoClipboard)
}

func (clipboard) Read(ctx context.Context) (string, error) {
	argv, err := tool(true)
	if err != nil {
		return "", err
	}
	b, err := exec.CommandContext(ctx, argv[0], argv[1:]...).Output()
	if err != nil {
		return "", fmt.Errorf("%w: it may be empty", ErrNoClipboard)
	}
	return string(b), nil
}

func (clipboard) Write(ctx context.Context, value string) error {
	argv, err := tool(false)
	if err != nil {
		return err
	}
	if strings.HasSuffix(argv[0], "wl-copy") {
		argv = argv[:1]
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(value)
	return cmd.Run()
}

func (c clipboard) Clear(ctx context.Context, value string) error {
	if now, err := c.Read(ctx); err != nil || now != value {
		return err
	}
	argv, err := tool(false)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader("")
	return cmd.Run()
}
