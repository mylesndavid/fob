//go:build !fobtest

package prompt

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// dialogs are plain macOS alerts, used only if Fob.app cannot run.
type dialogs struct{}

// run sends the script over stdin, so no text or secret shows up in `ps`.
func run(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-")
	cmd.Stdin = strings.NewReader(script)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if strings.Contains(errb.String(), "-128") {
			return "", ErrCancelled
		}
		return "", fmt.Errorf("%w: %s", ErrNoScreen, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSuffix(out.String(), "\n"), nil
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

const activate = "try\ntell current application to activate\nend try\n"

func (dialogs) Hidden(ctx context.Context, q Ask) (string, error) {
	return q.Loop(func(title, text string) (string, error) { return hidden(ctx, "Fob: "+title, text) })
}

func hidden(ctx context.Context, title, text string) (string, error) {
	out, err := run(ctx, activate+fmt.Sprintf(`set r to display dialog %s with title %s default answer "" with hidden answer buttons {"Cancel", "OK"} default button "OK" cancel button "Cancel" with icon caution giving up after 180
if gave up of r then return "T"
return "K" & text returned of r`, quote(text), quote(title)))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(out, "K") {
		return "", ErrTimeout
	}
	return out[1:], nil
}

func (dialogs) Approve(ctx context.Context, title, text, window string) (Decision, error) {
	buttons := `{"Deny", "Allow once"}`
	if window != "" {
		buttons = `{"Deny", ` + quote(window) + `, "Allow once"}`
	}
	// Deny is the default, so a stray Return key never approves anything.
	out, err := run(ctx, activate+fmt.Sprintf(`set r to display dialog %s with title %s buttons %s default button "Deny" with icon caution giving up after 120
if gave up of r then return "T"
return button returned of r`, quote(text), quote(title), buttons))
	switch {
	case err != nil:
		return Deny, err
	case out == "T":
		return Deny, ErrTimeout
	case out == "Allow once":
		return Once, nil
	case window != "" && out == window:
		return Window, nil
	}
	return Deny, nil
}

func (dialogs) Show(ctx context.Context, title, text, value string) error {
	_, err := run(ctx, activate+fmt.Sprintf(`display dialog %s with title %s default answer %s buttons {"Done"} default button "Done" giving up after 120
return ""`, quote(text), quote(title), quote(value)))
	return err
}

func (dialogs) Notify(ctx context.Context, title, text string, _ bool) {
	run(ctx, "display notification "+quote(text)+" with title "+quote(title))
}
