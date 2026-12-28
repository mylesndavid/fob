// Package prompt asks the human things through a channel the agent cannot use.
//
// Agents run commands and read their output, so nothing here goes through the
// calling terminal: questions appear as windows on the desktop.
package prompt

import (
	"context"
	"errors"
	"strings"
	"unicode"
)

type Decision int

const (
	Deny Decision = iota
	Once
	Window // allow this kind of request for a while
)

var (
	ErrCancelled = errors.New("cancelled by the person at the computer")
	ErrTimeout   = errors.New("nobody answered the prompt in time")
	ErrNoScreen  = errors.New("no desktop is available to show a prompt")
)

type Prompter interface {
	// Hidden asks for a password or secret without echoing it.
	Hidden(ctx context.Context, q Ask) (string, error)
	// Approve asks to allow something. If window is empty, only "once" is offered.
	Approve(ctx context.Context, title, text, window string) (Decision, error)
	// Show displays a secret to the human only.
	Show(ctx context.Context, title, text, value string) error
	// Notify shows a short message that goes away by itself. bad marks a problem.
	// It returns once the message is gone; failing to show it is not an error.
	Notify(ctx context.Context, title, text string, bad bool)
}

// Clean makes untrusted text safe to place on one line of a prompt: no line
// breaks to fake extra fields, no control or direction-changing characters.
func Clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return '\uFFFD'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > max {
		half := max / 2
		return string(r[:half]) + " …[SHORTENED]… " + string(r[len(r)-half:])
	}
	return s
}
