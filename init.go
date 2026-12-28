package main

import (
	"context"
	"fmt"

	"fob/internal/broker"
	"fob/internal/prompt"
	"fob/internal/vault"
)

// terminal asks setup questions in a real terminal, for people without a desktop.
type terminal struct{}

func (terminal) Hidden(_ context.Context, q prompt.Ask) (string, error) {
	return q.Loop(func(title, text string) (string, error) {
		return readTTY("\n" + title + "\n\n" + text + "\n\n> ")
	})
}

func (terminal) Approve(context.Context, string, string, string) (prompt.Decision, error) {
	return prompt.Deny, prompt.ErrNoScreen
}

func (terminal) Show(context.Context, string, string, string) error { return prompt.ErrNoScreen }

func newPasscodes(tty bool) (daily, breakglass string, err error) {
	var p prompt.Prompter = prompt.Desktop()
	if tty {
		p = terminal{}
	} else {
		fmt.Println("Two password windows are opening on this computer.")
	}
	ctx := context.Background()
	if daily, err = broker.AskNew(ctx, p, vault.Daily, ""); err != nil {
		return "", "", err
	}
	breakglass, err = broker.AskNew(ctx, p, vault.Breakglass, daily)
	return daily, breakglass, err
}

func (terminal) Notify(context.Context, string, string, bool) {}
