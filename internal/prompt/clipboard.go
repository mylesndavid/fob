package prompt

import (
	"context"
	"errors"
)

// Clip is the desktop clipboard.
type Clip interface {
	Read(ctx context.Context) (string, error)
	Write(ctx context.Context, value string) error
	// Clear empties the clipboard, but only if it still holds value.
	Clear(ctx context.Context, value string) error
}

var ErrNoClipboard = errors.New("could not read the clipboard")
