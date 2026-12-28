// Package broker is the background process that holds an unlocked vault and uses
// secrets on an agent's behalf. Locking ends the process, so nothing lingers.
package broker

import (
	"encoding/json"

	"fob/internal/vault"
)

type Header struct{ Name, Value string }

// Request is the first message on a connection.
type Request struct {
	Op     string
	Name   string   `json:",omitempty"`
	Names  []string `json:",omitempty"`
	Drawer string   `json:",omitempty"`
	Pass   string   `json:",omitempty"`
	Why    string   `json:",omitempty"`
	Path   string   `json:",omitempty"`

	Clipboard bool `json:",omitempty"` // take the new value from the clipboard
	On        bool `json:",omitempty"`

	Token string `json:",omitempty"` // proves the password was typed; see session.go

	Method  string   `json:",omitempty"`
	URL     string   `json:",omitempty"`
	Headers []Header `json:",omitempty"`
	Body    []byte   `json:",omitempty"`

	Argv []string `json:",omitempty"`
	Env  []string `json:",omitempty"`

	Entry *vault.Entry `json:",omitempty"`
}

// Frame is every message after that, in both directions.
type Frame struct {
	T    string          // out, err, result, exit, fail; client sends in, eof
	Data []byte          `json:",omitempty"`
	JSON json.RawMessage `json:",omitempty"`
	Code int             `json:",omitempty"`
	Msg  string          `json:",omitempty"`
}

// Exit codes, so an agent can tell "no" from "broken".
const (
	CodeError  = 1
	CodeUsage  = 2
	CodeDenied = 3
	CodeLocked = 4
)

type Status struct {
	Unlocked   bool     `json:"unlocked"`
	Root       string   `json:"root,omitempty"`
	Keys       int      `json:"keys,omitempty"`
	Confirm    bool     `json:"asks_before_changes"`
	LocksAfter string   `json:"locks_after_idle,omitempty"`
	LocksAt    string   `json:"locks_at_latest,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

type Listing struct {
	Entries  []vault.Entry `json:"keys"`
	Config   vault.Config  `json:"-"`
	Warnings []string      `json:"warnings,omitempty"`
}

type Saved struct {
	Name, Service string
	Already       bool // this exact key was saved before
	Another       bool // the service already had a different key
}

type HTTPResult struct {
	Status  int
	Proto   string
	Headers []Header
}
