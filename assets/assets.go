// Package assets holds the files that live on the drive next to the vault.
package assets

import _ "embed"

//go:embed SKILL.md
var Skill []byte

//go:embed START-HERE.txt
var StartHere []byte

//go:embed command.sh
var Command []byte

//go:embed launcher.sh
var Launcher []byte
