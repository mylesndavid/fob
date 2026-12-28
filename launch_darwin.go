//go:build !fobtest

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"fob/internal/prompt"
)

const launchLabel = "local.fob.unlock"

func launchPlist(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", launchLabel+".plist")
}

// askOnPlugIn has macOS run Fob.app whenever a drive is mounted. It does
// nothing if no Fob is plugged in or it is already unlocked.
//
// It must start the program itself, not the "fob" script: macOS refuses to let a
// background script read a USB drive, but asks the person about a program. Using
// Fob.app for this means updating Fob does not make macOS ask again.
func askOnPlugIn(home string) error {
	program, err := prompt.App()
	if err != nil {
		return err
	}
	p := launchPlist(home)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s</string><string>plugged</string></array>
<key>StartOnMount</key><true/>
<key>AbandonProcessGroup</key><true/>
</dict></plist>
`, launchLabel, program)
	if err := os.WriteFile(p, []byte(plist), 0o644); err != nil {
		return err
	}
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	exec.Command("/bin/launchctl", "bootout", domain+"/"+launchLabel).Run()
	if out, err := exec.Command("/bin/launchctl", "bootstrap", domain, p).CombinedOutput(); err != nil {
		return fmt.Errorf("could not set up asking on plug-in: %s", out)
	}
	fmt.Println("Your password window will now open whenever you plug the Fob in.")
	fmt.Println("The first time, macOS asks whether Fob may read removable volumes. Click Allow.")
	return nil
}

func stopAskingOnPlugIn(home string) error {
	exec.Command("/bin/launchctl", "bootout", fmt.Sprintf("gui/%d/%s", os.Getuid(), launchLabel)).Run()
	if err := os.Remove(launchPlist(home)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
