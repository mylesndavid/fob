//go:build !fobtest

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
)

// usbDrives lists writable external drives. known remembers what macOS said about
// each mount, and forgets it once the drive is gone.
func usbDrives(known map[string]bool) []drive {
	paths, _ := filepath.Glob("/Volumes/*")
	var out []drive
	here := map[string]bool{}
	for _, p := range paths {
		if st, err := os.Lstat(p); err != nil || !st.IsDir() { // the startup disk is a link
			continue
		}
		here[p] = true
		if _, asked := known[p]; !asked {
			known[p] = external(p)
		}
		if known[p] {
			if d, err := lookAt(p); err == nil {
				out = append(out, d)
			}
		}
	}
	for p := range known {
		if !here[p] {
			delete(known, p)
		}
	}
	return out
}

func external(path string) bool {
	plist, err := exec.Command("/usr/sbin/diskutil", "info", "-plist", path).Output()
	if err != nil {
		return false
	}
	cmd := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", "-")
	cmd.Stdin = bytes.NewReader(plist)
	b, err := cmd.Output()
	var d struct {
		BusProtocol, MountPoint                                  string
		Internal, RemovableMediaOrExternalDevice, WritableVolume bool
	}
	if err != nil || json.Unmarshal(b, &d) != nil {
		return false
	}
	// An SD card in a built-in slot counts as internal but removable.
	return d.MountPoint == path && d.WritableVolume && d.RemovableMediaOrExternalDevice && d.BusProtocol != "Disk Image"
}
