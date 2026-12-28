//go:build fobtest

package main

import (
	"os"
	"strings"
)

// Test builds read the drives from $HOME/drives, one path per line.
func usbDrives(map[string]bool) (out []drive) {
	b, _ := os.ReadFile(os.Getenv("HOME") + "/drives")
	for _, p := range strings.Fields(string(b)) {
		if d, err := lookAt(p); err == nil {
			out = append(out, d)
		}
	}
	return out
}
