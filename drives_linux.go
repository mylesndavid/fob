//go:build !fobtest

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// usbDrives lists the writable drives a desktop has mounted for the user.
func usbDrives(map[string]bool) []drive {
	b, _ := os.ReadFile("/proc/self/mounts")
	return drivesIn(string(b), lookAt)
}

func drivesIn(mounts string, look func(string) (drive, error)) (out []drive) {
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\134`, `\`)
	for _, l := range strings.Split(mounts, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || !strings.HasPrefix(f[0], "/dev/") || slices.Contains(strings.Split(f[3], ","), "ro") {
			continue
		}
		p := unescape.Replace(f[1])
		for _, g := range []string{"/media/*", "/media/*/*", "/run/media/*/*", "/mnt/*"} {
			if ok, _ := filepath.Match(g, p); ok {
				if d, err := look(p); err == nil {
					out = append(out, d)
				}
				break
			}
		}
	}
	return out
}
