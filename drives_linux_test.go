//go:build !fobtest

package main

import "testing"

func TestDrivesIn(t *testing.T) {
	got := drivesIn(`/dev/sda2 / ext4 rw,relatime 0 0
/dev/sdb1 /media/sam/MY\040USB exfat rw,nosuid 0 0
/dev/sdc1 /run/media/sam/ISO iso9660 ro,nosuid 0 0
tmpfs /media/sam/fake tmpfs rw 0 0
/dev/sdd1 /mnt/stick vfat rw 0 0
/dev/sde1 /home ext4 rw 0 0
`, func(p string) (drive, error) { return drive{path: p}, nil })
	if len(got) != 2 || got[0].path != "/media/sam/MY USB" || got[1].path != "/mnt/stick" {
		t.Fatal(got)
	}
}
