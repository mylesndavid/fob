package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"fob/internal/prompt"
)

type drive struct {
	path  string
	bytes uint64
	items int // files already on it
	fob   bool
}

func (d drive) name() string { return prompt.Clean(filepath.Base(d.path), 40) }

func (d drive) about() string {
	switch {
	case d.fob:
		return "already a Fob; update its programs"
	case d.items == 0:
		return "empty"
	case d.items == 1:
		return "1 item on it, which stays"
	}
	return fmt.Sprintf("%d items on it, which stay", d.items)
}

func size(b uint64) string {
	switch gb := float64(b) / 1e9; {
	case gb >= 1000:
		return fmt.Sprintf("%.1f TB", gb/1000)
	case gb >= 1:
		return fmt.Sprintf("%.0f GB", gb)
	}
	return fmt.Sprintf("%.0f MB", float64(b)/1e6)
}

// lookAt describes a mounted drive. Hidden files don't count as items.
func lookAt(path string) (drive, error) {
	var fs unix.Statfs_t
	if err := unix.Statfs(path, &fs); err != nil {
		return drive{}, err
	}
	d := drive{path: path, bytes: fs.Blocks * uint64(fs.Bsize), fob: isVault(path)}
	entries, err := os.ReadDir(path)
	for _, e := range entries {
		if n := e.Name(); !strings.HasPrefix(n, ".") && n != "System Volume Information" {
			d.items++
		}
	}
	return d, err
}

// picker is the "which drive?" screen: keys go in, a picture comes out.
type picker struct {
	drives []drive
	at     int
	chosen *drive
	quit   bool
}

// update takes a fresh list of drives, keeping the same one selected.
func (p *picker) update(l []drive) {
	sort.Slice(l, func(i, j int) bool {
		if l[i].fob != l[j].fob {
			return !l[i].fob
		}
		return l[i].path < l[j].path
	})
	was := ""
	if p.at < len(p.drives) {
		was = p.drives[p.at].path
	}
	p.drives, p.at = l, 0
	for i, d := range l {
		if d.path == was {
			p.at = i
		}
	}
}

func (p *picker) press(k key) {
	switch {
	case k.name == "quit" || k.name == "esc" || k.text == "q":
		p.quit = true
	case k.name == "up" && p.at > 0:
		p.at--
	case k.name == "down" && p.at < len(p.drives)-1:
		p.at++
	case k.name == "enter" && p.at < len(p.drives):
		p.chosen = &p.drives[p.at]
	}
}

func (p *picker) view(width, height int) []string {
	w := min(width-4, 88)
	out := []string{"  " + teal + bold + "◆ Fob" + reset + dim + "  setup" + reset, ""}
	if len(p.drives) == 0 {
		return append(out, "  "+bold+"Plug in a USB drive."+reset, "  "+dim+pad("It will show up here by itself.", w)+reset, "", "  "+dim+"Esc quit"+reset)
	}
	out = append(out, "  "+bold+pad("Which USB drive should hold your keys?", w)+reset, "")
	name := min(24, w/3)
	room := max(1, height-9)
	from := max(0, min(p.at-room/2, len(p.drives)-room))
	for i := from; i < len(p.drives) && i < from+room; i++ {
		d, mark, tone := p.drives[i], "  ", ""
		if i == p.at {
			mark, tone = teal+"› ", bold
		}
		out = append(out, "  "+mark+tone+pad(d.name(), name)+reset+dim+pad(size(d.bytes), 9)+pad(d.about(), max(0, w-name-11))+reset)
	}
	return append(out, "", "  "+dim+pad("Nothing on the drive is erased.", w)+reset, "", "  "+dim+"↑↓ move   Enter choose   Esc quit"+reset)
}

// pickDrive shows the picker on the terminal itself, since standard input may be
// the installer script. New drives appear as they are plugged in.
func pickDrive() (drive, error) {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return drive{}, usageErr("no terminal to ask in. Say which drive to use, for example: fob setup /Volumes/USB")
	}
	defer unix.Close(fd)
	old, err := term.MakeRaw(fd)
	if err != nil {
		return drive{}, err
	}
	unix.Write(fd, []byte("\x1b[?1049h\x1b[?25l"))
	defer func() {
		unix.Write(fd, []byte("\x1b[?25h\x1b[?1049l"))
		term.Restore(fd, old)
	}()

	found := make(chan []drive)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		known := map[string]bool{} // asking macOS about a drive is slow, so once each
		for {
			select {
			case found <- usbDrives(known):
			case <-stop:
				return
			}
			time.Sleep(700 * time.Millisecond)
		}
	}()

	p := &picker{}
	buf := make([]byte, 256)
	for p.chosen == nil && !p.quit {
		select {
		case l := <-found:
			p.update(l)
		default:
		}
		w, h, err := term.GetSize(fd)
		if err != nil {
			w, h = 80, 24
		}
		unix.Write(fd, []byte("\x1b[H\r\n"+strings.Join(p.view(w, h-2), "\x1b[K\r\n")+"\x1b[J"))

		var ready unix.FdSet
		ready.Set(fd)
		wait := unix.NsecToTimeval(int64(200 * time.Millisecond))
		if n, err := unix.Select(fd+1, &ready, nil, nil, &wait); err != nil && err != unix.EINTR {
			return drive{}, err
		} else if n <= 0 {
			continue
		}
		n, err := unix.Read(fd, buf)
		if err != nil || n == 0 {
			return drive{}, errors.New("the terminal closed")
		}
		ks, _ := parseKeys(buf[:n])
		for _, k := range ks {
			if p.press(k); p.chosen != nil {
				break
			}
		}
	}
	if p.chosen == nil {
		return drive{}, exitError{130, "nothing was changed"}
	}
	return *p.chosen, nil
}

// setup makes a drive into a Fob, or updates the programs on one.
func setup(dir string, tty bool) error {
	if dir == "" {
		d, err := pickDrive()
		if err != nil {
			return err
		}
		dir = d.path
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	bins := ""
	if from := os.Getenv("FOB_ROOT"); from != "" && isVault(from) {
		bins = filepath.Join(from, "bin") // started from a Fob, so copy its programs
	}
	update := isVault(root)
	if update {
		os.Setenv("FOB_ROOT", root)
		if err := command("lock", nil); err != nil {
			return err
		}
		n, err := putPrograms(root, bins)
		if err != nil {
			return err
		}
		fmt.Printf("Updated %s to Fob %s, for %d kinds of computer. Your keys were not touched.\n", root, version, n)
	} else {
		if !tty && runtime.GOOS == "linux" {
			_, err := exec.LookPath("zenity")
			tty = err != nil || os.Getenv("DISPLAY")+os.Getenv("WAYLAND_DISPLAY") == ""
		}
		fmt.Printf("Setting up %s. Choose two passwords: one for every day, one for emergencies.\n", root)
		if _, err := initDrive(root, bins, tty); err != nil {
			return err
		}
		os.Setenv("FOB_ROOT", root)
		fmt.Printf("%s is now a Fob.\n", root)
	}
	if err := installCommand(); err != nil {
		return err
	}
	if update {
		fmt.Println("\nIt is locked now. Unlock it with: fob unlock")
		return nil
	}
	fmt.Print(`
Next:
  fob                 open your password manager
  fob save            save the key you just copied
  fob skill install   teach Claude Code and Codex to use your Fob

Then tell your agent: “use my fob”.
`)
	return nil
}
