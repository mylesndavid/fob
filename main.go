// Fob: an encrypted USB keyring that AI agents can use but not read.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"fob/assets"
	"fob/internal/broker"
	"fob/internal/catalog"
	"fob/internal/prompt"
	"fob/internal/report"
	"fob/internal/vault"
)

var version = "0.7.0"

const usage = `Fob: an encrypted USB keyring that AI agents can use but not read.

  fob                             open your password manager

Use keys
  fob unlock                      open the password window (once per plug-in)
  fob status | list | services
  fob http KEY METHOD PATH [-d DATA] [-H "Name: value"] [-i] --why "..."
  fob run --with KEY[,KEY] --why "..." -- COMMAND ...
                                  .env files give COMMAND their variables; for other
                                  files write {KEY} where COMMAND needs the path
  fob test KEY                    check that a key still works
  fob lock                        or just pull out the drive

Manage keys
  fob save                        save the key you just copied, in one step
  fob save FILE                   save a whole file: .env, .pem, .json, anything up to 1 MB
  fob save SERVICE [options]      the same as: fob add SERVICE --clipboard
  fob add SERVICE [--breakglass] [--name N] [--account WHO] [--note TEXT]
          [--host H] [--auth bearer|basic|header:NAME|query:NAME]
          [--env VAR] [--ask always]
          [--clipboard | --file PATH | --stdin]   (default: paste in a window)
  fob rotate KEY [--clipboard | --file PATH | --stdin]
  fob copy KEY                    to your clipboard for 30 seconds (asks your password)
  fob reveal KEY                  show it to you, on screen only
  fob remove KEY
  fob move KEY [--breakglass]     switch a key between drawers
  fob confirm on|off              ask me before each change (off to start with)
  fob password [--breakglass]
  fob clone FOLDER                back up to a second drive
  fob log [-n 50]

Be ready
  fob checkup                     which accounts could you not take back?
  fob incident                    ordered recovery plan

Set up
  fob setup [DRIVE]               pick a USB drive to set up, or update your Fob
  fob init FOLDER [--tty]         make a drive into a Fob (does not erase it)
  fob install | uninstall         type just “fob”, and get asked on plug-in
  fob skill install               teach the agents on this computer about Fob
`

type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

func usageErr(format string, a ...any) error {
	return exitError{broker.CodeUsage, fmt.Sprintf(format, a...)}
}

func main() {
	args := os.Args[1:]
	open := len(args) == 0 && interactive()
	if !open && len(args) == 0 || !open && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		fmt.Print(usage)
		return
	}
	err := leaveDrive()
	if err == nil {
		if open {
			err = runManager()
		} else {
			err = command(args[0], args[1:])
		}
	}
	if err == nil {
		return
	}
	code := broker.CodeError
	var ee exitError
	if errors.As(err, &ee) {
		code = ee.code
	}
	if err.Error() != "" {
		fmt.Fprintln(os.Stderr, "fob:", err)
	}
	os.Exit(code)
}

// parse accepts flags before and after positional arguments, up to "--".
func parse(fs *flag.FlagSet, args []string) (pos, rest []string, err error) {
	fs.SetOutput(io.Discard)
	for i, a := range args {
		if a == "--" {
			args, rest = args[:i], args[i+1:]
			break
		}
	}
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, nil, usageErr("%v", err)
		}
		if args = fs.Args(); len(args) > 0 {
			pos, args = append(pos, args[0]), args[1:]
		}
	}
	return pos, rest, nil
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func command(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	var (
		why        = fs.String("why", "", "")
		asJSON     = fs.Bool("json", false, "")
		tty        = fs.Bool("tty", false, "")
		breakglass = fs.Bool("breakglass", false, "")
		file       = fs.String("file", "", "")
		stdin      = fs.Bool("stdin", false, "")
		clipboard  = fs.Bool("clipboard", false, "")
	)
	switch cmd {
	case "__daemon":
		if len(args) != 1 {
			return usageErr("internal command")
		}
		return daemon(args[0])
	case "version", "--version":
		fmt.Println("fob", version)
		return nil
	case "services":
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "SERVICE\tSENT ONLY TO\tFOR PROGRAMS\tKEEP IN BREAK-GLASS")
		for _, s := range catalog.All() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.ID, dash(strings.Join(s.Hosts, ",")), dash(s.Env), dash(s.Root))
		}
		return w.Flush()
	case "init":
		bins := fs.String("bins", "", "")
		pos, _, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usageErr("which folder? For example: fob init /Volumes/FOB")
		}
		n, err := initDrive(pos[0], *bins, *tty)
		if err != nil {
			return err
		}
		fob := filepath.Join(pos[0], "fob")
		fmt.Printf("%s is now a Fob, with programs for %d platforms.\n\nNext:\n  sh %q install\n  sh %q add google --breakglass\n  sh %q checkup\n", pos[0], n, fob, fob, fob)
		return nil
	case "setup":
		pos, _, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) > 1 {
			return usageErr("which one drive? For example: fob setup /Volumes/USB")
		}
		return setup(strings.Join(pos, ""), *tty)
	case "skill":
		if len(args) != 1 || args[0] != "install" {
			return usageErr("did you mean: fob skill install")
		}
		return installSkill()

	case "status":
		if _, _, err := parse(fs, args); err != nil {
			return err
		}
		return status(*asJSON)
	case "unlock":
		plugged := fs.Bool("plugged-in", false, "")
		if _, _, err := parse(fs, args); err != nil {
			return err
		}
		if *plugged {
			return openVault("", "plugged in")
		}
		return unlock(*tty)
	case "lock":
		_, err := call(broker.Request{Op: "lock"}, nil)
		var ee exitError
		if err != nil && !(errors.As(err, &ee) && ee.code == broker.CodeLocked) {
			return err
		}
		fmt.Println("Locked.")
		return nil
	case "list":
		if _, _, err := parse(fs, args); err != nil {
			return err
		}
		return show(*asJSON)

	case "install":
		return installCommand()
	case "uninstall":
		return uninstallCommand()
	case "confirm":
		if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
			return usageErr("say: fob confirm on, or: fob confirm off")
		}
		if _, err := call(broker.Request{Op: "confirm", On: args[0] == "on"}, nil); err != nil {
			return err
		}
		fmt.Println(map[string]string{
			"on":  "Fob will ask you before each change, and lock after 30 minutes without use.",
			"off": "Fob will not ask again until you next plug it in.",
		}[args[0]])
		return nil
	case "move":
		pos, _, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usageErr("which key? See: fob list")
		}
		to := vault.Daily
		if *breakglass {
			to = vault.Breakglass
		}
		if _, err := call(broker.Request{Op: "move", Name: pos[0], Drawer: to}, nil); err != nil {
			return err
		}
		fmt.Printf("Moved %q to the %s drawer.\n", pos[0], to)
		return nil

	case "add", "save":
		var hosts list
		fs.Var(&hosts, "host", "")
		name := fs.String("name", "", "")
		auth := fs.String("auth", "", "")
		env := fs.String("env", "", "")
		ask := fs.String("ask", "", "")
		account := fs.String("account", "", "")
		note := fs.String("note", "", "")
		pos, _, err := parse(fs, args)
		if err != nil {
			return err
		}
		if cmd == "save" && len(pos) == 0 && fs.NFlag() == 0 {
			return save()
		}
		if len(pos) != 1 {
			return usageErr("which service? See: fob services")
		}
		var given vault.Entry // read here, not in the background, so macOS asks about folders at most once
		service := pos[0]
		if cmd == "save" && *file == "" {
			yes, err := isPath(service)
			if err != nil {
				return err
			}
			if yes {
				*file, service = service, ""
			} else {
				*clipboard = true
			}
		}
		if *file != "" {
			if *stdin || *clipboard {
				return usageErr("use only one of --clipboard, --file and --stdin")
			}
			if given, err = loadFile(*file); err != nil {
				return err
			}
			switch {
			case service == "" && given.File == "":
				service = catalog.Detect(given.Value)
			case service == "":
				service = catalog.SavedFile
				if *name == "" {
					*name = fileName(*file)
				}
			case !given.Binary && !catalog.IsVars(given.File) && !strings.Contains(strings.TrimSpace(given.Value), "\n"):
				given = vault.Entry{Value: given.Value} // one line is a key that happens to be in a file
			}
		}
		s, known := catalog.Get(service)
		e := s.Entry()
		e.Account, e.Note = *account, *note
		if *breakglass {
			// These are usually passwords and codes, so nothing is sendable by default.
			e.Drawer, e.Name, e.Hosts, e.Env, e.Ask = vault.Breakglass, s.ID+"-owner", nil, "", "always"
		}
		if *name != "" {
			e.Name = *name
		}
		if len(hosts) > 0 {
			e.Hosts = hosts
		}
		if *auth != "" {
			t, n, _ := strings.Cut(*auth, ":")
			e.Auth = vault.Auth{Type: t, Name: n}
		}
		if *env != "" {
			e.Env = *env
		}
		if *ask != "" {
			e.Ask = *ask
		}
		if !known && !*breakglass && len(hosts) == 0 && *env == "" {
			e.Hosts = []string{catalog.Anywhere}
		}
		if given.File != "" {
			e.File, e.Binary, e.Hosts, e.Auth = given.File, given.Binary, hosts, vault.Auth{}
			if e.Env = *env; e.Env == "" {
				e.Env = given.Env
			}
		}
		e.Value = given.Value
		req := broker.Request{Op: "add", Entry: &e}
		if err := source(&req, "", *stdin, *clipboard); err != nil {
			return err
		}
		if _, err := call(req, nil); err != nil {
			return err
		}
		fmt.Printf("Saved %q in the %s drawer.\n", e.Name, e.Drawer)
		if given.File != "" && e.Drawer == vault.Daily {
			fmt.Println("Use it with:", howToUse(e))
		}
		if *file != "" {
			fmt.Printf("The original is still at %s. Delete it once you have a backup of this drive.\n", *file)
		}
		return nil
	case "rotate", "remove", "reveal", "copy", "test":
		pos, _, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usageErr("which key? See: fob list")
		}
		if cmd == "test" {
			return test(pos[0])
		}
		req := broker.Request{Op: cmd, Name: pos[0], Why: *why}
		if cmd == "rotate" {
			if err := source(&req, *file, *stdin, *clipboard); err != nil {
				return err
			}
		}
		if _, err := call(req, nil); err != nil {
			return err
		}
		fmt.Println(map[string]string{
			"rotate": "Replaced. Now revoke the old one where it was made.",
			"remove": "Removed from the drive. It still works until you revoke it where it was made.",
			"reveal": "Shown on screen.",
			"copy":   "Copied. Your clipboard clears in 30 seconds.",
		}[cmd])
		return nil

	case "http":
		var headers list
		fs.Var(&headers, "H", "")
		data := fs.String("d", "", "")
		include := fs.Bool("i", false, "")
		pos, _, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 3 {
			return usageErr("expected: fob http KEY METHOD PATH")
		}
		return doHTTP(pos[0], pos[1], pos[2], headers, *data, *include, *why)
	case "run":
		var with list
		fs.Var(&with, "with", "")
		pos, rest, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) > 0 || len(rest) == 0 || len(with) == 0 {
			return usageErr("expected: fob run --with KEY -- COMMAND ...")
		}
		dir, err := os.Getwd()
		if err != nil {
			return err
		}
		return stream(broker.Request{Op: "run", Names: strings.Split(with.String(), ","), Argv: rest, Path: dir, Env: os.Environ(), Why: *why}, true)

	case "log":
		n := fs.Int("n", 50, "")
		if _, _, err := parse(fs, args); err != nil {
			return err
		}
		return history(*n, *asJSON)
	case "checkup", "incident":
		if _, _, err := parse(fs, args); err != nil {
			return err
		}
		l, err := listing()
		if err != nil {
			return err
		}
		if cmd == "incident" {
			fmt.Print(report.Incident(l.Entries, time.Now()))
			return nil
		}
		gaps := report.Checkup(l.Entries, l.Config, time.Now())
		for i, g := range gaps {
			fmt.Printf("%d. %s\n\n", i+1, g)
		}
		if len(gaps) == 0 {
			fmt.Println("No gaps found. You could take back every account on this drive.")
		} else {
			fmt.Printf("%d to fix, most important first.\n", len(gaps))
		}
		return nil
	case "clone":
		pos, _, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usageErr("where to? For example: fob clone /Volumes/BACKUP")
		}
		dest, err := filepath.Abs(pos[0])
		if err != nil {
			return err
		}
		if _, err := call(broker.Request{Op: "clone", Path: dest}, nil); err != nil {
			return err
		}
		fmt.Println("Backup made and checked. Keep it somewhere other than with this drive.")
		return nil
	case "password":
		if _, _, err := parse(fs, args); err != nil {
			return err
		}
		d := vault.Daily
		if *breakglass {
			d = vault.Breakglass
		}
		if _, err := call(broker.Request{Op: "password", Drawer: d}, nil); err != nil {
			return err
		}
		fmt.Println("Passcode changed. Backups still open with the old one until you run fob clone again.")
		return nil
	}
	return usageErr("unknown command %q. See: fob help", cmd)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func source(req *broker.Request, file string, stdin, clipboard bool) error {
	if (file != "" && stdin) || (clipboard && (file != "" || stdin)) {
		return usageErr("use only one of --clipboard, --file and --stdin")
	}
	req.Clipboard = clipboard
	if file != "" {
		e, err := loadFile(file)
		req.Entry = &e
		return err
	}
	if stdin {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(b)) == 0 {
			return usageErr("nothing was piped in")
		}
		if req.Entry == nil {
			req.Entry = &vault.Entry{}
		}
		req.Entry.Value = string(b)
	}
	return nil
}

// --- finding the drive and the background process ---

func isVault(dir string) bool { _, err := vault.ReadID(dir); return err == nil }

func findRoot() (string, error) {
	if r := os.Getenv("FOB_ROOT"); r != "" {
		if isVault(r) {
			return filepath.Abs(r)
		}
		return "", fmt.Errorf("%s has not been set up yet; run: fob init", r)
	}
	if exe, err := os.Executable(); err == nil {
		for _, d := range []string{filepath.Dir(exe), filepath.Dir(filepath.Dir(exe))} {
			if isVault(d) {
				return d, nil
			}
		}
	}
	var found []string
	for _, g := range []string{"/Volumes/*", "/media/*/*", "/run/media/*/*", "/mnt/*"} {
		m, _ := filepath.Glob(g)
		for _, d := range m {
			if isVault(d) {
				found = append(found, d)
			}
		}
	}
	switch len(found) {
	case 0:
		return "", exitError{broker.CodeLocked, "no Fob is plugged in"}
	case 1:
		return found[0], nil
	}
	return "", usageErr("more than one Fob is plugged in (%s); set FOB_ROOT to choose", strings.Join(found, ", "))
}

func runDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	d := filepath.Join(home, ".fob", "run")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	st, err := os.Lstat(d)
	if err != nil {
		return "", err
	}
	if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return "", fmt.Errorf("%s belongs to someone else", d)
	}
	return d, os.Chmod(d, 0o700)
}

func socket(root string) (string, error) {
	id, err := vault.ReadID(root)
	if err != nil {
		return "", err
	}
	d, err := runDir()
	return filepath.Join(d, id+".sock"), err
}

func dial() (net.Conn, error) {
	root, err := findRoot()
	if err != nil {
		return nil, err
	}
	sock, err := socket(root)
	if err != nil {
		return nil, err
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		return nil, exitError{broker.CodeLocked, "the Fob is locked; run: fob unlock"}
	}
	return c, nil
}

// localCopy puts this program in a private folder on this computer and returns
// its path. Code running straight off the drive freezes when the drive is pulled.
func localCopy() (string, error) {
	d, err := runDir()
	if err != nil {
		return "", err
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if filepath.Dir(exe) == d {
		return exe, nil
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	bin := filepath.Join(d, "fob-"+hex.EncodeToString(sum[:6]))
	if old, err := os.ReadFile(bin); err == nil && bytes.Equal(old, b) {
		return bin, nil
	}
	tmp := fmt.Sprintf("%s.%d", bin, os.Getpid())
	if err := os.WriteFile(tmp, b, 0o700); err != nil {
		return "", err
	}
	return bin, os.Rename(tmp, bin)
}

// leaveDrive restarts this command from its local copy if it is on a Fob.
func leaveDrive() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	root := filepath.Dir(filepath.Dir(exe))
	if !isVault(root) {
		return nil
	}
	bin, err := localCopy()
	if err != nil {
		return fmt.Errorf("could not copy Fob to this computer: %w", err)
	}
	env := os.Environ()
	if os.Getenv("FOB_ROOT") == "" {
		env = append(env, "FOB_ROOT="+root)
	}
	return syscall.Exec(bin, os.Args, env)
}

func startDaemon(root string) error {
	bin, err := localCopy()
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, "__daemon", root)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	for _, k := range []string{"HOME", "USER", "LANG", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func daemon(root string) error {
	broker.Harden()
	// These could make a hostile certificate authority look trusted.
	for _, k := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "GODEBUG"} {
		os.Unsetenv(k)
	}
	sock, err := socket(root)
	if err != nil {
		return err
	}
	if c, err := net.Dial("unix", sock); err == nil {
		c.Close()
		return nil // already running
	}
	os.Remove(sock)
	syscall.Umask(0o077)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	s := broker.NewServer(root, prompt.Desktop())
	s.Files = strings.TrimSuffix(sock, ".sock") + "-files"
	s.Serve(ln)
	return nil
}

// --- talking to the background process ---

func call(req broker.Request, onFrame func(broker.Frame) error) (int, error) {
	if req.Op != "status" && req.Op != "lock" {
		if err := ensureUnlocked(); err != nil {
			return 0, err
		}
	}
	c, err := dial()
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return exchange(c, req, onFrame, nil)
}

func exchange(c net.Conn, req broker.Request, onFrame func(broker.Frame) error, started func(*json.Encoder)) (int, error) {
	enc := json.NewEncoder(c)
	if err := enc.Encode(req); err != nil {
		return 0, err
	}
	if started != nil {
		started(enc)
	}
	dec := json.NewDecoder(c)
	for {
		var f broker.Frame
		if err := dec.Decode(&f); err != nil {
			return 0, exitError{broker.CodeLocked, "the Fob locked or was unplugged"}
		}
		switch f.T {
		case "exit":
			return f.Code, nil
		case "fail":
			return 0, exitError{f.Code, f.Msg}
		case "out":
			if _, err := os.Stdout.Write(f.Data); err != nil {
				return 0, err
			}
		case "err":
			os.Stderr.Write(f.Data)
		default:
			if onFrame != nil {
				if err := onFrame(f); err != nil {
					return 0, err
				}
			}
		}
	}
}

func stream(req broker.Request, input bool) error {
	if err := ensureUnlocked(); err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.Close()
	code, err := exchange(c, req, nil, func(enc *json.Encoder) {
		if !input {
			return
		}
		go func() {
			buf := make([]byte, 32<<10)
			for {
				n, err := os.Stdin.Read(buf)
				if n > 0 && enc.Encode(broker.Frame{T: "in", Data: buf[:n]}) != nil {
					return
				}
				if err != nil {
					enc.Encode(broker.Frame{T: "eof"})
					return
				}
			}
		}()
	})
	if err == nil && code != 0 {
		return exitError{code, ""}
	}
	return err
}

func unlock(tty bool) error {
	pass := ""
	if tty {
		var err error
		if pass, err = readTTY("Everyday password: "); err != nil {
			return err
		}
	}
	if err := openVault(pass, "fob unlock"); err != nil {
		return err
	}
	fmt.Println("Unlocked until you pull out the drive.")
	return nil
}

func openVault(pass, why string) error {
	root, err := findRoot()
	if err != nil {
		return err
	}
	if err := ensureDaemon(root); err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = exchange(c, broker.Request{Op: "unlock", Pass: pass, Why: why}, nil, nil)
	return err
}

func ensureDaemon(root string) error {
	if c, err := dial(); err == nil {
		c.Close()
		return nil
	}
	if err := startDaemon(root); err != nil {
		return err
	}
	for i := 0; i < 100; i++ {
		if c, err := dial(); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("the background process did not start")
}

func ensureUnlocked() error {
	var st broker.Status
	_, err := call(broker.Request{Op: "status"}, func(f broker.Frame) error { return json.Unmarshal(f.JSON, &st) })
	if err == nil && st.Unlocked {
		return nil
	}
	fmt.Fprintln(os.Stderr, "fob: locked, so a password window is opening")
	// Say what is asking. Arguments can hold private data, so only name the command.
	return openVault("", strings.Join(append([]string{"fob"}, os.Args[1:min(len(os.Args), 2)]...), " "))
}

func save() error {
	var s broker.Saved
	if _, err := call(broker.Request{Op: "save"}, func(f broker.Frame) error { return json.Unmarshal(f.JSON, &s) }); err != nil {
		return err
	}
	if s.Already {
		fmt.Printf("You already had this one, as %q. Clipboard cleared.\n", s.Name)
		return nil
	}
	fmt.Printf("Saved your %s key as %q. Clipboard cleared.\n", s.Service, s.Name)
	if s.Another {
		fmt.Printf("You have another %s key too. If this one replaces it, remove the old one: fob list\n", s.Service)
	}
	return nil
}

func status(asJSON bool) error {
	var st broker.Status
	_, err := call(broker.Request{Op: "status"}, func(f broker.Frame) error { return json.Unmarshal(f.JSON, &st) })
	if err != nil {
		root, rerr := findRoot()
		if rerr != nil {
			return rerr
		}
		st = broker.Status{Root: root}
	}
	if asJSON {
		return printJSON(st)
	}
	if !st.Unlocked {
		fmt.Printf("Locked. Fob found at %s. Run: fob unlock\n", st.Root)
		return exitError{broker.CodeLocked, ""}
	}
	until := "Stays open until you pull out the drive or the computer sleeps."
	if st.Confirm {
		until = "Asks before each change. Locks after " + strings.TrimSuffix(st.LocksAfter, "0s") + " without use."
	}
	fmt.Printf("Unlocked at %s, keys: %d. %s\n", st.Root, st.Keys, until)
	warn(st.Warnings)
	return nil
}

func warn(ws []string) {
	for _, w := range ws {
		fmt.Fprintln(os.Stderr, "fob: warning:", w)
	}
}

func printJSON(x any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(x)
}

func listing() (broker.Listing, error) {
	var l broker.Listing
	var cfg vault.Config
	n := 0
	_, err := call(broker.Request{Op: "list"}, func(f broker.Frame) error {
		n++
		if n == 1 {
			return json.Unmarshal(f.JSON, &cfg)
		}
		return json.Unmarshal(f.JSON, &l)
	})
	l.Config = cfg
	warn(l.Warnings)
	return l, err
}

func show(asJSON bool) error {
	l, err := listing()
	if err != nil {
		return err
	}
	if asJSON {
		if l.Entries == nil {
			l.Entries = []vault.Entry{}
		}
		return printJSON(l)
	}
	if len(l.Entries) == 0 {
		fmt.Println("No keys yet. Add one with: fob add github")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "KEY\tDRAWER\tWEBSITES\tFOR PROGRAMS\tEACH USE\tACCOUNT\tNOTE")
	for _, e := range l.Entries {
		asks := "-"
		if e.Drawer == vault.Breakglass {
			asks = "password"
		} else if e.Ask == "always" {
			asks = "asks"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.Name, e.Drawer, dash(places(e)), dash(programs(e)), asks, dash(prompt.Clean(e.Account, 60)), dash(prompt.Clean(e.Note, 80)))
	}
	return w.Flush()
}

// programs says how a program receives this entry.
func programs(e vault.Entry) string {
	switch {
	case e.File == "" || e.Env != "":
		return e.Env
	case catalog.IsVars(e.File):
		return "its variables"
	}
	return "{" + e.Name + "}"
}

func places(e vault.Entry) string {
	if s := strings.Join(e.Hosts, ","); s != catalog.Anywhere {
		return s
	}
	return "anywhere"
}

func history(n int, asJSON bool) error {
	var evs []vault.Event
	if _, err := call(broker.Request{Op: "log"}, func(f broker.Frame) error { return json.Unmarshal(f.JSON, &evs) }); err != nil {
		return err
	}
	if n > 0 && len(evs) > n {
		evs = evs[len(evs)-n:]
	}
	if asJSON {
		return printJSON(evs)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, e := range evs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.Action, dash(e.Key), e.Result, e.Detail)
	}
	return w.Flush()
}

func doHTTP(key, method, url string, headers []string, data string, include bool, why string) error {
	req := broker.Request{Op: "http", Name: key, Method: method, URL: url, Why: why}
	var err error
	switch {
	case data == "-":
		req.Body, err = io.ReadAll(os.Stdin)
	case strings.HasPrefix(data, "@"):
		req.Body, err = os.ReadFile(data[1:])
	default:
		req.Body = []byte(data)
	}
	if err != nil {
		return err
	}
	typed := false
	for _, h := range headers {
		n, v, ok := strings.Cut(h, ":")
		if !ok {
			return usageErr("header %q needs the form “Name: value”", h)
		}
		typed = typed || strings.EqualFold(n, "Content-Type")
		req.Headers = append(req.Headers, broker.Header{Name: strings.TrimSpace(n), Value: strings.TrimSpace(v)})
	}
	if t := bytes.TrimSpace(req.Body); len(t) > 0 && !typed {
		ct := "application/x-www-form-urlencoded"
		if t[0] == '{' || t[0] == '[' {
			ct = "application/json"
		}
		req.Headers = append(req.Headers, broker.Header{Name: "Content-Type", Value: ct})
	}
	var res broker.HTTPResult
	code, err := call(req, func(f broker.Frame) error {
		if err := json.Unmarshal(f.JSON, &res); err != nil {
			return err
		}
		if include {
			fmt.Printf("%s %d\n", res.Proto, res.Status)
			for _, h := range res.Headers {
				fmt.Printf("%s: %s\n", h.Name, h.Value)
			}
			fmt.Println()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return exitError{code, fmt.Sprintf("HTTP %d", res.Status)}
	}
	return nil
}

func test(name string) error {
	l, err := listing()
	if err != nil {
		return err
	}
	for _, e := range l.Entries {
		if e.Name != name {
			continue
		}
		s, _ := catalog.Get(e.Service)
		if s.Check == "" || len(e.Hosts) == 0 || e.Hosts[0] == catalog.Anywhere {
			return fmt.Errorf("Fob does not know a harmless way to test %q", name)
		}
		var h []string
		if e.Service == "anthropic" {
			h = append(h, "anthropic-version: 2023-06-01")
		}
		return doHTTP(name, "GET", s.Check, h, "", false, "Check that this key still works")
	}
	return fmt.Errorf("no such key: %q", name)
}

// --- setup ---

func readTTY(label string) (string, error) {
	t, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("--tty needs a real terminal")
	}
	defer t.Close()
	fmt.Fprint(t, label)
	b, err := term.ReadPassword(int(t.Fd()))
	fmt.Fprintln(t)
	return string(b), err
}

func initDrive(dir, bins string, tty bool) (programs int, err error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return 0, err
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return 0, fmt.Errorf("%s is not a folder", root)
	}
	if isVault(root) {
		return 0, errors.New("this is already a Fob")
	}
	if _, err := os.Stat(filepath.Join(root, "keys")); err == nil {
		return 0, errors.New("there is already a “keys” folder here; use an empty drive")
	}
	daily, bg, err := newPasscodes(tty)
	if err != nil {
		return 0, err
	}
	if programs, err = putPrograms(root, bins); err != nil {
		return 0, err
	}
	return programs, vault.Create(root, daily, bg)
}

// putPrograms copies Fob itself onto a drive: this program, any others built with
// it, and the files that explain the drive. It returns how many programs it wrote.
func putPrograms(root, bins string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	if bins == "" {
		bins = filepath.Dir(exe)
	}
	files := map[string][]byte{"SKILL.md": assets.Skill, "START-HERE.txt": assets.StartHere, "fob": assets.Launcher}
	programs, _ := filepath.Glob(filepath.Join(bins, "fob-*-*"))
	sources := map[string]string{}
	for _, p := range programs {
		sources[filepath.Base(p)] = p
	}
	sources[fmt.Sprintf("fob-%s-%s", runtime.GOOS, runtime.GOARCH)] = exe
	for name, src := range sources {
		b, err := os.ReadFile(src)
		if err != nil {
			return 0, err
		}
		files[filepath.Join("bin", name)] = b
	}
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		return 0, err
	}
	for name, b := range files {
		if err := replaceFile(filepath.Join(root, name), b); err != nil {
			return 0, err
		}
	}
	return len(sources), nil
}

// replaceFile swaps a file in one step, so pulling the drive halfway leaves
// either the old one or the new one.
func replaceFile(path string, b []byte) error {
	tmp := filepath.Join(filepath.Dir(path), ".new-"+filepath.Base(path))
	defer os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if got, err := os.ReadFile(tmp); err != nil || !bytes.Equal(got, b) {
		return fmt.Errorf("%s did not save correctly; the drive may be failing", path)
	}
	return os.Rename(tmp, path)
}

// installCommand adds a small script that finds the drive, so nothing secret and
// no copy of Fob itself is installed.
func installCommand() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".local", "bin")
	p := filepath.Join(dir, "fob")
	if old, err := os.ReadFile(p); err == nil && !bytes.Contains(old, []byte(`Installed by "fob install"`)) {
		return fmt.Errorf("%s is a different program, so it was left alone", p)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(p, assets.Command, 0o755); err != nil {
		return err
	}
	fmt.Println("Installed", p)
	if err := askOnPlugIn(home); err != nil {
		return err
	}
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == dir {
			return nil
		}
	}
	rc := map[string]string{"zsh": "~/.zshrc", "bash": "~/.bashrc"}[filepath.Base(os.Getenv("SHELL"))]
	if rc == "" {
		fmt.Printf("To type just “fob”, add %s to your PATH.\n", dir)
		return nil
	}
	if rc == "~/.bashrc" && runtime.GOOS == "darwin" {
		rc = "~/.bash_profile"
	}
	fmt.Printf("\nTo type just “fob”, run this once, then open a new terminal:\n  echo 'export PATH=\"$HOME/.local/bin:$PATH\"' >> %s\n", rc)
	return nil
}

func uninstallCommand() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if err := stopAskingOnPlugIn(home); err != nil {
		return err
	}
	p := filepath.Join(home, ".local", "bin", "fob")
	if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte(`Installed by "fob install"`)) {
		if err := os.Remove(p); err != nil {
			return err
		}
	}
	fmt.Println("Removed. The drive itself was not changed.")
	return nil
}

func installSkill() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	n := 0
	for _, d := range []string{".claude", ".codex", ".agents"} {
		if st, err := os.Stat(filepath.Join(home, d)); err != nil || !st.IsDir() {
			continue
		}
		p := filepath.Join(home, d, "skills", "fob")
		if err := os.MkdirAll(p, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(p, "SKILL.md"), assets.Skill, 0o644); err != nil {
			return err
		}
		fmt.Println("Installed", filepath.Join(p, "SKILL.md"))
		n++
	}
	if n == 0 {
		return errors.New("found no agent folders (~/.claude, ~/.codex or ~/.agents)")
	}
	return nil
}
