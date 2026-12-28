package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"fob/internal/catalog"
	"fob/internal/prompt"
	"fob/internal/vault"
)

// loadFile reads a file to save. A file holding nothing but a key Fob recognises
// comes back as that key.
func loadFile(path string) (vault.Entry, error) {
	var e vault.Entry
	f, err := os.Open(path)
	if err != nil {
		return e, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil {
		return e, err
	} else if !st.Mode().IsRegular() {
		return e, fmt.Errorf("%s is not a file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, vault.MaxFile+1))
	if err != nil {
		return e, err
	}
	if len(b) > vault.MaxFile {
		return e, errors.New("files can be up to 1 MB")
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return e, errors.New("that file is empty")
	}
	if key := strings.TrimSpace(string(b)); catalog.Detect(key) != "" {
		e.Value = key
		return e, nil
	}
	e.SetFile(filepath.Base(path), b)
	if !e.Binary {
		e.Env = catalog.FileEnv(e.Value)
	}
	return e, nil
}

// fileName is what to call a saved file. Every project has a .env, so those are
// named after the folder they are in.
func fileName(path string) string {
	if p, err := filepath.Abs(path); err == nil {
		path = p
	}
	name := filepath.Base(path)
	if strings.HasPrefix(name, ".env") {
		name = filepath.Base(filepath.Dir(path)) + name
	}
	return slug(name)
}

// isPath reports whether what someone typed after "fob save" is a file.
func isPath(arg string) (bool, error) {
	if _, known := catalog.Get(arg); known {
		return false, nil
	}
	st, err := os.Stat(arg)
	if err == nil && st.Mode().IsRegular() {
		return true, nil
	}
	if strings.Contains(arg, "/") || strings.HasPrefix(arg, ".") {
		return false, usageErr("there is no file at %s", prompt.Clean(arg, 300))
	}
	return false, nil
}

// droppedFile returns the path if text is what a terminal types when a file is
// dragged into it.
func droppedFile(text string) (string, bool) {
	p := strings.TrimSpace(text)
	if p == "" || strings.Contains(p, "\n") {
		return "", false
	}
	if n := len(p); n > 1 && (p[0] == '\'' || p[0] == '"') && p[n-1] == p[0] {
		p = p[1 : n-1]
	} else if strings.HasPrefix(p, "file://") {
		u, err := url.Parse(p)
		if err != nil {
			return "", false
		}
		p = u.Path
	} else if _, err := os.Stat(p); err != nil { // terminals put a \ before spaces and symbols
		var b strings.Builder
		for i := 0; i < len(p); i++ {
			if p[i] == '\\' && i+1 < len(p) {
				i++
			}
			b.WriteByte(p[i])
		}
		p = b.String()
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, rest)
		}
	}
	st, err := os.Stat(p)
	return p, err == nil && filepath.IsAbs(p) && st.Mode().IsRegular()
}

// writeCopy saves a file into the current folder and never replaces another.
func writeCopy(e vault.Entry) error {
	b, err := e.Bytes()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Base(e.File), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("this folder already has a file called %s", e.File)
	} else if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

// howToUse is what a saved file looks like in a command.
func howToUse(e vault.Entry) string {
	if e.Env != "" || catalog.IsVars(e.File) {
		return "fob run --with " + e.Name + " -- COMMAND"
	}
	return "fob run --with " + e.Name + " -- COMMAND {" + e.Name + "}"
}
