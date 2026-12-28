package broker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"fob/internal/catalog"
	"fob/internal/vault"
)

// lay writes a saved file where one program can read it. Most programs only
// accept a path, so for as long as that program runs there is a real copy on this
// computer. Everything in s.Files is deleted when the program ends, when the vault
// locks, and, in case of a crash, the next time it opens.
func (s *Server) lay(e vault.Entry) (path string, remove func(), err error) {
	b, err := e.Bytes()
	if err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(s.Files, 0o700); err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp(s.Files, "")
	if err != nil {
		return "", nil, err
	}
	remove = func() { os.RemoveAll(dir) }
	path = filepath.Join(dir, e.File)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		remove()
		return "", nil, err
	}
	return path, remove, nil
}

// takes explains how a program receives this file, and fails if the command
// leaves it no way to.
func takes(e vault.Entry, argv []string) error {
	if e.Env != "" || catalog.IsVars(e.File) || strings.Contains(strings.Join(argv, "\x00"), "{"+e.Name+"}") {
		return nil
	}
	return fmt.Errorf("%q is a file, so write {%s} where the command needs its path, such as: fob run --with %s -- ssh -i {%s} me@example.com", e.Name, e.Name, e.Name, e.Name)
}

// give adds a file's contents to a program's variables, and its path wherever the
// command says {name}.
func (s *Server) give(e vault.Entry, argv, env []string) (_, _ []string, remove func(), err error) {
	remove = func() {}
	if catalog.IsVars(e.File) {
		vars := catalog.Vars(e.Value)
		if e.Binary || len(vars) == 0 {
			return nil, nil, nil, fmt.Errorf("%q has no NAME=value lines in it", e.Name)
		}
		for _, v := range vars {
			env = append(env, v[0]+"="+v[1])
		}
	}
	mark := "{" + e.Name + "}"
	if e.Env == "" && !strings.Contains(strings.Join(argv, "\x00"), mark) {
		return argv, env, remove, nil
	}
	path, remove, err := s.lay(e)
	if err != nil {
		return nil, nil, nil, err
	}
	if e.Env != "" {
		env = append(env, e.Env+"="+path)
	}
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = strings.ReplaceAll(a, mark, path)
	}
	return out, env, remove, nil
}

var errNotText = errors.New("that file isn’t text; open “fob” and press s to save a copy of it")
