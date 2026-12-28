package broker

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"fob/internal/catalog"
	"fob/internal/prompt"
	"fob/internal/vault"
)

const maxResponse = 64 << 20

// DefaultClient ignores proxy settings from the environment and never follows
// redirects, because either could carry a secret to another host.
func DefaultClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Minute,
		Transport: &http.Transport{
			Proxy:               nil,
			ForceAttemptHTTP2:   true,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 15 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// target resolves what the agent asked for, and refuses any host the secret is
// not pinned to.
func target(e vault.Entry, raw string) (*url.URL, error) {
	if e.File != "" {
		return nil, fmt.Errorf("%q is a file; use it with “fob run --with %s -- COMMAND”", e.Name, e.Name)
	}
	if len(e.Hosts) == 0 {
		return nil, fmt.Errorf("%q is a login or is only for programs, so Fob does not send it to websites", e.Name)
	}
	anywhere := len(e.Hosts) == 1 && e.Hosts[0] == catalog.Anywhere
	if anywhere && !strings.HasPrefix(raw, "https://") {
		return nil, fmt.Errorf("%q works with any website, so give the whole address, starting with https://", e.Name)
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		raw = "https://" + e.Hosts[0] + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("that is not a valid URL")
	}
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return nil, errors.New("only plain https:// addresses are allowed")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	if anywhere && host != "" {
		u.Host, u.Fragment = host, ""
		return u, nil
	}
	for _, h := range e.Hosts {
		if host == strings.TrimSuffix(h, ":443") {
			u.Host, u.Fragment = host, ""
			return u, nil
		}
	}
	return nil, errWrongHost{e.Name, strings.Join(e.Hosts, ", "), prompt.Clean(host, 100)}
}

type errWrongHost struct{ key, allowed, host string }

func (e errWrongHost) Error() string {
	return fmt.Sprintf("refused: %q may only be sent to %s, not %s", e.key, e.allowed, e.host)
}

// Headers the caller may not set: they would replace the credential, change
// where the request goes, or disguise a write as a read.
func blockedHeader(name string, e vault.Entry) bool {
	n := http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-"))
	switch n {
	case "Authorization", "Proxy-Authorization", "Cookie", "Host", "Accept-Encoding", "Connection",
		"Transfer-Encoding", "Content-Length", "Upgrade", "Te", "Trailer", "Forwarded":
		return true
	}
	return strings.Contains(n, "Method") || strings.HasPrefix(n, "X-Forwarded") || strings.HasPrefix(n, "X-Original") ||
		strings.HasPrefix(n, "X-Rewrite") || (e.Auth.Type == "header" && n == http.CanonicalHeaderKey(e.Auth.Name))
}

func guarded(e vault.Entry, u *url.URL) bool {
	p := strings.ToLower(u.Path)
	for _, g := range e.Guard {
		if strings.Contains(p, strings.ToLower(g)) {
			return true
		}
	}
	return false
}

func (c *conn) http(v *vault.Vault) (code int, err error) {
	e, err := v.Find(c.req.Name)
	if err != nil {
		return 0, err
	}
	stored := e // opening it checks these exact rules against the sealed copy
	e = catalog.Fill(e)
	u, err := target(e, c.req.URL)
	if err != nil {
		if w := (errWrongHost{}); errors.As(err, &w) {
			c.s.tell(notice{e.Name, "Something tried to send it to " + w.host, true})
		}
		return 0, err
	}
	method := strings.ToUpper(c.req.Method)
	switch method {
	case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
	default:
		return 0, fmt.Errorf("unsupported method %q", prompt.Clean(method, 20))
	}
	req, err := http.NewRequestWithContext(c.ctx, method, u.String(), bytes.NewReader(c.req.Body))
	if err != nil {
		return 0, errors.New("that request is not valid")
	}
	req.Header.Set("User-Agent", "fob")
	for _, h := range c.req.Headers {
		if blockedHeader(h.Name, e) {
			return 0, fmt.Errorf("header %q is not allowed; Fob signs the request itself", prompt.Clean(h.Name, 60))
		}
		req.Header.Add(h.Name, h.Value)
	}

	read := (method == "GET" || method == "HEAD" || method == "OPTIONS") && len(c.req.Body) == 0
	sensitive := guarded(e, u)
	result := "failed"
	defer func() {
		if err != nil && codeFor(err) == CodeDenied {
			result = "denied"
		}
		c.recordResult(v, "http", e.Name, method+" https://"+u.Host+u.EscapedPath(), result)
	}()

	what := fmt.Sprintf("An agent wants to use “%s”.\n\n%s %s", e.Name, method, prompt.Clean(u.String(), 400))
	if len(c.req.Body) > 0 {
		what += fmt.Sprintf("\n\nSending %d bytes: %s", len(c.req.Body), prompt.Clean(string(c.req.Body), 400))
	}
	if sensitive {
		what += "\n\nCAREFUL: this can return more secrets, which the agent would see."
	}
	what += "\n\n" + c.why()

	ask := e.Ask == "always"
	if c.s.confirming() && e.Ask != "never" {
		s, known := catalog.Get(e.Service)
		ask = ask || sensitive || !read || (known && s.Ask == "always")
	}
	if ask && e.Drawer == vault.Daily {
		grant, covers := "", ""
		if !sensitive && method != "DELETE" {
			grant = strings.Join([]string{"http", e.ID, method, u.Host}, "|")
			covers = "any other " + method + " to " + u.Host + " with this key"
		}
		if err := c.approve(what, grant, covers); err != nil {
			return 0, err
		}
	}
	full, err := c.open(v, stored, what)
	if err != nil {
		return 0, err
	}

	if !ask && e.Drawer == vault.Daily { // otherwise they just saw a window about it
		doing := "Sending to "
		if read {
			doing = "Reading from "
		} else if method == "DELETE" {
			doing = "Deleting on "
		}
		c.s.tell(notice{key: e.Name, text: doing + u.Host})
	}
	secret := strings.TrimSpace(full.Value)
	full.Auth = e.Auth
	switch full.Auth.Type {
	case "header":
		req.Header.Set(full.Auth.Name, secret)
	case "basic":
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(secret)))
	case "query":
		q := req.URL.Query()
		q.Set(full.Auth.Name, secret)
		req.URL.RawQuery = q.Encode()
	default:
		req.Header.Set("Authorization", "Bearer "+secret)
	}

	out := NewRedactor(frameWriter{c, "out"}, full)
	resp, err := c.s.Client.Do(req)
	if err != nil {
		// Go's error text includes the URL, and with it any query credential.
		return 0, errors.New(out.String(err.Error()))
	}
	defer resp.Body.Close()
	result = fmt.Sprint(resp.StatusCode)

	res := HTTPResult{Status: resp.StatusCode, Proto: resp.Proto}
	for k, vs := range resp.Header {
		for _, x := range vs {
			res.Headers = append(res.Headers, Header{k, out.String(x)})
		}
	}
	sort.Slice(res.Headers, func(i, j int) bool { return res.Headers[i].Name < res.Headers[j].Name })
	if err := c.result(res); err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(resp.Body, maxResponse+1))
	if err = errors.Join(err, out.Close()); err != nil {
		return 0, errors.New(out.String(err.Error()))
	}
	if n > maxResponse {
		return 0, errors.New("the response was cut off at 64 MB")
	}
	if resp.StatusCode >= 400 {
		return CodeError, nil
	}
	return 0, nil
}

func shellQuote(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if a != "" && strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_=./:,@%+") == "" {
			out[i] = a
		} else {
			out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(out, " ")
}

func lookPath(name, dir string, env []string) (string, error) {
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			name = filepath.Join(dir, name)
		}
		return name, nil
	}
	path := ""
	for _, kv := range env {
		if s, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = s
		}
	}
	for _, d := range filepath.SplitList(path) {
		if !filepath.IsAbs(d) {
			continue
		}
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: command not found", name)
}

// run starts a program with secrets in its environment. The broker is the
// parent, so the caller never holds the values, but the program does. That makes
// this weaker than http.
func (c *conn) run(v *vault.Vault) (code int, err error) {
	if len(c.req.Argv) == 0 || len(c.req.Names) == 0 {
		return 0, errors.New("nothing to run")
	}
	var entries, stored []vault.Entry
	grant, ask := "run", c.s.confirming()
	for _, n := range c.req.Names {
		e, err := v.Find(n)
		if err != nil {
			return 0, err
		}
		stored = append(stored, e)
		e = catalog.Fill(e)
		if e.File != "" {
			if err := takes(e, c.req.Argv); err != nil {
				return 0, err
			}
		} else if e.Env == "" {
			return 0, fmt.Errorf("%q may not be given to programs; use “fob http” instead", n)
		}
		entries = append(entries, e)
		grant += "|" + e.ID
		ask = ask || (e.Ask == "always" && e.Drawer == vault.Daily)
	}
	bin, err := lookPath(c.req.Argv[0], c.req.Path, c.req.Env)
	if err != nil {
		return 0, err
	}
	line := shellQuote(c.req.Argv)
	names := strings.Join(c.req.Names, ", ")
	defer func() { c.record(v, "run", names, prompt.Clean(line, 300), err) }()

	what := fmt.Sprintf("An agent wants to run a program that will hold “%s”.\n\n%s\n\nProgram: %s\nFolder: %s\n\n%s",
		names, prompt.Clean(line, 700), prompt.Clean(bin, 200), prompt.Clean(c.req.Path, 200), c.why())
	if ask {
		if err := c.approve(what, grant+"|"+c.req.Path+"|"+bin+"|"+strings.Join(c.req.Argv, "\x00"), "this exact command again"); err != nil {
			return 0, err
		}
	}
	argv, env := c.req.Argv, append([]string(nil), c.req.Env...)
	for i, e := range entries {
		if entries[i], err = c.open(v, stored[i], what); err != nil {
			return 0, err
		}
		if e.File == "" {
			env = append(env, e.Env+"="+entries[i].Value)
			continue
		}
		var remove func()
		if argv, env, remove, err = c.s.give(entries[i], argv, env); err != nil {
			return 0, err
		}
		defer remove()
	}

	stdout, stderr := NewRedactor(frameWriter{c, "out"}, entries...), NewRedactor(frameWriter{c, "err"}, entries...)
	cmd := exec.CommandContext(c.ctx, bin, argv[1:]...)
	cmd.Args[0] = argv[0]
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = c.req.Path, env, stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	if !ask {
		for _, e := range entries {
			if e.Drawer == vault.Daily {
				c.s.tell(notice{key: e.Name, text: "Given to " + prompt.Clean(filepath.Base(bin), 40)})
			}
		}
	}
	go func() {
		for f := range c.in {
			if f.T == "eof" {
				break
			}
			if _, err := stdin.Write(f.Data); err != nil {
				break
			}
		}
		stdin.Close()    // now, not on return: the program may be waiting for end of input
		for range c.in { // keep watching for the caller to hang up
		}
	}()
	err = cmd.Wait()
	stdout.Close()
	stderr.Close()
	if c.ctx.Err() != nil {
		return 0, c.ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	return 0, err
}
