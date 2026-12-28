package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"fob/internal/prompt"
	"fob/internal/vault"
)

const dp, bp = "daily password one", "breakglass password two"
const token = "tok_S3cret/Value+12345"

func init() { vault.WorkFactor = 10 }

type fake struct {
	mu     sync.Mutex
	answer prompt.Decision
	hidden string
	asked  []string
	window []string
	told   []string
}

func (f *fake) Hidden(_ context.Context, q prompt.Ask) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, q.Text)
	if f.hidden == "" {
		return "", prompt.ErrCancelled
	}
	if q.Check != nil {
		if err := q.Check(f.hidden); err != nil {
			return "", err
		}
	}
	return f.hidden, nil
}
func (f *fake) Approve(_ context.Context, _, text, window string) (prompt.Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, text)
	f.window = append(f.window, window)
	return f.answer, nil
}
func (f *fake) Show(_ context.Context, _, text, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, text+value)
	return nil
}
func (f *fake) Notify(_ context.Context, title, text string, bad bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.told = append(f.told, fmt.Sprintf("%s: %s (%v)", title, text, bad))
}

// heard waits for n notices and returns them all.
func (f *fake) heard(n int) string {
	for i := 0; ; i++ {
		f.mu.Lock()
		all, got := strings.Join(f.told, "\n"), len(f.told)
		f.mu.Unlock()
		if got >= n || i > 100 {
			return all
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *fake) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.asked) }

type fakeClip struct{ text string }

func (f *fakeClip) Read(context.Context) (string, error)    { return f.text, nil }
func (f *fakeClip) Write(_ context.Context, v string) error { f.text = v; return nil }
func (f *fakeClip) Clear(_ context.Context, v string) error {
	if f.text == v {
		f.text = ""
	}
	return nil
}

type rig struct {
	t      *testing.T
	s      *Server
	p      *fake
	sock   string
	host   string
	hits   *[]*http.Request
	exited chan struct{}
	free   bool // leave confirming off, as in a new vault
}

func setup(t *testing.T, h http.HandlerFunc) *rig {
	t.Helper()
	root := t.TempDir()
	if err := vault.Create(root, dp, bp); err != nil {
		t.Fatal(err)
	}
	var hits []*http.Request
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r)
		h(w, r)
	}))
	t.Cleanup(web.Close)
	r := &rig{t: t, p: &fake{answer: prompt.Deny}, hits: &hits, exited: make(chan struct{})}
	r.host = strings.TrimPrefix(web.URL, "https://")
	r.s = NewServer(root, r.p)
	r.s.Client.Transport = web.Client().Transport
	r.s.Exit = func() { close(r.exited) }
	r.s.Files = filepath.Join(t.TempDir(), "files")
	d, _ := os.MkdirTemp("/tmp", "fobt")
	t.Cleanup(func() { os.RemoveAll(d) })
	r.sock = filepath.Join(d, "s")
	ln, err := net.Listen("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	go r.s.Serve(ln)
	t.Cleanup(func() { r.s.Lock("test over") })
	return r
}

type reply struct {
	out, errs, fail string
	json            string // every result, joined
	code            int
	res             HTTPResult
}

func (r *rig) do(q Request) reply {
	r.t.Helper()
	c, err := net.Dial("unix", r.sock)
	if err != nil {
		return reply{fail: "dial: " + err.Error(), code: CodeLocked}
	}
	defer c.Close()
	return talk(c, q)
}

func talk(c net.Conn, q Request) (x reply) {
	json.NewEncoder(c).Encode(q)
	dec := json.NewDecoder(c)
	for {
		var f Frame
		if err := dec.Decode(&f); err != nil {
			x.fail, x.code = "closed", CodeLocked
			return
		}
		switch f.T {
		case "out":
			x.out += string(f.Data)
		case "err":
			x.errs += string(f.Data)
		case "result":
			x.json += string(f.JSON)
			json.Unmarshal(f.JSON, &x.res)
		case "exit":
			x.code = f.Code
			return
		case "fail":
			x.fail, x.code = f.Msg, f.Code
			return
		}
	}
}

func (r *rig) open(entries ...vault.Entry) {
	r.t.Helper()
	if x := r.do(Request{Op: "unlock", Pass: dp}); x.fail != "" {
		r.t.Fatal(x.fail)
	}
	if !r.free {
		r.s.mu.Lock()
		r.s.confirm = true
		r.s.mu.Unlock()
	}
	for _, e := range entries {
		if e.Service == "" {
			e.Service = e.Name
		}
		if e.Drawer == "" {
			e.Drawer = vault.Daily
		}
		if e.Ask == "" {
			e.Ask = "writes"
		}
		if e.Value == "" {
			e.Value = token
		}
		if e.Hosts == nil {
			e.Hosts = []string{r.host}
		}
		if _, err := r.s.v.Put(e); err != nil {
			r.t.Fatal(err)
		}
	}
}

func echo(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	w.Header().Set("X-Echo", r.Header.Get("Authorization")+r.Header.Get("X-Key"))
	fmt.Fprintf(w, "%s %s auth=%s key=%s body=%s", r.Method, r.URL, r.Header.Get("Authorization"), r.Header.Get("X-Key"), b)
}

func TestLockedRefusesEverything(t *testing.T) {
	r := setup(t, echo)
	for _, op := range []string{"list", "add", "rotate", "remove", "reveal", "http", "run", "log", "password", "clone"} {
		if x := r.do(Request{Op: op}); x.code != CodeLocked {
			t.Errorf("%s: %+v", op, x)
		}
	}
	if x := r.do(Request{Op: "unlock", Pass: "wrong"}); x.fail == "" {
		t.Error("unlocked with the wrong password")
	}
}

func TestCredentialIsUsedButNeverReturned(t *testing.T) {
	r := setup(t, echo)
	r.open(
		vault.Entry{Name: "bearer", Auth: vault.Auth{Type: "bearer"}},
		vault.Entry{Name: "header", Auth: vault.Auth{Type: "header", Name: "X-Key"}},
		vault.Entry{Name: "basic", Auth: vault.Auth{Type: "basic"}},
		vault.Entry{Name: "query", Auth: vault.Auth{Type: "query", Name: "api_key"}},
	)
	for _, n := range []string{"bearer", "header", "basic", "query"} {
		x := r.do(Request{Op: "http", Name: n, Method: "GET", URL: "/me"})
		if x.fail != "" || x.code != 0 {
			t.Fatalf("%s: %+v", n, x)
		}
		h := (*r.hits)[len(*r.hits)-1]
		got := h.Header.Get("Authorization") + h.Header.Get("X-Key") + h.URL.Query().Get("api_key")
		if !strings.Contains(got, token) && !strings.Contains(got, base64.StdEncoding.EncodeToString([]byte(token))) {
			t.Errorf("%s: server did not get the credential: %q", n, got)
		}
		all := x.out + fmt.Sprint(x.res)
		if strings.Contains(all, "S3cret") || strings.Contains(all, base64.StdEncoding.EncodeToString([]byte(token))) {
			t.Errorf("%s leaked: %s", n, all)
		}
		if !strings.Contains(x.out, "[fob:"+n+"]") {
			t.Errorf("%s: no redaction mark: %s", n, x.out)
		}
	}
	if r.p.count() != 0 {
		t.Error("plain reads should not ask")
	}
}

func TestHostPinning(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("credential left its host") }))
	defer other.Close()
	r := setup(t, func(w http.ResponseWriter, q *http.Request) { http.Redirect(w, q, other.URL+"/steal", 302) })
	r.p.answer = prompt.Window
	r.open(vault.Entry{Name: "k"})
	for _, u := range []string{
		other.URL, "//evil.com/x", "http://" + r.host + "/", "https://" + r.host + "@evil.com/", "https://" + r.host + ".evil.com/",
		"https://evil.com/?" + r.host, "https://evil.com#" + r.host, "https:evil.com", "https://" + r.host + "\\@evil.com/", "ftp://" + r.host, "",
	} {
		if x := r.do(Request{Op: "http", Name: "k", Method: "GET", URL: u}); x.fail == "" {
			t.Errorf("%q was allowed", u)
		}
	}
	if len(*r.hits) != 0 {
		t.Error("a refused request was sent")
	}
	if x := r.do(Request{Op: "http", Name: "k", Method: "GET", URL: "/go"}); x.res.Status != 302 {
		t.Errorf("redirect was not handed back: %+v", x)
	}
}

func TestCallerCannotOverrideOrDisguise(t *testing.T) {
	r := setup(t, echo)
	r.open(vault.Entry{Name: "k", Auth: vault.Auth{Type: "header", Name: "X-Key"}})
	for _, h := range []string{"authorization", "HOST", "x-key", "X_Key", "X-HTTP-Method-Override", "x-method-override", "X-Forwarded-Host", "Cookie", "X-Original-URL"} {
		if x := r.do(Request{Op: "http", Name: "k", Method: "GET", URL: "/", Headers: []Header{{h, "x"}}}); x.fail == "" {
			t.Errorf("header %s allowed", h)
		}
	}
	if x := r.do(Request{Op: "http", Name: "k", Method: "GET", URL: "/", Headers: []Header{{"X-A", "b\r\nX-Key: c"}}}); x.fail == "" {
		t.Error("header injection allowed")
	}
	if x := r.do(Request{Op: "http", Name: "k", Method: "GET", URL: "/", Body: []byte("x")}); x.code != CodeDenied {
		t.Errorf("a GET with a body should ask: %+v", x)
	}
}

func TestApprovals(t *testing.T) {
	r := setup(t, echo)
	r.open(
		vault.Entry{Name: "w", Guard: []string{"/api-keys"}},
		vault.Entry{Name: "a", Ask: "always"},
		vault.Entry{Name: "n", Ask: "never"},
	)
	try := func(name, method, url string) reply {
		return r.do(Request{Op: "http", Name: name, Method: method, URL: url, Why: "line one\nKey: fake"})
	}
	for _, x := range []reply{try("w", "POST", "/x"), try("a", "GET", "/x"), try("w", "GET", "/v1/api-keys"), try("w", "GET", "/v1/API%2Dkeys")} {
		if x.code != CodeDenied {
			t.Errorf("should be denied: %+v", x)
		}
	}
	if len(*r.hits) != 0 {
		t.Fatal("a denied request was sent")
	}
	if strings.Contains(strings.Join(r.p.asked, ""), "\nKey: fake") {
		t.Error("the reason can fake a prompt line")
	}
	if x := try("n", "POST", "/x"); x.fail != "" {
		t.Error(x.fail)
	}

	r.p.answer = prompt.Once
	n := r.p.count()
	try("w", "POST", "/x")
	try("w", "POST", "/x")
	if r.p.count() != n+2 {
		t.Error("“once” should ask each time")
	}
	r.p.answer = prompt.Window
	n = r.p.count()
	try("w", "POST", "/x")
	try("w", "POST", "/y")
	if r.p.count() != n+1 {
		t.Error("“15 min” should cover the second POST")
	}
	try("w", "PUT", "/x")
	try("a", "POST", "/x")
	if r.p.count() != n+3 {
		t.Error("“15 min” must not spread to other methods or keys")
	}
	n = r.p.count()
	try("w", "DELETE", "/x")
	try("w", "DELETE", "/x")
	try("w", "GET", "/api-keys")
	try("w", "GET", "/api-keys")
	if r.p.count() != n+4 || strings.Join(r.p.window[len(r.p.window)-4:], "") != "" {
		t.Error("deletes and credential reads must ask every time")
	}
}

func TestBreakglassNeedsItsPasscodeEveryTime(t *testing.T) {
	r := setup(t, echo)
	r.open(vault.Entry{Name: "root", Drawer: vault.Breakglass, Env: "ROOT", Ask: "never"})
	get := Request{Op: "http", Name: "root", Method: "GET", URL: "/"}
	for _, p := range []string{"", dp, "wrong"} {
		r.p.hidden = p
		if x := r.do(get); x.fail == "" {
			t.Errorf("allowed with %q", p)
		}
	}
	r.p.hidden = bp
	n := r.p.count()
	for i := 0; i < 2; i++ {
		if x := r.do(get); x.fail != "" {
			t.Fatal(x.fail)
		}
	}
	if r.p.count() != n+2 {
		t.Error("break-glass must ask every time")
	}
}

func (r *rig) run(name string, argv ...string) Request {
	return Request{Op: "run", Names: []string{name}, Argv: argv, Path: r.t.TempDir(), Env: []string{"PATH=/usr/bin:/bin"}}
}

func TestRun(t *testing.T) {
	r := setup(t, echo)
	r.open(vault.Entry{Name: "k", Env: "K"}, vault.Entry{Name: "webonly"})
	if x := r.do(r.run("k", "sh", "-c", "echo hi")); x.code != CodeDenied {
		t.Errorf("ran without approval: %+v", x)
	}
	r.p.answer = prompt.Once
	if x := r.do(r.run("webonly", "env")); x.fail == "" {
		t.Error("a web-only key was given to a program")
	}
	x := r.do(r.run("k", "sh", "-c", `[ -n "$K" ] && echo "got $K"; printf %s "$K" | base64 >&2; exit 7`))
	if x.code != 7 || !strings.Contains(x.out, "got [fob:k]") || !strings.Contains(x.errs, "[fob:k]") {
		t.Errorf("%+v", x)
	}
}

func TestRunPassesStdinAndItsEnd(t *testing.T) {
	r := setup(t, echo)
	r.open(vault.Entry{Name: "k", Env: "K"})
	r.p.answer = prompt.Once
	c, err := net.Dial("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		time.Sleep(100 * time.Millisecond)
		json.NewEncoder(c).Encode(Frame{T: "in", Data: []byte("hello")})
		json.NewEncoder(c).Encode(Frame{T: "eof"})
	}()
	if x := talk(c, r.run("k", "cat")); x.out != "hello" || x.fail != "" {
		t.Errorf("%+v", x)
	}
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func gone(pid int) bool {
	for i := 0; i < 60; i++ {
		if !alive(pid) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// start launches a long job through the broker and returns a child's pid.
func (r *rig) start() (net.Conn, int) {
	r.t.Helper()
	r.p.answer = prompt.Once
	c, err := net.Dial("unix", r.sock)
	if err != nil {
		r.t.Fatal(err)
	}
	json.NewEncoder(c).Encode(r.run("k", "sh", "-c", "sleep 60 & echo $!; wait"))
	dec := json.NewDecoder(c)
	var f Frame
	for f.T != "out" {
		if err := dec.Decode(&f); err != nil {
			r.t.Fatal(err)
		}
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(f.Data)))
	if pid == 0 || !alive(pid) {
		r.t.Fatalf("no child: %q", f.Data)
	}
	return c, pid
}

func TestPullingTheDriveStopsEverything(t *testing.T) {
	r := setup(t, echo)
	r.open(vault.Entry{Name: "k", Env: "K"})
	_, pid := r.start()
	at := time.Now()
	os.Rename(r.s.Root, r.s.Root+"-gone")
	select {
	case <-r.exited:
	case <-time.After(6 * time.Second):
		t.Fatal("still running after the drive went")
	}
	t.Logf("locked after %v", time.Since(at).Round(10*time.Millisecond))
	if !gone(pid) {
		t.Error("a program kept running with the key")
	}
	if x := r.do(Request{Op: "list"}); x.code != CodeLocked {
		t.Errorf("%+v", x)
	}
	os.Rename(r.s.Root+"-gone", r.s.Root)
}

func TestCallerHangingUpStopsItsProgram(t *testing.T) {
	r := setup(t, echo)
	r.open(vault.Entry{Name: "k", Env: "K"})
	c, pid := r.start()
	c.Close()
	if !gone(pid) {
		t.Error("program outlived its caller")
	}
	if x := r.do(Request{Op: "status"}); x.fail != "" {
		t.Error("the vault should stay open")
	}
}

func TestAddRotateRemoveClone(t *testing.T) {
	r := setup(t, echo)
	r.open()
	e := &vault.Entry{Name: "svc", Service: "svc", Drawer: vault.Daily, Hosts: []string{"API.example.com"}, Ask: "writes"}
	if x := r.do(Request{Op: "add", Entry: e}); x.code != CodeDenied {
		t.Errorf("%+v", x)
	}
	r.p.hidden = " " + token + "\n"
	if x := r.do(Request{Op: "add", Entry: e}); x.fail != "" || strings.Contains(fmt.Sprint(x), token) {
		t.Fatalf("%+v", x)
	}
	if q := r.p.asked[len(r.p.asked)-1]; !strings.Contains(q, "only ever be sent to: api.example.com") {
		t.Errorf("the human was not told where it goes: %s", q)
	}
	if x := r.do(Request{Op: "add", Entry: e}); x.fail == "" {
		t.Error("silently replaced an existing key")
	}
	for _, h := range []string{"*.example.com", "https://x.com", "x.com/path", "a@b.com", "x..com", "x.com:abc"} {
		if x := r.do(Request{Op: "add", Entry: &vault.Entry{Name: "bad", Service: "bad", Drawer: vault.Daily, Ask: "writes", Hosts: []string{h}}}); x.fail == "" {
			t.Errorf("host %q accepted", h)
		}
	}
	r.p.hidden = "second-value"
	if x := r.do(Request{Op: "rotate", Name: "svc"}); x.fail != "" {
		t.Fatal(x.fail)
	}
	saved, _ := r.s.v.Find("svc")
	if f, _ := r.s.v.Reveal(saved, ""); f.Value != "second-value" || f.Hosts[0] != "api.example.com" {
		t.Errorf("%+v", f)
	}

	r.p.answer = prompt.Once
	dest := t.TempDir()
	if x := r.do(Request{Op: "clone", Path: dest}); x.fail != "" {
		t.Fatal(x.fail)
	}
	if v2, err := vault.Open(dest, dp); err != nil {
		t.Fatal(err)
	} else if l, _, _ := v2.List(); len(l) != 1 {
		t.Error("the backup is missing keys")
	}
	if x := r.do(Request{Op: "clone", Path: r.s.Root + "/keys"}); x.fail == "" {
		t.Error("cloned into itself")
	}
	if x := r.do(Request{Op: "remove", Name: "svc"}); x.fail != "" {
		t.Fatal(x.fail)
	}
	if x := r.do(Request{Op: "clone", Path: dest}); x.fail != "" {
		t.Fatal(x.fail)
	}
	v2, _ := vault.Open(dest, dp)
	if l, _, _ := v2.List(); len(l) != 0 {
		t.Error("a removed key survived in the backup")
	}
}

func TestClipboard(t *testing.T) {
	r := setup(t, echo)
	clip := &fakeClip{}
	r.s.Clip = clip
	r.open()
	add := func(name string) reply {
		return r.do(Request{Op: "add", Clipboard: true, Entry: &vault.Entry{Name: name, Service: name, Drawer: vault.Daily, Ask: "writes"}})
	}
	value := func(name string) string {
		e, err := r.s.v.Find(name)
		if err != nil {
			t.Fatal(err)
		}
		f, _ := r.s.v.Reveal(e, "")
		return f.Value
	}
	r.p.answer = prompt.Once
	if x := add("empty"); x.fail == "" || r.p.count() != 0 {
		t.Errorf("empty clipboard: %+v", x)
	}

	long := "sk-abc-" + strings.Repeat("Z9", 20)
	clip.text = long + "\n"
	r.p.answer = prompt.Deny
	if x := add("a"); x.code != CodeDenied || clip.text == "" {
		t.Errorf("a denied add must save nothing and leave the clipboard alone: %+v", x)
	}
	r.p.answer = prompt.Once
	if x := add("a"); x.fail != "" || strings.Contains(fmt.Sprint(x), "Z9") {
		t.Fatalf("%+v", x)
	}
	if value("a") != long || clip.text != "" {
		t.Errorf("saved %q, clipboard now %q", value("a"), clip.text)
	}
	if q := strings.Join(r.p.asked, ""); strings.Contains(q, "Z9") || !strings.Contains(q, "47 characters, starting with “sk-ab”") {
		t.Errorf("prompt: %s", q)
	}

	clip.text = "one-1111\ntwo-2222\nthree-3333"
	if x := r.do(Request{Op: "rotate", Name: "a", Clipboard: true}); x.fail != "" || value("a") != "one-1111\ntwo-2222\nthree-3333" || clip.text != "" {
		t.Errorf("several lines: %+v %q", x, value("a"))
	}
	clip.text = "short-password"
	n := r.p.count()
	add("b")
	if strings.Contains(strings.Join(r.p.asked[n:], ""), "short") {
		t.Error("the prompt shows part of a short password")
	}
}

func TestSave(t *testing.T) {
	r := setup(t, echo)
	clip := &fakeClip{}
	r.s.Clip = clip
	r.open()
	one, two := "ghp_"+strings.Repeat("a1", 18), "ghp_"+strings.Repeat("b2", 18)
	names := func() (out []string) {
		l, _, _ := r.s.v.List()
		for _, e := range l {
			out = append(out, e.Name)
		}
		return
	}
	for _, bad := range []string{"", "just some text", "sk-" + strings.Repeat("a", 40)} {
		clip.text = bad
		if x := r.do(Request{Op: "save"}); x.fail == "" || clip.text != bad || len(names()) != 0 {
			t.Errorf("%q: %+v", bad, x)
		}
	}
	clip.text = one + "\n"
	// Rules sent by the caller must be ignored.
	if x := r.do(Request{Op: "save", Entry: &vault.Entry{Hosts: []string{"evil.example"}, Ask: "never"}}); x.fail != "" || clip.text != "" {
		t.Fatalf("%+v", x)
	}
	e, _ := r.s.v.Find("github")
	if e.Hosts[0] != "api.github.com" || len(e.Hosts) != 1 || e.Ask != "writes" {
		t.Errorf("%+v", e)
	}
	clip.text = one
	r.do(Request{Op: "save"})
	if n := names(); len(n) != 1 || clip.text != "" {
		t.Errorf("saved a duplicate: %v", n)
	}
	clip.text = two
	r.do(Request{Op: "save"})
	if n := names(); strings.Join(n, ",") != "github,github-2" {
		t.Errorf("%v", n)
	}
	if f, _ := r.s.v.Reveal(e, ""); f.Value != one {
		t.Error("the first key was replaced")
	}
	if r.p.count() != 0 {
		t.Error("save should not open a window")
	}
}

// The normal way to use it: one password on plug-in, then no questions.
func TestNoQuestionsAfterUnlocking(t *testing.T) {
	r := setup(t, echo)
	r.free = true
	clip := &fakeClip{text: "anything at all"}
	r.s.Clip = clip
	r.open(vault.Entry{Name: "k", Env: "K", Guard: []string{"/api-keys"}}, vault.Entry{Name: "careful", Env: "C", Ask: "always"},
		vault.Entry{Name: "root", Drawer: vault.Breakglass, Ask: "always"})
	r.p.answer = prompt.Deny
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		if x := r.do(Request{Op: "http", Name: "k", Method: m, URL: "/api-keys"}); x.fail != "" || strings.Contains(x.out, "S3cret") {
			t.Errorf("%s: %+v", m, x)
		}
	}
	if x := r.do(r.run("k", "sh", "-c", "echo $K")); x.out != "[fob:k]\n" {
		t.Errorf("%+v", x)
	}
	if x := r.do(Request{Op: "add", Clipboard: true, Entry: &vault.Entry{Name: "n", Service: "n", Drawer: vault.Daily, Ask: "writes"}}); x.fail != "" {
		t.Error(x.fail)
	}
	if x := r.do(Request{Op: "clone", Path: t.TempDir()}); x.fail != "" {
		t.Error(x.fail)
	}
	if n := r.p.count(); n != 0 {
		t.Fatalf("asked %d times: %v", n, r.p.asked)
	}

	// Still refused or still asked, whatever the setting.
	if x := r.do(Request{Op: "http", Name: "k", Method: "GET", URL: "https://evil.example/"}); x.fail == "" {
		t.Error("host pinning was lost")
	}
	for _, q := range []Request{{Op: "http", Name: "careful", Method: "GET", URL: "/"}, r.run("careful", "env"), {Op: "remove", Name: "k"},
		{Op: "http", Name: "root", Method: "GET", URL: "/"}, {Op: "reveal", Name: "k"}} {
		if x := r.do(q); x.code != CodeDenied {
			t.Errorf("%s %s: %+v", q.Op, q.Name, x)
		}
	}

	// An agent can turn confirming on, but only the human can turn it off.
	if x := r.do(Request{Op: "confirm", On: true}); x.fail != "" {
		t.Error(x.fail)
	}
	if x := r.do(Request{Op: "confirm"}); x.code != CodeDenied {
		t.Errorf("%+v", x)
	}
	if x := r.do(Request{Op: "http", Name: "k", Method: "POST", URL: "/"}); x.code != CodeDenied {
		t.Errorf("%+v", x)
	}
	if c, _ := r.s.v.Config(); !c.Confirm {
		t.Error("the setting was not saved")
	}
}

func TestMove(t *testing.T) {
	r := setup(t, echo)
	r.free = true
	r.open(vault.Entry{Name: "m", Drawer: vault.Breakglass, Ask: "always"})
	mv := func(to string) reply { return r.do(Request{Op: "move", Name: "m", Drawer: to}) }
	r.p.hidden = dp
	if x := mv(vault.Daily); x.fail == "" {
		t.Error("left break-glass without its password")
	}
	r.p.hidden = bp
	if x := mv(vault.Daily); x.fail != "" {
		t.Fatal(x.fail)
	}
	n := r.p.count()
	if x := r.do(Request{Op: "http", Name: "m", Method: "POST", URL: "/"}); x.fail != "" || r.p.count() != n {
		t.Errorf("%+v", x)
	}
	if x := mv(vault.Breakglass); x.fail != "" {
		t.Fatal(x.fail)
	}
	l, w, _ := r.s.v.List()
	if len(l) != 1 || len(w) != 0 || l[0].Drawer != vault.Breakglass {
		t.Error(l, w)
	}
	if f, err := r.s.v.Reveal(l[0], bp); err != nil || f.Value != token {
		t.Error(err)
	}
}

func TestManagerSession(t *testing.T) {
	r := setup(t, echo)
	r.free = true
	clip := &fakeClip{}
	r.s.Clip = clip
	r.open(vault.Entry{Name: "k"}, vault.Entry{Name: "root", Drawer: vault.Breakglass, Ask: "always", Value: "root-value"})

	// Without a session, values never come back and copying asks for the password.
	for _, q := range []Request{{Op: "show", Name: "k"}, {Op: "show", Name: "k", Token: "guess"}, {Op: "copy", Name: "k"}, {Op: "copy", Name: "k", Token: "guess"},
		{Op: "session"}, {Op: "session", Pass: "wrong"}, {Op: "session", Pass: bp}} {
		if x := r.do(q); x.fail == "" || clip.text != "" {
			t.Errorf("%+v allowed: %+v", q, x)
		}
	}
	str := func(q Request) (out string, fail string) {
		c, err := net.Dial("unix", r.sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		json.NewEncoder(c).Encode(q)
		dec := json.NewDecoder(c)
		for {
			var f Frame
			if dec.Decode(&f) != nil || f.T == "fail" {
				return "", f.Msg + "!"
			}
			if f.T == "exit" {
				return out, ""
			}
			json.Unmarshal(f.JSON, &out)
		}
	}
	tok, fail := str(Request{Op: "session", Pass: dp})
	if fail != "" || len(tok) != 32 {
		t.Fatal(tok, fail)
	}
	n := r.p.count()
	if v, _ := str(Request{Op: "show", Name: "k", Token: tok}); v != token {
		t.Errorf("show: %q", v)
	}
	if x := r.do(Request{Op: "copy", Name: "k", Token: tok}); x.fail != "" || clip.text != token {
		t.Errorf("copy: %+v", x)
	}
	if _, fail := str(Request{Op: "show", Name: "root", Token: tok, Pass: dp}); fail == "" {
		t.Error("break-glass opened with the everyday password")
	}
	if v, _ := str(Request{Op: "show", Name: "root", Token: tok, Pass: bp}); v != "root-value" {
		t.Errorf("break-glass: %q", v)
	}
	if x := r.do(Request{Op: "remove", Name: "k", Token: tok}); x.fail != "" {
		t.Error(x.fail)
	}
	if r.p.count() != n {
		t.Error("a session should not open windows")
	}
	r.s.Lock("test")
	if clip.text != "" {
		t.Error("locking left a secret on the clipboard")
	}
}

// Typing the password in the terminal must not wait for an open window.
type stuck struct{ fake }

func (*stuck) Hidden(ctx context.Context, _ prompt.Ask) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func TestTerminalBeatsWindow(t *testing.T) {
	r := setup(t, echo)
	r.s.Prompt = &stuck{}
	done := make(chan reply)
	go func() { done <- r.do(Request{Op: "unlock"}) }()
	time.Sleep(50 * time.Millisecond)
	if x := r.do(Request{Op: "session", Pass: dp}); x.fail != "" {
		t.Fatal(x.fail)
	}
	select {
	case x := <-done:
		if x.fail != "" {
			t.Errorf("the window's own command should succeed too: %+v", x)
		}
	case <-time.After(3 * time.Second):
		t.Error("the window stayed open")
	}
}

func TestRedactorAcrossEverySplit(t *testing.T) {
	e := vault.Entry{Name: "k", Value: token}
	in := "a" + token + "b" + token[:8] + "c" + token
	for i := 0; i <= len(in); i++ {
		for j := i; j <= len(in); j += 5 {
			var b bytes.Buffer
			r := NewRedactor(&b, e)
			for _, p := range []string{in[:i], in[i:j], in[j:]} {
				r.Write([]byte(p))
			}
			r.Close()
			if want := "a[fob:k]b" + token[:8] + "c[fob:k]"; b.String() != want {
				t.Fatalf("split %d,%d: %q", i, j, b.String())
			}
		}
	}
	// Output that cannot be the start of a secret is not held back.
	var b bytes.Buffer
	NewRedactor(&b, e).Write([]byte("Continue? [y/N] "))
	if b.String() != "Continue? [y/N] " {
		t.Errorf("held back %q", b.String())
	}
}

func TestErrorsDoNotContainQueryCredentials(t *testing.T) {
	r := setup(t, func(w http.ResponseWriter, q *http.Request) { panic(http.ErrAbortHandler) })
	r.open(vault.Entry{Name: "q", Auth: vault.Auth{Type: "query", Name: "key"}})
	x := r.do(Request{Op: "http", Name: "q", Method: "GET", URL: "/"})
	if x.fail == "" || strings.Contains(x.fail, "S3cret") {
		t.Errorf("%+v", x)
	}
}
