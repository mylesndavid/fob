package broker

import (
	"strings"
	"testing"

	"fob/internal/vault"
)

func (r *rig) get(key, method, url string) reply {
	return r.do(Request{Op: "http", Name: key, Method: method, URL: url})
}

func TestKeyWithoutAWebsiteGoesAnywhere(t *testing.T) {
	r := setup(t, echo)
	r.free = true
	none := []string{}
	r.open(vault.Entry{Name: "acme", Hosts: none}, vault.Entry{Name: "chosen", Hosts: []string{"*"}, Account: "me"},
		vault.Entry{Name: "netflix", Hosts: none, Account: "me@example.com"},
		vault.Entry{Name: "old", Service: "github", Hosts: none}, vault.Entry{Name: "db", Service: "database", Hosts: none},
		vault.Entry{Name: "prog", Hosts: none, Env: "PROG"}, vault.Entry{Name: "cap", Service: "capy", Hosts: none})
	for _, k := range []string{"acme", "chosen"} {
		if x := r.get(k, "GET", "https://"+r.host+"/a"); x.fail != "" || !strings.Contains(x.out, "auth=Bearer [fob:"+k+"]") {
			t.Errorf("%s: %+v", k, x)
		}
	}
	for _, u := range []string{"/a", "http://" + r.host + "/a", "//" + r.host, "https://u:p@" + r.host, "https://", "file:///etc/passwd"} {
		if x := r.get("acme", "GET", u); x.fail == "" {
			t.Errorf("%s was allowed", u)
		}
	}
	// Logins, program-only keys and services Fob knows are not opened up.
	for _, k := range []string{"netflix", "old", "db", "prog"} {
		if x := r.get(k, "GET", "https://"+r.host+"/a"); x.fail == "" {
			t.Errorf("%s was sent to an arbitrary website", k)
		}
	}
	if x := r.do(r.run("cap", "sh", "-c", "echo got $CAPY_API_KEY")); !strings.Contains(x.out, "got [fob:cap]") {
		t.Errorf("a key saved before Fob knew its service: %+v", x)
	}
	if len(*r.hits) != 2 {
		t.Errorf("%d requests went out", len(*r.hits))
	}
	if x := r.do(Request{Op: "list"}); !strings.Contains(x.json, `"api.github.com"`) || !strings.Contains(x.json, `"*"`) {
		t.Errorf("the list should say where keys can go: %s", x.json)
	}
}

func TestNotices(t *testing.T) {
	r := setup(t, echo)
	r.free = true
	r.open(vault.Entry{Name: "k", Env: "K"})
	site := "https://" + r.host + "/x"
	for i := 0; i < 5; i++ {
		r.get("k", "GET", site)
	}
	if got := r.p.heard(1); got != "Fob used k: Reading from "+r.host+" (false)" {
		t.Errorf("a burst should show once: %q", got)
	}
	r.get("k", "POST", site)
	r.p.heard(2)
	r.do(r.run("k", "true"))
	r.p.heard(3)
	r.get("k", "GET", "https://evil.example/")
	got := r.p.heard(4)
	for _, w := range []string{"Sending to " + r.host, "Given to true", "Fob blocked k: Something tried to send it to evil.example (true)"} {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in %q", w, got)
		}
	}
	if strings.Contains(got, token) {
		t.Error("a notice shows the key")
	}
}
