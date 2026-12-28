package broker

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"fob/internal/vault"
)

func file(name, as string, b []byte) *vault.Entry {
	e := &vault.Entry{Service: name, Name: name, Drawer: vault.Daily, Ask: "writes"}
	e.SetFile(as, b)
	return e
}

func (r *rig) empty(when string) {
	r.t.Helper()
	if l, _ := os.ReadDir(r.s.Files); len(l) > 0 {
		r.t.Errorf("a file was left on this computer %s", when)
	}
}

func TestFiles(t *testing.T) {
	r := setup(t, echo)
	r.free = true
	r.open()
	add := func(e *vault.Entry) {
		t.Helper()
		if x := r.do(Request{Op: "add", Entry: e}); x.fail != "" {
			t.Fatal(x.fail)
		}
	}
	odd := make([]byte, 700)
	for i := range odd {
		odd[i] = byte(i * 7)
	}
	const pem = "-----BEGIN KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END KEY-----\n"
	add(file("deploy.pem", "deploy.pem", []byte(pem)))
	add(file("cert", "my cert.p12", odd))
	add(file("shop.env", ".env", []byte("DB_PASSWORD=hunter22\nPORT=3000\nURL=http://localhost:3000/abcdef\nDATABASE=postgres://sam:pw@db.example/x\nMODE=production\n")))
	kube := file("kube", "config", []byte("kind: Config\n"))
	kube.Env = "KUBECONFIG"
	add(kube)

	// The program gets the exact bytes, privately, and nothing stays behind.
	x := r.do(r.run("deploy.pem", "sh", "-c", `ls -l "$1" | cut -c1-10; wc -c < "$1"; cat "$1"; basename "$1"`, "sh", "{deploy.pem}"))
	if !strings.HasPrefix(x.out, "-rw-------\n") || !strings.Contains(x.out, "deploy.pem\n") || !strings.Contains(x.out, "71") || strings.Contains(x.out, "MIIE") {
		t.Errorf("%+v", x)
	}
	r.empty("after a program ended")
	x = r.do(r.run("cert", "cp", "{cert}", r.s.Root+"/copy"))
	if got, _ := os.ReadFile(r.s.Root + "/copy"); !bytes.Equal(got, odd) {
		t.Errorf("a binary file changed: %+v", x)
	}
	if x = r.do(r.run("kube", "sh", "-c", `cat "$KUBECONFIG"`)); x.code != 0 || x.out == "" {
		t.Errorf("%+v", x)
	}
	// A .env file becomes variables. Only the secret ones are hidden.
	x = r.do(r.run("shop.env", "sh", "-c", `echo "$DB_PASSWORD $PORT $URL $DATABASE $MODE"`))
	if x.out != "[fob:shop.env] 3000 http://localhost:3000/abcdef [fob:shop.env] production\n" {
		t.Errorf("%+v", x)
	}
	r.empty("by a .env file")

	for _, q := range []Request{
		r.run("deploy.pem", "true"), // nowhere for the path to go
		{Op: "http", Name: "deploy.pem", Method: "GET", URL: "https://" + r.host + "/"},
		{Op: "copy", Name: "cert"}, {Op: "reveal", Name: "cert"},
		{Op: "add", Entry: file("a", "../../escape", []byte("x"))},
		{Op: "add", Entry: file("a", "..", []byte("x"))},
		{Op: "add", Entry: file("a", "big", make([]byte, vault.MaxFile+1))},
	} {
		if x := r.do(q); x.fail == "" {
			t.Errorf("allowed %s %s", q.Op, q.Name)
		}
	}
	if len(*r.hits) != 0 {
		t.Error("a file was sent to a website")
	}

	// The largest file still opens, and replacing keeps it a file.
	big := bytes.Repeat([]byte("<&>\x01"), vault.MaxFile/4)
	if x := r.do(Request{Op: "rotate", Name: "cert", Entry: file("", "new.p12", big)}); x.fail != "" {
		t.Fatal(x.fail)
	}
	e, _ := r.s.v.Find("cert")
	if full, err := r.s.v.Reveal(e, ""); err != nil || !full.Binary || full.File != "new.p12" || full.Value != base64.StdEncoding.EncodeToString(big) {
		t.Error("the largest file did not come back", err)
	}

	// Locking while a program holds a file removes it too.
	go r.do(r.run("deploy.pem", "sh", "-c", "sleep 30", "sh", "{deploy.pem}"))
	for i := 0; ; i++ {
		if l, _ := os.ReadDir(r.s.Files); len(l) > 0 {
			break
		} else if i > 200 {
			t.Fatal("the file never appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.s.Lock("test")
	r.empty("after locking")
}

func TestFileInBreakglass(t *testing.T) {
	r := setup(t, echo)
	r.free = true
	r.open()
	e := file("codes.txt", "codes.txt", []byte("one\ntwo\n"))
	e.Drawer, e.Ask = vault.Breakglass, "always"
	if x := r.do(Request{Op: "add", Entry: e}); x.fail != "" {
		t.Fatal(x.fail)
	}
	if x := r.do(r.run("codes.txt", "cat", "{codes.txt}")); x.code != CodeDenied {
		t.Errorf("opened without its password: %+v", x)
	}
	r.p.hidden = bp
	if x := r.do(r.run("codes.txt", "wc", "-l", "{codes.txt}")); x.code != 0 || !strings.Contains(x.out, "2") {
		t.Errorf("%+v", x)
	}
}

// Programs made before files existed must still read a drive that has them.
func TestOlderEntriesKeepTheirShape(t *testing.T) {
	b, _ := json.Marshal(vault.Entry{Name: "github"})
	if bytes.Contains(b, []byte("file")) || bytes.Contains(b, []byte("binary")) {
		t.Errorf("%s", b)
	}
}
