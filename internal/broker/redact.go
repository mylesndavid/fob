package broker

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"fob/internal/catalog"
	"fob/internal/vault"
)

// Redactor replaces known secrets in a stream, including ones split across
// writes. It catches accidents, not a program determined to disguise a secret.
type Redactor struct {
	w       io.Writer
	needles []needle
	buf     []byte
}

type needle struct{ find, put []byte }

const minNeedle = 6

func NewRedactor(w io.Writer, entries ...vault.Entry) *Redactor {
	r := &Redactor{w: w}
	seen := map[string]bool{}
	for _, e := range entries {
		put := []byte("[fob:" + e.Name + "]")
		for _, s := range needles(e) {
			if len(s) >= minNeedle && !seen[s] {
				seen[s] = true
				r.needles = append(r.needles, needle{[]byte(s), put})
			}
		}
	}
	// Longest first, so a secret is not half-replaced by one of its own parts.
	sort.SliceStable(r.needles, func(i, j int) bool { return len(r.needles[i].find) > len(r.needles[j].find) })
	return r
}

// needles lists what to hide for an entry. A file is mostly ordinary text, so
// only the parts that look secret are hidden, not every line a program might print.
func needles(e vault.Entry) (out []string) {
	b, err := e.Bytes()
	if e.File == "" || err != nil {
		return forms(e.Value)
	}
	text := string(b)
	out = forms(text)
	if e.Binary {
		return out
	}
	if catalog.IsVars(e.File) {
		for _, v := range catalog.Vars(text) {
			u, err := url.Parse(v[1])
			plain := err == nil && u.Host != "" && u.User == nil // an address without a password in it
			if secretName.MatchString(v[0]) || len(v[1]) >= 16 && !plain {
				out = append(out, forms(v[1])...)
			}
		}
	}
	// JSON files keep a key's line breaks as \n.
	for _, s := range longToken.FindAllString(strings.ReplaceAll(text, `\n`, "\n"), -1) {
		if strings.ContainsAny(s, "0123456789") {
			out = append(out, s)
		}
	}
	return out
}

var (
	secretName = regexp.MustCompile(`(?i)key|secret|token|pass|pwd|credential|auth|private|dsn`)
	longToken  = regexp.MustCompile(`[A-Za-z0-9+/_=-]{24,}`)
)

func forms(v string) []string {
	js, _ := json.Marshal(v)
	b := []byte(v)
	out := []string{
		v, strings.TrimSpace(v),
		strings.Trim(string(js), `"`),
		url.QueryEscape(v), url.PathEscape(v),
		hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)),
		base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b),
		base64.URLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b),
	}
	if strings.Contains(strings.TrimSpace(v), "\n") {
		for _, line := range strings.Split(v, "\n") {
			if line = strings.TrimSpace(line); len(line) >= 16 && !strings.HasPrefix(line, "-----") {
				out = append(out, line)
			}
		}
	}
	return out
}

func (r *Redactor) Write(p []byte) (int, error) {
	r.buf = append(r.buf, p...)
	return len(p), r.flush(false)
}

// Close writes out anything still held back.
func (r *Redactor) Close() error { return r.flush(true) }

func (r *Redactor) flush(final bool) error {
	var out []byte
	for {
		at, hit := -1, needle{}
		for _, n := range r.needles {
			if i := bytes.Index(r.buf, n.find); i >= 0 && (at < 0 || i < at) {
				at, hit = i, n
			}
		}
		if at < 0 {
			break
		}
		out = append(append(out, r.buf[:at]...), hit.put...)
		r.buf = r.buf[at+len(hit.find):]
	}
	hold := 0
	if !final {
		for _, n := range r.needles {
			for k := min(len(n.find)-1, len(r.buf)); k > hold; k-- {
				if bytes.HasSuffix(r.buf, n.find[:k]) {
					hold = k
					break
				}
			}
		}
	}
	out = append(out, r.buf[:len(r.buf)-hold]...)
	r.buf = append([]byte(nil), r.buf[len(r.buf)-hold:]...)
	if len(out) == 0 {
		return nil
	}
	_, err := r.w.Write(out)
	return err
}

func (r *Redactor) String(s string) string {
	for _, n := range r.needles {
		s = strings.ReplaceAll(s, string(n.find), string(n.put))
	}
	return s
}
