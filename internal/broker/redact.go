package broker

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"sort"
	"strings"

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
		for _, s := range forms(e.Value) {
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
