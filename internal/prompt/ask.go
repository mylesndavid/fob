package prompt

import (
	"errors"
	"strings"
	"unicode"
)

type Kind string

const (
	Password Kind = "password" // one they already have
	New      Kind = "new"      // choosing one: typed twice
	Secret   Kind = "secret"   // a key to store
)

// Ask is a question with a hidden answer.
type Ask struct {
	Kind    Kind
	Title   string // "{name}" becomes ", Sam" where the name is known
	Text    string
	Button  string
	Suggest string
	Check   func(string) error // reject an answer and let them try again
}

// Loop asks through a plain prompter that can only show text and read one line.
func (q Ask) Loop(once func(title, text string) (string, error)) (string, error) {
	title, text, note := strings.ReplaceAll(q.Title, "{name}", ""), q.Text, ""
	if q.Suggest != "" {
		text += "\n\nHere is a strong one, if you like it:\n\n" + q.Suggest
	}
	for {
		v, err := once(title, note+text)
		if err != nil {
			return "", err
		}
		if q.Check != nil {
			if bad := q.Check(v); bad != nil {
				note = Sentence(bad) + "\n\n"
				continue
			}
		}
		if q.Kind == New {
			again, err := once(title, "Type the same password again.")
			if err != nil {
				return "", err
			}
			if again != v {
				note = "Those two did not match.\n\n"
				continue
			}
		}
		return v, nil
	}
}

// Sentence turns an error into something to show a person.
func Sentence(err error) string {
	r := []rune(err.Error())
	if len(r) == 0 {
		return ""
	}
	r[0] = unicode.ToUpper(r[0])
	return strings.TrimSuffix(string(r), ".") + "."
}

var ErrWrongPassword = errors.New("that password didn’t match. Try again")
