package vault

import (
	"crypto/rand"
	_ "embed"
	"errors"
	"math/big"
	"strings"
)

//go:embed words.txt
var wordList string

// Suggest returns n random words from the EFF list (about 12.9 bits each).
func Suggest(n int) string {
	words := strings.Fields(wordList)
	out := make([]string, n)
	for i := range out {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(words))))
		if err != nil {
			panic(err)
		}
		out[i] = words[k.Int64()]
	}
	p := strings.Join(out, " ")
	if n >= 4 && CheckStrength(p) != nil {
		return Suggest(n) // "password" is one of the words
	}
	return p
}

// CheckStrength rejects passwords that would fall quickly to offline guessing.
// Whoever finds the drive can guess for as long as they like, so this matters.
func CheckStrength(p string) error {
	if len([]rune(p)) < 12 {
		return errors.New("use at least 12 characters; four or more random words is best")
	}
	seen := map[rune]bool{}
	for _, r := range p {
		seen[r] = true
	}
	if len(seen) < 6 {
		return errors.New("that repeats too few characters")
	}
	low := strings.ToLower(p)
	for _, bad := range []string{"password", "123456", "qwerty", "letmein", "abcdef"} {
		if strings.Contains(low, bad) {
			return errors.New("that contains a very common password")
		}
	}
	return nil
}
