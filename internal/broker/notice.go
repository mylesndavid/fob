package broker

import (
	"strings"
	"time"
)

// quiet is how long a key must rest before using it again is news.
const quiet = 10 * time.Minute

type notice struct {
	key, text string
	bad       bool
}

// tell shows a small notification that a key is in use. A burst of the same kind
// of use shows once; a new website, a first write or a refusal always shows.
func (s *Server) tell(n notice) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := n.key + "|" + n.text
	last, seen := s.told[id]
	s.told[id] = time.Now()
	if seen && time.Since(last) < quiet {
		return
	}
	s.notices = append(s.notices, n)
	if !s.telling {
		s.telling = true
		go s.tellAll()
	}
}

// tellAll shows waiting notices one at a time, joining any that piled up.
func (s *Server) tellAll() {
	for {
		s.mu.Lock()
		waiting := s.notices
		s.notices = nil
		if len(waiting) == 0 || s.ctx.Err() != nil {
			s.telling = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()

		var keys, lines []string
		for _, n := range waiting {
			if n.bad {
				s.Prompt.Notify(s.ctx, "Fob blocked "+n.key, n.text, true)
				continue
			}
			if !contains(keys, n.key) {
				keys = append(keys, n.key)
			}
			lines = append(lines, n.text)
		}
		switch {
		case len(lines) == 1:
			s.Prompt.Notify(s.ctx, "Fob used "+keys[0], lines[0], false)
		case len(lines) > 1 && len(keys) == 1:
			s.Prompt.Notify(s.ctx, "Fob used "+keys[0], strings.Join(lines, "\n"), false)
		case len(lines) > 1:
			s.Prompt.Notify(s.ctx, "Fob used several keys", strings.Join(keys, ", "), false)
		}
	}
}

func contains(l []string, x string) bool {
	for _, y := range l {
		if x == y {
			return true
		}
	}
	return false
}
