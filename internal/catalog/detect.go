package catalog

import (
	"regexp"

	"fob/internal/vault"
)

// Only formats that belong to one service. A bare "sk-" is used by many, so it
// is left out rather than guessed.
var formats = []struct {
	service string
	re      *regexp.Regexp
}{
	{"github", regexp.MustCompile(`^(gh[pousr]_|github_pat_)[A-Za-z0-9_.-]{20,}$`)},
	{"anthropic", regexp.MustCompile(`^sk-ant-(api|admin)[A-Za-z0-9_-]{20,}$`)},
	{"openrouter", regexp.MustCompile(`^sk-or-v1-[0-9a-f]{32,}$`)},
	{"openai", regexp.MustCompile(`^sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{20,}$`)},
	{"supabase", regexp.MustCompile(`^sbp_[A-Za-z0-9_]{20,}$`)},
	{"stripe", regexp.MustCompile(`^(sk|rk)_(live|test)_[A-Za-z0-9]{16,}$`)},
	{"slack", regexp.MustCompile(`^xox[bp]-[A-Za-z0-9-]{20,}$`)},
	{"linear", regexp.MustCompile(`^lin_api_[A-Za-z0-9]{20,}$`)},
	{"resend", regexp.MustCompile(`^re_[A-Za-z0-9_]{20,}$`)},
	{"digitalocean", regexp.MustCompile(`^dop_v1_[0-9a-f]{32,}$`)},
	{"vercel", regexp.MustCompile(`^vcp_[A-Za-z0-9]{20,}$`)},
	{"capy", regexp.MustCompile(`^capy_[A-Za-z0-9_-]{40,}$`)},
	{"database", regexp.MustCompile(`^postgres(ql)?://[^\s:/@]+:[^\s@]+@[^\s]+$`)},
}

// Detect names the service a key belongs to, or returns "".
func Detect(key string) string {
	for _, f := range formats {
		if f.re.MatchString(key) {
			return f.service
		}
	}
	return ""
}

// Entry is a new everyday key with this service's standard rules.
func (s Service) Entry() vault.Entry {
	return vault.Entry{Service: s.ID, Name: s.ID, Drawer: vault.Daily, Hosts: append([]string(nil), s.Hosts...), Auth: s.Auth,
		Env: s.Env, Ask: "writes", Guard: s.Guard, RotateURL: s.RotateURL}
}
