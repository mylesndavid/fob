// Package report answers two questions: "would I survive an attack?" and
// "I'm being attacked, what do I do first?"
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"fob/internal/catalog"
	"fob/internal/vault"
)

func by(entries []vault.Entry) map[string][]vault.Entry {
	m := map[string][]vault.Entry{}
	for _, e := range entries {
		m[e.Service] = append(m[e.Service], e)
	}
	return m
}

func sorted(m map[string][]vault.Entry) []catalog.Service {
	var out []catalog.Service
	for id := range m {
		s, _ := catalog.Get(id)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tier != out[j].Tier {
			return out[i].Tier < out[j].Tier
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func hasRoot(es []vault.Entry) bool {
	for _, e := range es {
		if e.Drawer == vault.Breakglass {
			return true
		}
	}
	return false
}

func usable(es []vault.Entry) bool {
	for _, e := range es {
		if e.File == "" && (len(e.Hosts) > 0 || e.Env != "") {
			return true
		}
	}
	return false
}

// Checkup lists what would hurt most if you were attacked today.
func Checkup(entries []vault.Entry, c vault.Config, now time.Time) []string {
	var gaps []string
	m := by(entries)
	if !hasRoot(m["google"]) && !hasRoot(m["email"]) {
		gaps = append(gaps, "No way back into your email. Whoever controls it can reset everything else.\n  Fix: fob add google --breakglass   (or: fob add email --breakglass)")
	}
	if !hasRoot(m["registrar"]) && !hasRoot(m["cloudflare"]) {
		gaps = append(gaps, "No owner login for your domains.\n  Fix: fob add registrar --breakglass")
	}
	for _, s := range sorted(m) {
		if !usable(m[s.ID]) {
			continue // a saved login is already the way back in
		}
		if s.ID == "google" || s.ID == "email" || s.ID == "registrar" || hasRoot(m[s.ID]) {
			continue
		}
		root := s.Root
		if root == "" {
			root = "owner login and recovery codes"
		}
		gaps = append(gaps, fmt.Sprintf("You can use %s but could not take it back. Missing: %s.\n  Fix: fob add %s --breakglass", s.Title, root, s.ID))
	}
	newest := time.Time{}
	for _, e := range entries {
		if e.Rotated.After(newest) {
			newest = e.Rotated
		}
	}
	switch {
	case c.LastClone.IsZero():
		gaps = append(gaps, "There is no backup. If this drive is lost or fails, every key on it is gone.\n  Fix: plug in a second drive, then: fob clone /path/to/drive")
	case newest.After(c.LastClone):
		gaps = append(gaps, "Your backup is older than your newest key.\n  Fix: fob clone /path/to/drive")
	}
	for _, e := range entries {
		if e.Drawer == vault.Daily && now.Sub(e.Rotated) > 90*24*time.Hour {
			gaps = append(gaps, fmt.Sprintf("“%s” has not been replaced for %d days.\n  Fix: make a new one, then: fob rotate %s", e.Name, int(now.Sub(e.Rotated).Hours()/24), e.Name))
		}
	}
	return gaps
}

// Incident writes a recovery checklist in the order accounts must be retaken.
func Incident(entries []vault.Entry, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Recovery plan\n\nMade %s from the keys on this drive. It contains no secrets.\n\n", now.Format("2006-01-02 15:04"))
	b.WriteString(`## 0. Before you touch anything

- [ ] Use a device you trust. If this computer may be infected, stop: unplug the drive and continue on a clean one.
- [ ] Do not enter your break-glass password on a device you doubt.
- [ ] Note the time and anything odd you saw. Take screenshots before you clean up.
- [ ] Money moving or production down? Contact that provider's support now and work through this list in parallel.

Work from the top. An attacker who still holds your email can undo everything below it.
`)
	m := by(entries)
	if len(m["google"])+len(m["email"]) == 0 {
		m["email"] = nil
	}
	if len(m["registrar"])+len(m["cloudflare"]) == 0 {
		m["registrar"] = nil
	}
	tier, n := 0, 0
	for _, s := range sorted(m) {
		if s.Tier != tier {
			tier = s.Tier
			n++
			fmt.Fprintf(&b, "\n## %d. %s\n", n, catalog.Tiers[tier])
		}
		fmt.Fprintf(&b, "\n### %s\n\n", s.Title)
		if hasRoot(m[s.ID]) {
			for _, e := range m[s.ID] {
				if e.Drawer == vault.Breakglass {
					fmt.Fprintf(&b, "Way back in: `fob reveal %s`%s\n", e.Name, account(e))
				}
			}
			b.WriteString("\n")
		} else if s.ID != catalog.SavedFile {
			b.WriteString("**No owner credentials on this drive.** If you are locked out, start account recovery with the provider now; it can take days.\n\n")
		}
		for _, step := range s.Recover {
			fmt.Fprintf(&b, "- [ ] %s\n", step)
		}
		for _, e := range m[s.ID] {
			if e.Drawer != vault.Daily {
				continue
			}
			where := ""
			if e.RotateURL != "" {
				where = " at " + e.RotateURL
			}
			fmt.Fprintf(&b, "- [ ] Replace “%s”%s%s, then `fob rotate %s`\n", e.Name, account(e), where, e.Name)
		}
	}
	fmt.Fprintf(&b, `
## %d. Close the door

- [ ] Find where the keys leaked from (.env files, chat, notes, CI settings, shell history) and delete them there.
- [ ] Read what was done with this drive's keys: `+"`fob log`"+`
- [ ] Change both passwords: `+"`fob password` and `fob password --breakglass`"+`
- [ ] Make a fresh backup: `+"`fob clone /path/to/drive`"+`
- [ ] Look for remaining gaps: `+"`fob checkup`"+`
`, n+1)
	return b.String()
}

func account(e vault.Entry) string {
	if e.Account == "" {
		return ""
	}
	return " (" + e.Account + ")"
}
