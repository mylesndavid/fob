package catalog

import (
	"strings"
	"testing"
)

func TestDetect(t *testing.T) {
	x := strings.Repeat("a1", 24)
	for key, want := range map[string]string{
		"ghp_" + x: "github", "github_pat_" + x: "github", "sk-ant-api03-" + x: "anthropic", "sk-or-v1-" + x: "openrouter",
		"sk-proj-" + x: "openai", "sbp_" + x: "supabase", "sk_live_" + x: "stripe", "rk_test_" + x: "stripe", "xoxb-" + x: "slack",
		"lin_api_" + x: "linear", "re_" + x: "resend", "dop_v1_" + x: "digitalocean", "postgres://u:p@host/db": "database",
		"sk-" + x: "", "hello": "", "": "", "my key is ghp_" + x: "", "ghp_" + x + "\nother": "", "https://github.com/ghp_" + x: "",
	} {
		if got := Detect(key); got != want {
			t.Errorf("%.12s…: %q, want %q", key, got, want)
		}
	}
	for _, f := range formats {
		if _, known := Get(f.service); !known {
			t.Errorf("%s is not in the catalog", f.service)
		}
	}
}
