package catalog

import (
	"fmt"
	"testing"
)

func TestVars(t *testing.T) {
	got := fmt.Sprintf("%q", Vars("# comment\r\nA=1\n export B = two words # note\nC='it is #1'\nD=\"line\\nbreak\"\nE=\nF=pa$$word\nG=\"-----BEGIN\nabc==\n-----END\"\nnot a variable\nH=a=b=="))
	want := `[["A" "1"] ["B" "two words"] ["C" "it is #1"] ["D" "line\nbreak"] ["E" ""] ["F" "pa$$word"] ["G" "-----BEGIN\nabc==\n-----END"] ["H" "a=b=="]]`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	for name, want := range map[string]bool{".env": true, ".env.local": true, "prod.env": true, "shop.env.local": true, "env": false, "key.pem": false, "environment": false} {
		if IsVars(name) != want {
			t.Errorf("IsVars(%q) = %v", name, !want)
		}
	}
}
