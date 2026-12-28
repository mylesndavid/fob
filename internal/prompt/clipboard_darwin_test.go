//go:build !fobtest

package prompt

import (
	"context"
	"testing"
)

// Uses the "ruler" pasteboard so the person's own clipboard is left alone.
func TestClipboard(t *testing.T) {
	ctx, p := context.Background(), pasteboard{"ruler"}
	set := func(s string) {
		if err := p.Write(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	const v = "code-1\ncode-2 é \"quoted\"\ncode-3"
	set(v)
	if got, err := p.Read(ctx); err != nil || got != v {
		t.Fatalf("%q %v", got, err)
	}
	set("something newer")
	if err := p.Clear(ctx, v); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.Read(ctx); got != "something newer" {
		t.Errorf("cleared something it should not have: %q", got)
	}
	if err := p.Clear(ctx, "something newer"); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.Read(ctx); got != "" {
		t.Errorf("not cleared: %q", got)
	}
}
