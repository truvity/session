package audit_test

import (
	"strings"
	"testing"

	"github.com/truvity/audit/emitter"

	"github.com/truvity/session/internal/audit"
)

// ValidScope agrees with the emitter that refuses a scope at its start.
func TestTheScopeIsTheEmittersScope(t *testing.T) {
	table, err := audit.Table()
	if err != nil {
		t.Fatal(err)
	}
	tr, stop := audit.NewLines(&syncBuffer{}).Mount()
	defer stop()
	check := func(scope string, want bool) {
		t.Helper()
		if got := audit.ValidScope(scope); got != want {
			t.Errorf("ValidScope(%q) = %v", scope, got)
		}
		_, err := emitter.New(emitter.Config{Product: audit.Product, Release: "0.0.0-dev", Scope: scope, Component: audit.Component,
			Table: table, Transport: tr})
		if (err == nil) != want {
			t.Errorf("the emitter on %q: %v", scope, err)
		}
	}
	for _, s := range []string{"local", "production", "A", "9", "A.b_c-1", strings.Repeat("a", 64)} {
		check(s, true)
	}
	for _, s := range []string{"", "   ", strings.Repeat("a", 65), "a/b", "a b", " a", "a ", "a\n", ".a", "-a", "_a", "@", "a@b", "é"} {
		check(s, false)
	}
	// Every byte, first and later.
	for i := range 128 {
		c := string(rune(i))
		for _, s := range []string{c, "a" + c} {
			_, err := emitter.New(emitter.Config{Product: audit.Product, Release: "0.0.0-dev", Scope: s, Component: audit.Component,
				Table: table, Transport: tr})
			if audit.ValidScope(s) != (err == nil) {
				t.Errorf("%q: ValidScope %v, the emitter: %v", s, audit.ValidScope(s), err)
			}
		}
	}
}
