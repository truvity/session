package docsexample_test

import (
	"testing"

	"github.com/truvity/session/internal/docsexample"
)

func TestShows(t *testing.T) {
	const out = "a\nb\nc\nd\ne\n"
	for _, c := range []struct {
		shown string
		want  bool
	}{
		{"a\nb\nc\nd\ne", true},
		{"a\nb\nc\nd", false},
		{"a\n...\ne", true},
		{"...\nc\n...", true},
		{"a\n# ...\nc\n...", true},
		{"a\n...\nb\n...", true},
		{"a\n...\nx\n...", false},
		{"b\n...", false},
		{"...\nd", false},
		{"...\nc\n...\nb\n...", false},
		{"a\n...\na", false},
	} {
		if got := docsexample.Shows(c.shown, out); got != c.want {
			t.Errorf("Shows(%q) = %v, want %v", c.shown, got, c.want)
		}
	}
}
