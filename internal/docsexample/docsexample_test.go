package docsexample_test

import (
	"os"
	"strings"
	"testing"

	"github.com/truvity/session/internal/docsexample"
)

// The proxies page shows the gRPC filter of the Envoy example. It stays lines of the file that the tests run in Envoy.
func TestProxiesPageShowsTheEnvoyFilter(t *testing.T) {
	page, err := os.ReadFile(docsexample.Root("docs/proxies.md"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(docsexample.Root("examples/envoy/envoy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(page), "<!-- example: ext_authz -->\n\n```yaml\n")
	if !ok {
		t.Fatal("docs/proxies.md has no block marked for ext_authz")
	}
	block, _, ok := strings.Cut(after, "```\n")
	if !ok || !docsexample.Shows(block, string(file)) {
		t.Errorf("the block ext_authz of docs/proxies.md is not in examples/envoy/envoy.yaml")
	}
}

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
