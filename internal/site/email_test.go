package site_test

import (
	"strings"
	"testing"

	"github.com/truvity/session/internal/site"
)

// The site file's email_header (decision 0057): off unless named, and only a header name that is not the proxy's or session's.
func TestTheEmailHeaderOfASiteFile(t *testing.T) {
	with := func(line string) string { return strings.Replace(good, "site: docs", "site: docs\n"+line, 1) }
	for text, want := range map[string]string{good: "", with("email_header: x-auth-request-email"): "x-auth-request-email"} {
		f, err := site.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		r, err := f.Rules()
		if err != nil {
			t.Fatal(err)
		}
		if r.EmailHeader != want {
			t.Errorf("email_header %q, want %q", r.EmailHeader, want)
		}
	}
	for _, bad := range []string{"email_header: cookie", "email_header: X-Email", "email_header: x-session-identity"} {
		if _, err := site.Parse([]byte(with(bad))); err == nil || !strings.Contains(err.Error(), "email_header") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
