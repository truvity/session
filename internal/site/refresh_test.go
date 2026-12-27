package site_test

import (
	"strings"
	"testing"

	"github.com/truvity/session/internal/site"
)

// session.refresh_every_route reaches the core's rules, and is off when the file does not say (decision 0061).
func TestRefreshEveryRouteIsOffUnlessTheSiteSaysSo(t *testing.T) {
	const doc = `site: tools
host: tools.example.com
issuers:
  - id: corp
    label: Example Corp
    issuer: https://issuer.example.com
    client: { id: session-tools, auth: private_key_jwt }
    scopes: [openid]
session: { max: 8h }
routes:
  - match: { prefix: / }
    mode: session
`
	for want, text := range map[bool]string{
		false: doc,
		true:  strings.Replace(doc, "{ max: 8h }", "{ max: 8h, refresh_every_route: true }", 1),
	} {
		f, err := site.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		r, err := f.Rules()
		if err != nil || r.RefreshEveryRoute != want {
			t.Fatalf("refresh every route %v, want %v (%v)", r.RefreshEveryRoute, want, err)
		}
	}
}
