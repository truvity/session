package site_test

import (
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/site"
)

// The small settings of decision 0041: resources and endpoint overrides of an issuer, the post-logout redirect, the header matchers of
// a route, and the list of a bearer's audiences.
const withSettings = `
site: docs
host: docs.example.test
issuers:
  - id: corp
    label: Example Corp
    issuer: https://issuer.example.test/realms/docs
    client: { id: session-docs, auth: private_key_jwt }
    scopes: [openid]
    resources: [https://api.example.test/, https://other.example.test/v1]
    endpoints:
      authorization: https://issuer.example.test/auth
      token: https://issuer.example.test/token
      end_session: https://issuer.example.test/logout
signin:
  post_logout_redirect: /loggedout
routes:
  - match: { prefix: /app/ }
    mode: session
    unauthenticated: redirect
    deny_redirect:
      headers:
        - { name: x-requested-with, exact: XMLHttpRequest }
        - { name: accept, prefix: application/json }
        - { name: x-trace, regex: "ajax-[0-9]+" }
  - match: { prefix: /api/ }
    mode: identity-header
    callers: both
    bearer:
      audiences: [portal-api, https://api.example.test/]
`

func TestTheSmallSettingsAreRead(t *testing.T) {
	f, err := site.Parse([]byte(withSettings))
	if err != nil {
		t.Fatal(err)
	}
	is := f.Issuers[0]
	if len(is.Resources) != 2 || is.Endpoints.Token != "https://issuer.example.test/token" || is.Endpoints.EndSession == "" || is.Endpoints.Authorization == "" ||
		f.PostLogoutRedirect() != "/loggedout" {
		t.Fatalf("%+v %q", is, f.PostLogoutRedirect())
	}
	r, err := f.Rules()
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Routes[0].DenyRedirect; len(got) != 3 || got[0] != (core.HeaderMatch{Name: "x-requested-with", Exact: "XMLHttpRequest"}) || got[2].Regex != "ajax-[0-9]+" {
		t.Fatalf("%+v", got)
	}
	if got := r.Routes[1].Bearer.Audiences; len(got) != 2 || r.Routes[1].Bearer.Audience != "" {
		t.Fatalf("%+v", r.Routes[1].Bearer)
	}
}

func TestTheSmallSettingsAreChecked(t *testing.T) {
	for name, c := range map[string]struct{ from, to, want string }{
		"a resource that is http":          {"https://api.example.test/,", "http://api.example.test/,", "resources[0]"},
		"a resource with a fragment":       {"https://other.example.test/v1]", "https://other.example.test/v1#x]", "resources[1]"},
		"the same resource twice":          {"https://other.example.test/v1]", "https://api.example.test/]", "listed twice"},
		"an endpoint that is a path":       {"token: https://issuer.example.test/token", "token: /token", "endpoints.token"},
		"an endpoint with user info":       {"authorization: https://issuer.example.test/auth", "authorization: https://u@issuer.example.test/auth", "endpoints.authorization"},
		"a post-logout that is a host":     {"post_logout_redirect: /loggedout", "post_logout_redirect: //evil.example.com/", "signin.post_logout_redirect"},
		"a post-logout that is http":       {"post_logout_redirect: /loggedout", "post_logout_redirect: http://docs.example.test/", "signin.post_logout_redirect"},
		"a matcher with two kinds":         {"{ name: accept, prefix: application/json }", "{ name: accept, prefix: a, exact: b }", "exactly one"},
		"a matcher with a bad regex":       {`regex: "ajax-[0-9]+"`, `regex: "("`, "regex"},
		"a matcher on a 401 route":         {"unauthenticated: redirect", `unauthenticated: "401"`, "never redirects"},
		"two forms of the audience":        {"audiences: [portal-api, https://api.example.test/]", "audience: a\n      audiences: [b]", "two forms"},
		"a list audience that is a client": {"audiences: [portal-api, https://api.example.test/]", "audiences: [portal-api, session-docs]", "sign-in client"},
		"an unknown key of a matcher":      {"{ name: accept, prefix: application/json }", "{ name: accept, contains: json }", "contains"},
		"an unknown endpoint":              {"token: https://issuer.example.test/token", "par: https://issuer.example.test/token", "par"},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(withSettings, c.from) {
				t.Fatalf("the test file lacks %q", c.from)
			}
			_, err := site.Parse([]byte(strings.Replace(withSettings, c.from, c.to, 1)))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error with %q, got %v", c.want, err)
			}
		})
	}
	// The post-logout redirect may be an https URL, "none" or left out.
	for _, ok := range []string{"post_logout_redirect: https://docs.example.test/bye", "post_logout_redirect: none"} {
		if _, err := site.Parse([]byte(strings.Replace(withSettings, "post_logout_redirect: /loggedout", ok, 1))); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}
