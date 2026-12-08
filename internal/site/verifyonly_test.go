package site_test

import (
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/site"
)

// Verify-only issuers (decision 0040, login: false): an issuer that only vouches for bearer tokens.

const verifyOnlyIssuer = `  - id: robots
    login: false
    issuer: https://robots.example.test/realms/robots
`

const robotsOnlyRoute = `  - name: api
    match: { prefix: /api/ }
    mode: identity-header
    callers: bearer
    bearer:
      audience: https://api.example.test/
`

// withVerifyOnly is the good file with a verify-only issuer after the login issuer, and a route that takes both kinds of caller.
func withVerifyOnly(issuer string) string {
	return strings.Replace(bearerFile(bothRoute), "session:", issuer+"session:", 1)
}

// siteOf is a file of the issuers given as they are (no login issuer unless they have one), with the routes given.
func siteOf(issuers, routes string) string {
	return "site: docs\nhost: docs.example.test\nissuers:\n" + issuers + "routes:\n" + routes
}

func TestAVerifyOnlyIssuerBesideALoginIssuer(t *testing.T) {
	f, err := site.Parse([]byte(withVerifyOnly(strings.Replace(verifyOnlyIssuer, "https://robots.example.test/realms/robots\n",
		"https://robots.example.test/realms/robots\n    bearer:\n      typ: JWT\n", 1))))
	if err != nil {
		t.Fatal(err)
	}
	if !f.Issuers[0].CanLogin() || f.Issuers[1].CanLogin() || !f.HasLoginIssuer() {
		t.Fatalf("%+v", f.Issuers)
	}
	r, err := f.Rules()
	if err != nil {
		t.Fatal(err)
	}
	want := core.SiteIssuer{ID: "robots", Identifier: "https://robots.example.test/realms/robots", BearerTyp: core.BearerTypJWT, VerifyOnly: true}
	if len(r.Issuers) != 2 || r.Issuers[0].VerifyOnly || r.Issuers[1] != want {
		t.Fatalf("%+v", r.Issuers)
	}
	// login: true says what the absence of the key says.
	f, err = site.Parse([]byte(strings.Replace(good, "    label: Example Corp\n", "    login: true\n    label: Example Corp\n", 1)))
	if err != nil || !f.Issuers[0].CanLogin() {
		t.Fatalf("login: true: %v", err)
	}
}

// A site of verify-only issuers alone is a site of bearer callers: its routes take no browser.
func TestASiteOfVerifyOnlyIssuersAloneServesBearerRoutesOnly(t *testing.T) {
	f, err := site.Parse([]byte(siteOf(verifyOnlyIssuer, robotsOnlyRoute)))
	if err != nil {
		t.Fatal(err)
	}
	if f.HasLoginIssuer() {
		t.Fatal("a login issuer")
	}
	// A public route needs no sign-in, so it is no browser route in this sense.
	if _, err := site.Parse([]byte(siteOf(verifyOnlyIssuer, robotsOnlyRoute+"  - match: { prefix: /assets/ }\n    mode: public\n"))); err != nil {
		t.Fatalf("a public route: %v", err)
	}
}

// A route a browser may call, on a site nobody can sign in at, is refused at start: callers browser (also by default) and both.
func TestABrowserRouteOnASiteWithNoLoginIssuerIsRefused(t *testing.T) {
	cases := map[string]string{
		"callers browser by default": robotsOnlyRoute + "  - match: { prefix: / }\n    mode: session\n",
		"callers both":               strings.Replace(robotsOnlyRoute, "callers: bearer", "callers: both", 1),
		"callers browser, named":     robotsOnlyRoute + "  - match: { prefix: / }\n    mode: session\n    callers: browser\n",
	}
	for name, routes := range cases {
		_, err := site.Parse([]byte(siteOf(verifyOnlyIssuer, routes)))
		if err == nil || !strings.Contains(err.Error(), "no issuer of the site can log people in") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// With a login issuer beside it the same routes are fine.
	if _, err := site.Parse([]byte(withVerifyOnly(verifyOnlyIssuer))); err != nil {
		t.Fatal(err)
	}
}

func TestAVerifyOnlyIssuerHasNoClientScopesLabelResourcesOrEndpoints(t *testing.T) {
	cases := map[string]string{
		"a client":       verifyOnlyIssuer + "    client:\n      id: session-docs\n      auth: private_key_jwt\n",
		"a client's par": verifyOnlyIssuer + "    client:\n      par: unavailable\n",
		"scopes":         verifyOnlyIssuer + "    scopes: [openid]\n",
		"a label":        verifyOnlyIssuer + "    label: Robots\n",
		"resources":      verifyOnlyIssuer + "    resources: [https://api.example.test/]\n",
		"endpoints":      verifyOnlyIssuer + "    endpoints:\n      token: https://robots.example.test/token\n",
	}
	for name, issuer := range cases {
		_, err := site.Parse([]byte(withVerifyOnly(issuer)))
		if err == nil || !strings.Contains(err.Error(), "login: false") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A site-wide sign-in setting stays allowed: it is the site's, not the issuer's (decision 0043).
	if _, err := site.Parse([]byte(strings.Replace(withVerifyOnly(verifyOnlyIssuer), "session:", "signin:\n  remember_choice: 720h\n  post_logout_redirect: none\nsession:", 1))); err != nil {
		t.Errorf("signin settings beside a verify-only issuer: %v", err)
	}
	// The client is named in the message, so the person finds it.
	_, err := site.Parse([]byte(withVerifyOnly(cases["a client"])))
	if err == nil || !strings.Contains(err.Error(), "issuers[1].client") {
		t.Fatalf("%v", err)
	}
}

// The checks an issuer's entry always has: an id and an issuer once, an https issuer, and the bearer typ.
func TestAVerifyOnlyIssuerKeepsTheChecksOfEveryIssuer(t *testing.T) {
	cases := map[string]string{
		"an http issuer":        strings.Replace(verifyOnlyIssuer, "https://", "http://", 1),
		"a bad id":              strings.Replace(verifyOnlyIssuer, "id: robots", "id: Robots_1", 1),
		"the id of another":     strings.Replace(verifyOnlyIssuer, "id: robots", "id: corp", 1),
		"the issuer of another": strings.Replace(verifyOnlyIssuer, "https://robots.example.test/realms/robots", "https://issuer.example.test/realms/docs", 1),
		"a bad typ":             verifyOnlyIssuer + "    bearer:\n      typ: jwt\n",
		"login a string":        strings.Replace(verifyOnlyIssuer, "login: false", "login: no-way", 1),
	}
	for name, issuer := range cases {
		if _, err := site.Parse([]byte(withVerifyOnly(issuer))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A route's bearer audience is never the client of an issuer people sign in at; a verify-only issuer has no client, so its empty
// client id is no audience to refuse, and the rule still holds for the login issuer beside it.
func TestTheAudienceRuleWithAVerifyOnlyIssuer(t *testing.T) {
	text := withVerifyOnly(verifyOnlyIssuer)
	if _, err := site.Parse([]byte(strings.Replace(text, "https://api.example.test/", "session-docs", 1))); err == nil {
		t.Fatal("an audience that is the sign-in client")
	}
	if _, err := site.Parse([]byte(siteOf(verifyOnlyIssuer, strings.Replace(robotsOnlyRoute, "https://api.example.test/", "robots-api", 1)))); err != nil {
		t.Fatalf("an exchange client's id: %v", err)
	}
}

// The issuer's `bearer.audit` (decision 0040, the opt-in of 2026-12-08): "accepted" asks for a record of each accepted bearer, on a
// verify-only issuer or a login issuer. Unset, the default, asks for none, so a file without the key is as before.
func TestAnIssuersBearerAuditIsRead(t *testing.T) {
	audited := strings.Replace(verifyOnlyIssuer, "https://robots.example.test/realms/robots\n",
		"https://robots.example.test/realms/robots\n    bearer:\n      typ: JWT\n      audit: accepted\n", 1)
	f, err := site.Parse([]byte(withVerifyOnly(audited)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := f.Rules()
	if err != nil {
		t.Fatal(err)
	}
	want := core.SiteIssuer{ID: "robots", Identifier: "https://robots.example.test/realms/robots", BearerTyp: core.BearerTypJWT,
		BearerAudit: core.BearerAuditAccepted, VerifyOnly: true}
	if len(r.Issuers) != 2 || r.Issuers[0].BearerAudit != "" || r.Issuers[1] != want {
		t.Fatalf("%+v", r.Issuers)
	}
	// On a login issuer too.
	f, err = site.Parse([]byte(strings.Replace(bearerFile(bothRoute), "    scopes: [openid, profile, email]\n",
		"    scopes: [openid, profile, email]\n    bearer:\n      audit: accepted\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if r, err = f.Rules(); err != nil || r.Issuers[0].BearerAudit != core.BearerAuditAccepted {
		t.Fatalf("%+v %v", r.Issuers, err)
	}
	// Without the key, none: the file of every site before this key.
	f, err = site.Parse([]byte(withVerifyOnly(verifyOnlyIssuer)))
	if err != nil {
		t.Fatal(err)
	}
	if r, _ = f.Rules(); r.Issuers[0].BearerAudit != "" || r.Issuers[1].BearerAudit != "" {
		t.Fatalf("%+v", r.Issuers)
	}
}

// An unknown value is an error when the file is loaded, as an unknown typ is.
func TestAnUnknownBearerAuditIsRefused(t *testing.T) {
	for _, value := range []string{"all", "Accepted", "true", "none", "refused", `""`} {
		issuer := verifyOnlyIssuer + "    bearer:\n      audit: " + value + "\n"
		_, err := site.Parse([]byte(withVerifyOnly(issuer)))
		if value == `""` {
			// An empty value says what no key says.
			if err != nil {
				t.Errorf("an empty audit: %v", err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "bearer.audit") {
			t.Errorf("audit: %s: %v", value, err)
		}
	}
	// A key that is not a setting is refused as ever: the file is read with its known keys.
	if _, err := site.Parse([]byte(withVerifyOnly(verifyOnlyIssuer + "    bearer:\n      auditing: accepted\n"))); err == nil {
		t.Error("an unknown key under bearer")
	}
}
