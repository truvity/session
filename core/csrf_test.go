package core_test

import (
	"context"
	"strings"
	"testing"

	"github.com/truvity/session/core"
)

// withFormRoutes adds a route that sets csrf: same-origin and its default twin, ahead of the routes of testRules.
func withFormRoutes(o *core.Options) {
	o.Rules.Routes = append([]core.Route{
		{Name: "forms", Prefix: "/forms/", Mode: core.ModeSession, CSRF: core.CSRFModeSameOrigin},
		{Name: "twin", Prefix: "/twin/", Mode: core.ModeSession},
		{Name: "explicit", Prefix: "/explicit/", Mode: core.ModeSession, CSRF: core.CSRFModeHeader},
	}, o.Rules.Routes...)
}

// Decision 0049: on a route with csrf: same-origin a state-changing request passes on the origin checks alone, with no
// X-Requested-With; a route that keeps the default is held to S5 as before.
func TestCSRFSameOriginRoute(t *testing.T) {
	e := newEnv(t, "storetest", withFormRoutes)
	ck := e.cookie(e.signIn(t, "alice", "sid-1"))
	const own = "https://docs.example.test"
	cases := []struct {
		name     string
		method   string
		headers  []string
		sameOK   bool // on the same-origin route
		headerOK bool // on a route that keeps the default
	}{
		{"a form POST from the site's own page", "POST", []string{"Origin", own, "Sec-Fetch-Site", "same-origin"}, true, false},
		{"a form POST with Origin alone", "POST", []string{"Origin", own}, true, false},
		{"no Origin, Sec-Fetch-Site same-origin", "POST", []string{"Sec-Fetch-Site", "same-origin"}, true, false},
		{"the same with the header", "POST", []string{"X-Requested-With", "XMLHttpRequest", "Origin", own}, true, true},
		{"a PUT from the site's own page", "PUT", []string{"Origin", own, "Sec-Fetch-Site", "same-origin"}, true, false},
		{"a cross-site Origin", "POST", []string{"X-Requested-With", "XMLHttpRequest", "Origin", "https://evil.example.test"}, false, false},
		{"a cross-site Origin without the header", "POST", []string{"Origin", "https://evil.example.test", "Sec-Fetch-Site", "cross-site"}, false, false},
		{"Sec-Fetch-Site cross-site", "POST", []string{"Sec-Fetch-Site", "cross-site"}, false, false},
		{"Sec-Fetch-Site cross-site with the site's Origin", "POST", []string{"Origin", own, "Sec-Fetch-Site", "cross-site"}, false, false},
		{"Sec-Fetch-Site same-site (a sibling host)", "POST", []string{"Origin", own, "Sec-Fetch-Site", "same-site"}, false, false},
		{"Sec-Fetch-Site none", "POST", []string{"Sec-Fetch-Site", "none"}, false, false},
		{"a sibling subdomain's Origin", "POST", []string{"Origin", "https://other.example.test", "Sec-Fetch-Site", "same-site"}, false, false},
		{"Origin null", "POST", []string{"Origin", "null"}, false, false},
		{"plain http Origin", "POST", []string{"Origin", "http://docs.example.test"}, false, false},
		{"neither Origin nor Sec-Fetch-Site", "POST", []string{}, false, false},
		{"neither, with the header", "POST", []string{"X-Requested-With", "XMLHttpRequest"}, false, false},
		{"a safe method needs nothing", "GET", []string{}, true, true},
	}
	for _, route := range []struct {
		prefix string
		same   bool
	}{{"/forms/x", true}, {"/twin/x", false}, {"/explicit/x", false}} {
		for _, tc := range cases {
			t.Run(route.prefix+" "+tc.name, func(t *testing.T) {
				want := tc.headerOK
				if route.same {
					want = tc.sameOK
				}
				d := e.core.Check(context.Background(), req(tc.method, route.prefix, append([]string{"Cookie", ck}, tc.headers...)...))
				if want != (d.Outcome == core.Allow) {
					t.Fatalf("got %+v, want allowed=%v", d, want)
				}
				if !want && (d.Status != 403 || d.Reason != "csrf" || body(t, d)["error"] != "csrf") {
					t.Fatalf("a refusal is the same refusal: got %+v", d)
				}
			})
		}
	}
	// The setting is the route's: another route of the same site keeps S5.
	d := e.core.Check(context.Background(), req("POST", "/api/x", "Cookie", ck, "Origin", own, "Sec-Fetch-Site", "same-origin"))
	if d.Outcome != core.Deny || d.Reason != "csrf" {
		t.Fatalf("another route: got %+v", d)
	}
	// A refusal on a same-origin route is audited as on any route.
	n := 0
	for _, ev := range e.audit.Events() {
		if ev.Kind == core.EventDenied && ev.Reason == "csrf" && ev.Route == "forms" {
			n++
		}
	}
	if n == 0 {
		t.Fatal("no csrf denial of the same-origin route was audited")
	}
}

// A POST without a session on a same-origin route is a sign-in question first, as on any route.
func TestCSRFSameOriginRouteWithoutASession(t *testing.T) {
	e := newEnv(t, "storetest", withFormRoutes)
	d := e.core.Check(context.Background(), req("POST", "/forms/x", "Origin", "https://docs.example.test"))
	if d.Status != 401 || d.Reason != "login_required" {
		t.Fatalf("got %+v", d)
	}
}

// CSRFOK, which logout calls, is not changed by the route setting: it keeps the header.
func TestCSRFOKStillNeedsTheHeader(t *testing.T) {
	e := newEnv(t, "storetest", withFormRoutes)
	h := req("POST", "/_session/logout", "Origin", "https://docs.example.test", "Sec-Fetch-Site", "same-origin").Header
	if e.core.CSRFOK("POST", h) {
		t.Fatal("CSRFOK passed a POST without the header")
	}
	h.Set(core.CSRFHeader, core.CSRFValue)
	if !e.core.CSRFOK("POST", h) {
		t.Fatal("CSRFOK refused a POST with the header and the site's origin")
	}
}

func TestCSRFModeIsValidated(t *testing.T) {
	base := func(rt core.Route) core.Rules {
		return core.Rules{Site: "docs", Host: "h", Routes: []core.Route{rt}}
	}
	ok := []core.Route{
		{Prefix: "/", Mode: core.ModeSession},
		{Prefix: "/", Mode: core.ModeSession, CSRF: core.CSRFModeHeader},
		{Prefix: "/", Mode: core.ModeSession, CSRF: core.CSRFModeSameOrigin},
		{Prefix: "/", Mode: core.ModeIdentityHeader, CSRF: core.CSRFModeSameOrigin},
		{Prefix: "/", Mode: core.ModeExchange, Audience: "a", CSRF: core.CSRFModeSameOrigin},
		{Prefix: "/", Mode: core.ModePublic, CSRF: core.CSRFModeHeader},
	}
	for i, rt := range ok {
		if err := base(rt).WithDefaults().Validate(); err != nil {
			t.Errorf("route %d refused: %v", i, err)
		}
	}
	bad := map[string]core.Route{
		"unknown value":      {Prefix: "/", Mode: core.ModeSession, CSRF: "none"},
		"a boolean spelling": {Prefix: "/", Mode: core.ModeSession, CSRF: "false"},
		"capitalised":        {Prefix: "/", Mode: core.ModeSession, CSRF: "Same-Origin"},
		"on a public route":  {Prefix: "/", Mode: core.ModePublic, CSRF: core.CSRFModeSameOrigin},
		"on a bearer route":  {Prefix: "/", Mode: core.ModeIdentityHeader, Callers: core.CallersBearer, CSRF: core.CSRFModeSameOrigin},
		"same-site":          {Prefix: "/", Mode: core.ModeSession, CSRF: "same-site"},
	}
	for name, rt := range bad {
		rules := base(rt)
		if rt.Callers != "" {
			rules.Issuers = []core.SiteIssuer{{ID: "corp", Identifier: "https://issuer.example.test"}}
			rules.Routes[0].Bearer.Audience = "https://api.example.test/"
		}
		err := rules.WithDefaults().Validate()
		if err == nil || !strings.Contains(err.Error(), "csrf") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A route that takes both callers has a cookie path, so the setting is for it.
	both := base(core.Route{Prefix: "/", Mode: core.ModeIdentityHeader, Callers: core.CallersBoth, CSRF: core.CSRFModeSameOrigin})
	both.Issuers = []core.SiteIssuer{{ID: "corp", Identifier: "https://issuer.example.test"}}
	both.Routes[0].Bearer.Audience = "https://api.example.test/"
	if err := both.WithDefaults().Validate(); err != nil {
		t.Errorf("callers both: %v", err)
	}
}
