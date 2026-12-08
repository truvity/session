package core_test

import (
	"context"
	"strings"
	"testing"

	"github.com/truvity/session/core"
)

// The small settings of decision 0041 that belong to the core: the header matchers of a route's redirect, the list form of a
// bearer's audience, and the post-logout redirect setting.

func denyRules(match ...core.HeaderMatch) core.Rules {
	return core.Rules{Site: "docs", Host: "docs.example.test", Routes: []core.Route{
		{Name: "app", Prefix: "/app/", Mode: core.ModeSession, Unauthenticated: core.UnauthenticatedRedirect, DenyRedirect: match},
		{Name: "page", Prefix: "/page/", Mode: core.ModeSession, DenyRedirect: match},
		{Prefix: "/", Mode: core.ModeSession},
	}}
}

// A request a matcher matches gets the 401 where the route would redirect, on a route that always redirects and on one that
// redirects a navigation; one that no matcher matches is as before.
func TestADenyRedirectMatcherTurnsTheRedirectInto401(t *testing.T) {
	e := newEnv(t, "storetest", func(o *core.Options) {
		o.Rules = denyRules(
			core.HeaderMatch{Name: "x-requested-with", Exact: "XMLHttpRequest"},
			core.HeaderMatch{Name: "x-client", Prefix: "robot/"},
			core.HeaderMatch{Name: "x-client", Suffix: "-cli"},
			core.HeaderMatch{Name: "x-trace", Regex: `ajax-[0-9]+`})
	})
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		r    core.Request
		want core.Outcome
	}{
		{"no header, redirect route", req("GET", "/app/x"), core.Redirect},
		{"exact match", req("GET", "/app/x", "X-Requested-With", "XMLHttpRequest"), core.Deny},
		{"exact is exact", req("GET", "/app/x", "X-Requested-With", "xmlhttprequest"), core.Redirect},
		{"header names are case-free", req("GET", "/app/x", "x-REQUESTED-with", "XMLHttpRequest"), core.Deny},
		{"prefix", req("GET", "/app/x", "X-Client", "robot/1.0"), core.Deny},
		{"prefix is not contains", req("GET", "/app/x", "X-Client", "a-robot/1.0"), core.Redirect},
		{"suffix", req("GET", "/app/x", "X-Client", "mytool-cli"), core.Deny},
		{"regex", req("GET", "/app/x", "X-Trace", "ajax-42"), core.Deny},
		{"regex matches the whole value", req("GET", "/app/x", "X-Trace", "ajax-42x"), core.Redirect},
		{"a navigation of the default route", nav("/page/x"), core.Redirect},
		{"a navigation with the header, default route", nav("/page/x", "X-Requested-With", "XMLHttpRequest"), core.Deny},
		{"a route with no matcher", nav("/other", "X-Requested-With", "XMLHttpRequest"), core.Redirect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := e.core.Check(ctx, tc.r)
			if d.Outcome != tc.want || d.Reason != "login_required" {
				t.Fatalf("got outcome %v reason %q, want %v", d.Outcome, d.Reason, tc.want)
			}
			if tc.want == core.Deny {
				if b := body(t, d); d.Status != 401 || !strings.HasPrefix(b["login_url"], "/_session/login?return_to=") {
					t.Fatalf("status %d body %v: the 401 carries the login address, as every 401 of a browser route does", d.Status, b)
				}
			}
		})
	}
}

func TestBadDenyRedirectMatchersAreRefused(t *testing.T) {
	e := newEnv(t, "storetest")
	bad := map[string]core.Rules{
		"no name":                       denyRules(core.HeaderMatch{Exact: "x"}),
		"a name that is no token":       denyRules(core.HeaderMatch{Name: "x y", Exact: "x"}),
		"no value":                      denyRules(core.HeaderMatch{Name: "x"}),
		"two values":                    denyRules(core.HeaderMatch{Name: "x", Exact: "a", Prefix: "b"}),
		"a regex that is not RE2":       denyRules(core.HeaderMatch{Name: "x", Regex: `(?=a)`}),
		"a regex that does not compile": denyRules(core.HeaderMatch{Name: "x", Regex: `(`}),
		"too many": func() core.Rules {
			var m []core.HeaderMatch
			for i := 0; i <= core.MaxDenyRedirect; i++ {
				m = append(m, core.HeaderMatch{Name: "x", Exact: "a"})
			}
			return denyRules(m...)
		}(),
		"on a 401 route": func() core.Rules {
			r := denyRules(core.HeaderMatch{Name: "x", Exact: "a"})
			r.Routes[0].Unauthenticated = core.Unauthenticated401
			return r
		}(),
		"on a public route": func() core.Rules {
			r := denyRules(core.HeaderMatch{Name: "x", Exact: "a"})
			r.Routes[0].Mode, r.Routes[0].Unauthenticated = core.ModePublic, core.UnauthenticatedDefault
			return r
		}(),
	}
	for name, rules := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := core.New(core.Options{Rules: rules, Items: e.items, Seal: e.seal}); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// The list form of a bearer audience: a token whose aud holds one of them passes, and the rules refuse two forms at once, a list over
// eight, a duplicate and an empty entry.
func TestABearerRouteMayTakeAListOfAudiences(t *testing.T) {
	k := newBearerKit(t)
	ctx := context.Background()
	rules := bearerRules()
	rules.Routes[0].Bearer = core.BearerRoute{Audiences: []string{"portal-api", apiAud}}
	e := newEnv(t, "storetest", func(o *core.Options) {
		o.Rules = rules
		o.Identity = &fakeSigner{}
		o.Bearer = map[string]core.BearerVerifier{corpIssuer: k.verifier, jwtIssuer: k.jwtVerif}
	})
	at := func(aud ...string) core.Request {
		c := k.claims()
		c["aud"] = aud
		return req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, c)))
	}
	for _, tc := range []struct {
		name string
		aud  []string
		want core.Outcome
	}{
		{"the first", []string{"portal-api"}, core.Allow},
		{"the second", []string{apiAud}, core.Allow},
		{"among others", []string{"other", apiAud}, core.Allow},
		{"none of them", []string{"other"}, core.Deny},
		{"a part of one", []string{"portal"}, core.Deny},
	} {
		if d := e.core.Check(ctx, at(tc.aud...)); d.Outcome != tc.want {
			t.Errorf("%s: %+v", tc.name, d)
		}
	}

	for name, br := range map[string]core.BearerRoute{
		"both forms":               {Audience: apiAud, Audiences: []string{"a"}},
		"more than eight":          {Audiences: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}},
		"the same twice":           {Audiences: []string{"a", "a"}},
		"an empty one":             {Audiences: []string{"a", ""}},
		"a space":                  {Audiences: []string{"a b"}},
		"an http URL":              {Audiences: []string{"http://api.example.test/"}},
		"an empty list is no list": {Audiences: []string{}},
	} {
		r := bearerRules()
		r.Routes[0].Bearer = br
		if _, err := core.New(core.Options{Rules: r, Items: k.items, Seal: k.seal, Identity: &fakeSigner{},
			Issuers: map[string]core.Issuer{corpIssuer: &fakeIssuer{}, jwtIssuer: &fakeIssuer{}}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if (core.BearerRoute{}).IsZero() != true || (core.BearerRoute{Audiences: []string{"a"}}).IsZero() {
		t.Fatal("IsZero")
	}
}

func TestThePostLogoutRedirectSetting(t *testing.T) {
	for _, ok := range []string{"", "none", "/", "/loggedout", "/a/b?x=1", "https://app.example.com/bye", "https://example.com:8443/x?y=z"} {
		if err := core.CheckPostLogoutRedirect(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"//evil.example.com/", "/a#b", "/a b", `/a\b`, "http://example.com/", "https://user@example.com/", "https://example.com/#f",
		"https:///x", "javascript:alert(1)", "loggedout", "None", "/" + strings.Repeat("a", 2048), "/a\x00b", "/a\nb"} {
		if err := core.CheckPostLogoutRedirect(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	const origin = "https://docs.example.test"
	for _, tc := range []struct{ setting, param, landing string }{
		{"", origin + "/", origin + "/"},
		{"none", "", origin + "/"},
		{"/bye", origin + "/bye", origin + "/bye"},
		{"https://app.example.com/bye", "https://app.example.com/bye", "https://app.example.com/bye"},
	} {
		if p, l := core.PostLogoutTarget(origin, tc.setting); p != tc.param || l != tc.landing {
			t.Errorf("%q: %q %q", tc.setting, p, l)
		}
	}
}
