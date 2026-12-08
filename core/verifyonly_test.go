package core_test

import (
	"context"
	"strings"
	"testing"

	"github.com/truvity/session/core"
)

// Verify-only issuers (decision 0040, login: false), the core's part: a bearer of such an issuer is accepted and its identity header
// names the issuer; no session of it is a session; and a site nobody can sign in at refuses the routes a browser may call.

const robotsIssuer = "https://robots.example.test" // verify-only

func verifyOnlyRules() core.Rules {
	r := bearerRules()
	r.Issuers = append(r.Issuers, core.SiteIssuer{ID: "robots", Identifier: robotsIssuer, VerifyOnly: true})
	return r
}

func TestABearerOfAVerifyOnlyIssuerIsAccepted(t *testing.T) {
	k := newBearerKit(t)
	robots := &keyVerifier{pub: &k.key.PublicKey}
	e := newEnv(t, "storetest", func(o *core.Options) {
		o.Rules = verifyOnlyRules()
		o.Identity = &fakeSigner{}
		o.Bearer = map[string]core.BearerVerifier{corpIssuer: k.verifier, jwtIssuer: k.jwtVerif, robotsIssuer: robots}
		// No client of the verify-only issuer: the exchange clients are the login issuers'.
	})
	c := k.claims()
	c["iss"] = robotsIssuer
	d := e.core.Check(context.Background(), req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, c))))
	if got := identity(t, d); got["idp"] != "robots" || got["sub"] != "alice" {
		t.Fatalf("claims %v", got)
	}
	if robots.calls.Load() != 1 {
		t.Fatalf("the verify-only issuer's key set was asked %d times", robots.calls.Load())
	}
	// The protected resource metadata lists it as it lists every issuer of the site.
	doc, ok := e.core.ProtectedResource()
	if !ok || !strings.Contains(string(doc), robotsIssuer) {
		t.Fatalf("%s %v", doc, ok)
	}
}

// A verify-only issuer is no issuer of a session: a session record that names it (the issuer was a login issuer once, and the site
// file has changed) is no session at the next read.
func TestASessionOfAVerifyOnlyIssuerIsNoSession(t *testing.T) {
	e := newEnv(t, "storetest", func(o *core.Options) {
		o.Rules = verifyOnlyRules()
		o.Identity = &fakeSigner{}
	})
	ctx := context.Background()
	mk := func(issuer string) string {
		id, err := e.core.Create(ctx, &core.Record{Subject: "alice", Issuer: issuer, SID: "sid-" + issuer}, e.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if _, err := e.core.Load(ctx, mk(corpIssuer)); err != nil {
		t.Fatalf("a session of a login issuer: %v", err)
	}
	if _, err := e.core.Load(ctx, mk(robotsIssuer)); err == nil {
		t.Fatal("a session of a verify-only issuer")
	}
	if d := e.core.Check(ctx, req("GET", "/page/x", "Cookie", e.cookie(mk(robotsIssuer)))); d.Outcome == core.Allow {
		t.Fatalf("a cookie of a session of a verify-only issuer: %+v", d)
	}
}

func TestASiteWithNoLoginIssuerRefusesRoutesForBrowsers(t *testing.T) {
	only := func(routes ...core.Route) core.Rules {
		return core.Rules{Site: "docs", Host: "docs.example.test",
			Issuers: []core.SiteIssuer{{ID: "robots", Identifier: robotsIssuer, VerifyOnly: true}}, Routes: routes}.WithDefaults()
	}
	env := newEnv(t, "storetest")
	api := core.Route{Name: "api", Prefix: "/api/", Mode: core.ModeSession, Callers: core.CallersBearer, Bearer: core.BearerRoute{Audience: "robots"}}
	if err := only(api).Validate(); err != nil {
		t.Fatalf("a route for bearer callers: %v", err)
	}
	// A public route needs no sign-in.
	if err := only(api, core.Route{Prefix: "/assets/", Mode: core.ModePublic}).Validate(); err != nil {
		t.Fatalf("a public route: %v", err)
	}
	for name, rt := range map[string]core.Route{
		"callers browser by default": {Prefix: "/", Mode: core.ModeSession},
		"callers both":               {Name: "both", Prefix: "/b/", Mode: core.ModeSession, Callers: core.CallersBoth, Bearer: core.BearerRoute{Audience: "robots"}},
	} {
		err := only(api, rt).Validate()
		if err == nil || !strings.Contains(err.Error(), "no issuer of the site can log people in") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := core.New(core.Options{Rules: only(api, rt), Items: env.items, Seal: env.seal}); err == nil {
			t.Errorf("%s: the block started", name)
		}
	}
	// With a login issuer beside the verify-only one, or with no issuers named at all, the same routes are fine.
	both := only(api, core.Route{Prefix: "/", Mode: core.ModeSession})
	both.Issuers = append(both.Issuers, core.SiteIssuer{ID: "corp", Identifier: corpIssuer})
	if err := both.Validate(); err != nil {
		t.Fatal(err)
	}
	none := only(core.Route{Prefix: "/", Mode: core.ModeSession})
	none.Issuers = nil
	if err := none.Validate(); err != nil {
		t.Fatalf("with no issuers named the rules accept a session of any: %v", err)
	}
}
