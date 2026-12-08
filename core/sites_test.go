package core_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0039, D5: every store key a site writes starts with `<site>/`. Two sites over one table, even over one seal, cannot read
// each other's records, find each other's sessions by a back-channel logout, or end each other's sessions.
func TestTwoSitesOverOneStoreAreSeparate(t *testing.T) {
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	// One sealer for both, so that only the key prefix keeps the sites apart: a site's own keys would tell them apart anyway.
	seal := sealertest.New(t)
	site := func(name string) *core.Core {
		rules := testRules()
		rules.Site, rules.Host = name, name+".example.test"
		c, err := core.New(core.Options{Rules: rules, Items: items, Seal: seal})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := site("alpha"), site("beta")
	if a.StorePrefix() != "alpha/" || b.StorePrefix() != "beta/" {
		t.Fatalf("prefixes %q %q", a.StorePrefix(), b.StorePrefix())
	}
	ctx := context.Background()
	idA, err := a.Create(ctx, &core.Record{Subject: "alice", Issuer: iss, SID: "sid-1", IDToken: "i", AccessToken: "a"}, a.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The cookie of one is not a session of the other.
	if _, err := b.Load(ctx, idA); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("site B opened site A's session: %v", err)
	}
	if _, err := a.Load(ctx, idA); err != nil {
		t.Fatal(err)
	}
	// The same person and the same sid at B make a session there; a logout at B by that sid or that subject ends B's only.
	idB, err := b.Create(ctx, &core.Record{Subject: "alice", Issuer: iss, SID: "sid-1", IDToken: "i", AccessToken: "a"}, b.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := b.LogoutBy(ctx, iss, "sid-1", ""); err != nil || n != 1 {
		t.Fatalf("logout at B: %d %v", n, err)
	}
	if _, err := b.Load(ctx, idB); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("B's session after B's logout: %v", err)
	}
	if _, err := a.Load(ctx, idA); err != nil {
		t.Fatalf("A's session after B's logout: %v", err)
	}
	if n, err := b.LogoutBy(ctx, iss, "", "alice"); err != nil || n != 0 {
		t.Fatalf("a second logout at B found %d (%v)", n, err)
	}
	if err := b.Delete(ctx, idA); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Load(ctx, idA); err != nil {
		t.Fatalf("B deleted A's session: %v", err)
	}
	// Every key either wrote starts with its site's prefix: nothing under the other's, and nothing bare.
	keys := mem.Keys()
	if len(keys) == 0 {
		t.Fatal("no items")
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, "alpha/") && !strings.HasPrefix(k, "beta/") {
			t.Errorf("a key without a site prefix: %q", k)
		}
	}
	// A back-channel logout at A ends A's.
	if n, err := a.LogoutBy(ctx, iss, "sid-1", ""); err != nil || n != 1 {
		t.Fatalf("logout at A: %d %v", n, err)
	}
	if _, err := a.Load(ctx, idA); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("A's session after A's logout: %v", err)
	}
}

// The cookie of a site carries the site's name, so a browser that holds both never sends one's cookie as the other's.
func TestTwoSitesHaveTheirOwnCookiesAndChecks(t *testing.T) {
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	seal := sealertest.New(t)
	site := func(name string) *core.Core {
		rules := testRules()
		rules.Site, rules.Host = name, name+".example.test"
		c, err := core.New(core.Options{Rules: rules, Items: items, Seal: seal})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := site("alpha"), site("beta")
	if a.CookieName() == b.CookieName() {
		t.Fatal("one cookie name")
	}
	id, err := a.Create(context.Background(), &core.Record{Subject: "alice", Issuer: iss, SID: "s", IDToken: "i", AccessToken: "a"}, a.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := req("GET", "/api/x", "Cookie", a.CookieName()+"="+id)
	r.Host = "alpha.example.test"
	if d := a.Check(context.Background(), r); d.Outcome != core.Allow {
		t.Fatalf("A with its own cookie: %+v", d)
	}
	// A's cookie under B's name, and A's cookie at B: neither passes.
	for _, c := range []string{b.CookieName() + "=" + id, a.CookieName() + "=" + id} {
		r := req("GET", "/api/x", "Cookie", c)
		r.Host = "beta.example.test"
		if d := b.Check(context.Background(), r); d.Outcome == core.Allow {
			t.Fatalf("B let in %q: %+v", c, d)
		}
	}
}
