package core_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// A bearer on a route of mode exchange (decision 0058): a delegated exchange, and the upstream gets the exchanged token or nothing.

// delegator is a fakeIssuer that can make a delegated exchange.
type delegator struct {
	*fakeIssuer
	mu        sync.Mutex
	subjects  []string
	audiences []string
	delay     time.Duration
	expiresIn time.Duration
	err       error
	echo      bool // answers with the subject token itself
}

func (d *delegator) Delegate(_ context.Context, subject, audience string) (core.Token, error) {
	d.mu.Lock()
	d.subjects, d.audiences = append(d.subjects, subject), append(d.audiences, audience)
	n, delay, exp, err, echo := len(d.subjects), d.delay, d.expiresIn, d.err, d.echo
	d.mu.Unlock()
	time.Sleep(delay)
	if err != nil {
		return core.Token{}, err
	}
	tok := "exchanged-" + strings.Repeat("x", n)
	if echo {
		tok = subject
	}
	return core.Token{AccessToken: tok, ExpiresIn: exp}, nil
}

func (d *delegator) calls() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.subjects)
}

func delegating(r *core.Rules) {
	r.Routes[0].Mode, r.Routes[0].Audience, r.Routes[0].Bearer.Delegation = core.ModeExchange, "billing", true
}

func newDelegateKit(t *testing.T, change func(*core.Rules)) (*bearerKit, *delegator) {
	t.Helper()
	d := &delegator{fakeIssuer: &fakeIssuer{}, expiresIn: 5 * time.Minute}
	k := newBearerKitWithIssuers(t, map[string]core.Issuer{corpIssuer: d, jwtIssuer: d}, func(r *core.Rules) {
		delegating(r)
		if change != nil {
			change(r)
		}
	})
	return k, d
}

func (k *bearerKit) send(token string) core.Decision {
	return k.core.Check(context.Background(), req("GET", "/api/x", "Authorization", bearerHeader(token)))
}

func TestABearerIsExchangedForTheUpstream(t *testing.T) {
	k, d := newDelegateKit(t, nil)
	tok := k.good(t)
	for range 3 {
		got := k.send(tok)
		if got.Outcome != core.Allow || got.Set["authorization"] != "Bearer exchanged-x" {
			t.Fatalf("%+v", got)
		}
	}
	if d.calls() != 1 || d.subjects[0] != tok || d.audiences[0] != "billing" {
		t.Fatalf("calls %d %q %q", d.calls(), d.subjects, d.audiences)
	}
	// Another token, another exchange: nothing is shared between tokens.
	c := k.claims()
	c["jti"] = "tok-2"
	if got := k.send(mint(t, k.key, core.BearerTypATJWT, c)); got.Set["authorization"] != "Bearer exchanged-xx" || d.calls() != 2 {
		t.Fatalf("%+v %d", got, d.calls())
	}
	// Past the exchanged token's end it is asked for again.
	k.clock.Add(5 * time.Minute)
	if got := k.send(tok); got.Outcome != core.Allow || d.calls() != 3 {
		t.Fatalf("%+v %d", got, d.calls())
	}
}

// The exchanged token is never served past the caller's own token.
func TestAnExchangedTokenEndsWithTheCallers(t *testing.T) {
	k, d := newDelegateKit(t, nil)
	d.expiresIn = 10 * time.Minute
	tok := k.good(t) // ten minutes
	if got := k.send(tok); got.Outcome != core.Allow {
		t.Fatalf("%+v", got)
	}
	k.clock.Add(10*time.Minute + time.Minute)
	if got := k.send(tok); got.Status != 401 || d.calls() != 1 {
		t.Fatalf("an expired token: %+v %d", got, d.calls())
	}
}

func TestADelegatedExchangeFailsClosed(t *testing.T) {
	for name, c := range map[string]struct {
		set    func(*delegator)
		status int
		body   string
	}{
		"refused":             {func(d *delegator) { d.err = &core.RefusedError{Code: "invalid_grant"} }, 403, `{"error":"exchange_refused","status":403,"title":"Forbidden","type":"about:blank"}`},
		"down":                {func(d *delegator) { d.err = errors.New("no route") }, 503, ""},
		"outlives the caller": {func(d *delegator) { d.expiresIn = time.Hour }, 503, ""},
		"no lifetime":         {func(d *delegator) { d.expiresIn = 0 }, 503, ""},
		"the same token":      {func(d *delegator) { d.echo = true }, 503, ""},
	} {
		k, d := newDelegateKit(t, nil)
		c.set(d)
		tok := k.good(t)
		for range 2 {
			got := k.send(tok)
			if got.Status != c.status || len(got.Set) != 0 || (c.body != "" && string(got.Body) != c.body) {
				t.Errorf("%s: %+v %s", name, got, got.Body)
			}
		}
		if d.calls() != 2 {
			t.Errorf("%s: a failure was cached: %d calls", name, d.calls())
		}
	}
}

func TestOneExchangeAtATimeForAToken(t *testing.T) {
	k, d := newDelegateKit(t, nil)
	d.delay = 100 * time.Millisecond
	tok := k.good(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if got := k.send(tok); got.Set["authorization"] != "Bearer exchanged-x" {
				t.Errorf("%+v", got)
			}
		})
	}
	wg.Wait()
	if d.calls() != 1 {
		t.Fatalf("%d exchanges", d.calls())
	}
}

// A browser's session on the same route is exchanged as before, without the actor, and shares nothing with the bearers.
func TestTheSessionExchangeIsApartFromTheBearers(t *testing.T) {
	k, d := newDelegateKit(t, nil)
	id := k.signIn(t, "alice", "sid-1", "staff")
	got := k.core.Check(context.Background(), req("GET", "/api/x", "Cookie", k.cookie(id)))
	if got.Outcome != core.Allow || d.calls() != 0 || d.exchanges.Load() != 1 {
		t.Fatalf("%+v: %d delegated, %d plain", got, d.calls(), d.exchanges.Load())
	}
	if got := k.send(k.good(t)); got.Set["authorization"] != "Bearer exchanged-x" || d.exchanges.Load() != 1 {
		t.Fatalf("%+v", got)
	}
}

// The other checks of a bearer come first: a client that is not listed reaches no issuer.
func TestNothingIsExchangedForARefusedCaller(t *testing.T) {
	k, d := newDelegateKit(t, func(r *core.Rules) { r.Routes[0].Bearer.Clients = []string{"other"} })
	if got := k.send(k.good(t)); got.Status != 403 || d.calls() != 0 {
		t.Fatalf("%+v %d", got, d.calls())
	}
	c := k.claims()
	c["aud"] = "elsewhere"
	if got := k.send(mint(t, k.key, core.BearerTypATJWT, c)); got.Status != 401 || d.calls() != 0 {
		t.Fatalf("%+v %d", got, d.calls())
	}
}

func TestDelegationIsChecked(t *testing.T) {
	k := newBearerKit(t)
	d := &delegator{fakeIssuer: &fakeIssuer{}}
	both := map[string]core.Issuer{corpIssuer: d, jwtIssuer: d}
	for name, c := range map[string]struct {
		change  func(*core.Rules)
		issuers map[string]core.Issuer
		ok      bool
	}{
		"with delegation":              {delegating, both, true},
		"an exchange route without it": {func(r *core.Rules) { delegating(r); r.Routes[0].Bearer.Delegation = false }, both, false},
		"on another mode":              {func(r *core.Rules) { r.Routes[0].Bearer.Delegation = true }, both, false},
		"on a browser route":           {func(r *core.Rules) { r.Routes[2].Bearer.Delegation = true }, both, false},
		"a client that cannot":         {delegating, map[string]core.Issuer{corpIssuer: &fakeIssuer{}, jwtIssuer: &fakeIssuer{}}, false},
		"only a verify-only issuer": {func(r *core.Rules) {
			delegating(r)
			r.Issuers[1].VerifyOnly, r.Routes[0].Bearer.Issuers = true, []string{"sluis"}
		}, map[string]core.Issuer{corpIssuer: d}, false},
	} {
		r := bearerRules()
		c.change(&r)
		_, err := core.New(core.Options{Rules: r, Items: k.items, Seal: k.seal, Identity: &fakeSigner{}, Issuers: c.issuers})
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A route that lists issuers takes their tokens only.
func TestARouteTakesOnlyItsListedIssuers(t *testing.T) {
	k := newBearerKitWith(t, func(r *core.Rules) { r.Routes[0].Bearer.Issuers = []string{"sluis"} })
	if got := k.send(k.good(t)); got.Status != 401 {
		t.Fatalf("a token of an issuer that is not listed: %+v", got)
	}
	c := k.claims()
	c["iss"] = jwtIssuer
	if got := k.send(mint(t, k.key, core.BearerTypJWT, c)); got.Outcome != core.Allow {
		t.Fatalf("%+v", got)
	}
	doc, ok := k.core.ProtectedResource()
	if !ok || !strings.Contains(string(doc), corpIssuer) {
		t.Fatalf("the origin, where the route robots takes every issuer: %s", doc)
	}
	for name, list := range map[string][]string{"empty": {}, "unknown": {"nobody"}, "twice": {"corp", "corp"}} {
		r := bearerRules()
		r.Routes[0].Bearer.Issuers = list
		if _, err := core.New(core.Options{Rules: r, Items: k.items, Seal: k.seal, Identity: &fakeSigner{}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The document of a path names the issuers of the routes that accept that resource, and no other.
func TestThePathDocumentNamesTheIssuersOfItsRoutes(t *testing.T) {
	const resource = "https://docs.example.test/mcp"
	k := newBearerKitWith(t, func(r *core.Rules) {
		r.Routes[0].Bearer.Audience, r.Routes[0].Bearer.Issuers = resource, []string{"sluis"}
	})
	doc := string(k.core.PathResources()[core.PathProtectedResource+"/mcp"])
	if !strings.Contains(doc, jwtIssuer) || strings.Contains(doc, corpIssuer) {
		t.Fatalf("the document: %s", doc)
	}
}
