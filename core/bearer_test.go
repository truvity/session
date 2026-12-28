package core_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
)

// Bearer callers beside browsers (decision 0040), the core's part: the caller mode, the claims, the answers, the audit event. The
// issuer's key set is in internal/signin; here the verifier is a key of the test.

const (
	corpIssuer   = "https://issuer.example.test" // at+jwt (the default)
	jwtIssuer    = "https://sluis.example.test"  // an issuer whose access tokens are typ JWT, like sluis v1
	apiAud       = "https://api.example.test/"   // the route's bearer.audience: an exact resource URL
	signInClient = "session-docs"                // the site's sign-in client, never a route's audience
	prmURL       = "https://docs.example.test/.well-known/oauth-protected-resource"
	invalidToken = `Bearer resource_metadata="` + prmURL + `", error="invalid_token"`
	challenge    = `Bearer resource_metadata="` + prmURL + `"`
)

// keyVerifier is core.BearerVerifier over one ES256 key: the signature and nothing else, as internal/signin's is.
type keyVerifier struct {
	pub         *ecdsa.PublicKey
	calls       atomic.Int64
	unavailable atomic.Bool
}

func (v *keyVerifier) Verify(_ context.Context, raw string) ([]byte, error) {
	v.calls.Add(1)
	if v.unavailable.Load() {
		return nil, core.ErrBearerUnavailable
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, err
	}
	return jws.Verify(v.pub)
}

type bearerKit struct {
	*env
	key, other *ecdsa.PrivateKey
	verifier   *keyVerifier
	jwtVerif   *keyVerifier
}

func bearerRules() core.Rules {
	return core.Rules{
		Site: "docs", Host: "docs.example.test",
		Issuers: []core.SiteIssuer{{ID: "corp", Identifier: corpIssuer}, {ID: "sluis", Identifier: jwtIssuer, BearerTyp: core.BearerTypJWT}},
		Routes: []core.Route{
			{Name: "both", Prefix: "/api/", Mode: core.ModeIdentityHeader, Callers: core.CallersBoth,
				Bearer: core.BearerRoute{Audience: apiAud}},
			{Name: "robots", Prefix: "/robots/", Mode: core.ModeSession, Callers: core.CallersBearer,
				Bearer: core.BearerRoute{Audience: "robots", MaxTTL: 5 * time.Minute}},
			{Name: "page", Prefix: "/page/", Mode: core.ModeSession},
			{Prefix: "/", Mode: core.ModeSession},
		},
	}
}

func newBearerKit(t *testing.T) *bearerKit { return newBearerKitWith(t, nil) }

// newBearerKitWith is newBearerKit over the rules bearerRules gives, changed by change when it is not nil.
func newBearerKitWith(t *testing.T, change func(*core.Rules)) *bearerKit {
	t.Helper()
	return newBearerKitWithIssuers(t, nil, change)
}

// newBearerKitWithIssuers also gives the core the clients of the issuers.
func newBearerKitWithIssuers(t *testing.T, issuers map[string]core.Issuer, change func(*core.Rules)) *bearerKit {
	t.Helper()
	k := &bearerKit{}
	var err error
	if k.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if k.other, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	k.verifier = &keyVerifier{pub: &k.key.PublicKey}
	k.jwtVerif = &keyVerifier{pub: &k.key.PublicKey}
	k.env = newEnv(t, "storetest", func(o *core.Options) {
		o.Rules = bearerRules()
		if change != nil {
			change(&o.Rules)
		}
		o.Identity = &fakeSigner{}
		if issuers != nil {
			o.Issuers = issuers
		}
		o.Bearer = map[string]core.BearerVerifier{corpIssuer: k.verifier, jwtIssuer: k.jwtVerif}
	})
	return k
}

// claims are those of a good token for the route "both", issued now: a person's access token with an hour's worth of groups.
func (k *bearerKit) claims() map[string]any {
	now := k.clock.Now()
	return map[string]any{"iss": corpIssuer, "sub": "alice", "aud": []string{apiAud}, "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"client_id": "robot-1", "jti": "tok-1", "name": "Test Person", "groups": []string{"staff"}}
}

// mint signs claims with a key and the typ in the header.
func mint(t *testing.T, key *ecdsa.PrivateKey, typ string, claims map[string]any) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := s.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (k *bearerKit) good(t *testing.T) string { return mint(t, k.key, core.BearerTypATJWT, k.claims()) }

func bearerHeader(tok string) string { return "Bearer " + tok }

// refused asserts a presented bearer's refusal: a 401 that says invalid_token and nothing more, with the challenge, and one audit
// event with the closed reason.
func (k *bearerKit) refused(t *testing.T, r core.Request, reason string) core.Event {
	t.Helper()
	before := len(k.audit.Events())
	d := k.core.Check(context.Background(), r)
	if d.Outcome != core.Deny || d.Status != 401 || d.Reason != "invalid_token" || d.ContentType != core.ProblemType {
		t.Fatalf("got %+v", d)
	}
	if string(d.Body) != string(core.Problem(401, map[string]string{"error": "invalid_token"})) {
		t.Fatalf("the body says more than invalid_token: %s", d.Body)
	}
	if got := d.Headers["www-authenticate"]; len(got) != 1 || got[0] != invalidToken {
		t.Fatalf("www-authenticate %q", got)
	}
	if len(d.Set) != 0 || len(d.SetCookies) != 0 {
		t.Fatalf("a refusal sets %v %v", d.Set, d.SetCookies)
	}
	evs := k.audit.Events()[before:]
	if len(evs) != 1 || evs[0].Kind != core.EventBearer || evs[0].Reason != reason || evs[0].Route != "both" && evs[0].Route != "robots" {
		t.Fatalf("events %+v, want one bearer event with the reason %q", evs, reason)
	}
	if strings.Contains(evs[0].Client+evs[0].JTI+evs[0].Subject+evs[0].Reason, "eyJ") {
		t.Fatalf("the event carries the token: %+v", evs[0])
	}
	return evs[0]
}

// The success path: the same identity header as the browser's, from the token's claims, and no store read.
func TestABearerGivesTheIdentityHeaderOfABrowser(t *testing.T) {
	k := newBearerKit(t)
	ctx := context.Background()
	id := k.signIn(t, "alice", "sid-1", "staff")
	browser := identity(t, k.core.Check(ctx, req("GET", "/api/x", "Cookie", k.cookie(id))))
	gets := k.mem.Gets.Load()
	d := k.core.Check(ctx, req("GET", "/api/x", "Authorization", bearerHeader(k.good(t)), "Cookie", "theme=dark"))
	got := identity(t, d)
	if k.mem.Gets.Load() != gets {
		t.Fatal("a bearer read the store")
	}
	// The browser's session was made for the issuer https://issuer.example.test too: the same person, the same claims, and one
	// more for the bearer, the calling client (decision 0058).
	if got[core.ClientIDClaim] != "robot-1" || browser[core.ClientIDClaim] != nil {
		t.Fatalf("the client: bearer %v, browser %v", got[core.ClientIDClaim], browser[core.ClientIDClaim])
	}
	without := maps.Clone(got)
	delete(without, core.ClientIDClaim)
	if !jsonEqual(t, without, browser) {
		t.Fatalf("bearer %v\nbrowser %v", got, browser)
	}
	for _, c := range []string{"iss", "aud", "idp", "sub", "name", "groups", "iat", "exp"} {
		if _, ok := got[c]; !ok {
			t.Errorf("no claim %s in %v", c, got)
		}
	}
	if got["idp"] != "corp" || got["sub"] != "alice" || got["aud"] != "https://docs.example.test" || got["iss"] != "https://docs.example.test" {
		t.Fatalf("claims %v", got)
	}
	// The caller's token is never forwarded, and the headers that are the check's are the check's.
	if d.Subject != "alice" || d.Reason != "bearer" || d.Set["cookie"] != "theme=dark" {
		t.Fatalf("got %+v", d)
	}
	for _, h := range []string{"authorization", "x-session-token"} {
		if !slices.Contains(d.Remove, h) {
			t.Errorf("%s is not removed: %v", h, d.Remove)
		}
	}
	if n := k.core.Metrics().Checks("allow/bearer"); n != 1 {
		t.Fatalf("allow/bearer counted %d", n)
	}
	if evs := k.audit.Events(); len(evs) != 0 {
		t.Fatalf("an accepted bearer emitted %+v: it is a metric (decision 0040)", evs)
	}
}

func jsonEqual(t *testing.T, a, b any) bool {
	t.Helper()
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func TestABearerOfTheJWTIssuerNeedsItsTyp(t *testing.T) {
	k := newBearerKit(t)
	c := k.claims()
	c["iss"] = jwtIssuer
	d := k.core.Check(context.Background(), req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypJWT, c))))
	if got := identity(t, d); got["idp"] != "sluis" {
		t.Fatalf("claims %v", got)
	}
	// at+jwt is no typ of that issuer, and JWT none of the default one.
	k.refused(t, req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, c))), "typ")
	k.refused(t, req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypJWT, k.claims()))), "typ")
}

// Every refusal is a 401 with the challenge, a closed reason in the audit event, and says no more than invalid_token.
func TestEveryRefusedBearerIsA401WithAClosedReason(t *testing.T) {
	k := newBearerKit(t)
	now := k.clock.Now()
	with := func(f func(c map[string]any)) string {
		c := k.claims()
		f(c)
		return mint(t, k.key, core.BearerTypATJWT, c)
	}
	cases := []struct {
		name   string
		token  string
		reason string
	}{
		{"wrong audience", with(func(c map[string]any) { c["aud"] = []string{"https://other.example.test/"} }), "audience"},
		{"the audience is a prefix of the route's", with(func(c map[string]any) { c["aud"] = "https://api.example.test" }), "audience"},
		{"no audience", with(func(c map[string]any) { delete(c, "aud") }), "audience"},
		{"the sign-in client as audience", with(func(c map[string]any) { c["aud"] = signInClient }), "audience"},
		{"wrong typ", mint(t, k.key, "JWT", k.claims()), "typ"},
		{"no typ", mint(t, k.key, "", k.claims()), "typ"},
		{"expired", with(func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(-20*time.Minute).Unix(), now.Add(-10*time.Minute).Unix()
		}), "expired"},
		{"expired a skew ago and more", with(func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(-10*time.Minute).Unix(), now.Add(-core.BearerSkew-time.Second).Unix()
		}), "expired"},
		{"lives longer than the cap", with(func(c map[string]any) { c["exp"] = now.Add(time.Hour).Unix() }), "ttl"},
		{"one second over the cap", with(func(c map[string]any) {
			c["iat"], c["exp"] = now.Unix(), now.Add(core.MaxBearerTTL+time.Second).Unix()
		}), "ttl"},
		{"an ID token, by its nonce", with(func(c map[string]any) { c["nonce"] = "n-0S6_WzA2Mj" }), "id_token"},
		{"an ID token, by its at_hash", with(func(c map[string]any) { c["at_hash"] = "77QmUPtjPfzWtF2AnpK9RQ" }), "id_token"},
		{"an ID token with an empty nonce", with(func(c map[string]any) { c["nonce"] = "" }), "id_token"},
		{"an ID token of the sign-in client", with(func(c map[string]any) {
			c["aud"], c["nonce"], c["at_hash"], c["azp"] = signInClient, "n", "h", signInClient
		}), "id_token"},
		{"wrong issuer", with(func(c map[string]any) { c["iss"] = "https://elsewhere.example.test" }), "issuer"},
		{"no issuer", with(func(c map[string]any) { delete(c, "iss") }), "issuer"},
		{"the issuer's name with a slash", with(func(c map[string]any) { c["iss"] = corpIssuer + "/" }), "issuer"},
		{"bad signature", mint(t, k.other, core.BearerTypATJWT, k.claims()), "signature"},
		{"no subject", with(func(c map[string]any) { delete(c, "sub") }), "claims"},
		{"no iat", with(func(c map[string]any) { delete(c, "iat") }), "claims"},
		{"no exp", with(func(c map[string]any) { delete(c, "exp") }), "claims"},
		{"exp is a string", with(func(c map[string]any) { c["exp"] = "soon" }), "claims"},
		{"exp before iat", with(func(c map[string]any) { c["exp"] = now.Add(-time.Minute).Unix() }), "expired"},
		{"issued in the future", with(func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(time.Hour).Unix(), now.Add(time.Hour+time.Minute).Unix()
		}), "not_yet"},
		{"not before", with(func(c map[string]any) { c["nbf"] = now.Add(time.Hour).Unix() }), "not_yet"},
		{"not a JWT", "abc", "malformed"},
		{"a JWS with an empty part", "a..c", "malformed"},
		{"not base64", "!!.!!.!!", "malformed"},
		{"too long", "eyJ" + strings.Repeat("A", core.MaxBearerSize), "too_long"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := k.refused(t, req("GET", "/api/x", "Authorization", bearerHeader(tc.token)), tc.reason)
			if tc.reason == "signature" || tc.reason == "issuer" || tc.reason == "typ" || tc.reason == "malformed" || tc.reason == "too_long" {
				// Nothing an unverified token says goes to the audit record.
				if ev.Subject != "" || ev.Client != "" || ev.JTI != "" {
					t.Fatalf("an unverified token's claims in the event: %+v", ev)
				}
			}
		})
	}
}

// A refusal after the signature verified names the subject, the client and the jti, which the issuer made; before it, nothing.
func TestAVerifiedTokenRefusedNamesWhatTheIssuerMade(t *testing.T) {
	k := newBearerKit(t)
	c := k.claims()
	c["aud"] = "https://other.example.test/"
	ev := k.refused(t, req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, c))), "audience")
	if ev.Subject != "alice" || ev.Client != "robot-1" || ev.JTI != "tok-1" || ev.Issuer != corpIssuer {
		t.Fatalf("event %+v", ev)
	}
	// azp stands for client_id when there is none.
	delete(c, "client_id")
	c["azp"] = "robot-2"
	if ev := k.refused(t, req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, c))), "audience"); ev.Client != "robot-2" {
		t.Fatalf("event %+v", ev)
	}
}

// The cap is the route's: a route with a shorter cap refuses what the default one takes, and the cap is on exp - iat, not on the time
// left.
func TestTheRoutesCapIsOnExpMinusIat(t *testing.T) {
	k := newBearerKit(t)
	now := k.clock.Now()
	c := k.claims()
	c["aud"] = "robots"
	for exp, ok := range map[time.Duration]bool{4 * time.Minute: true, 5 * time.Minute: true, 6 * time.Minute: false, core.MaxBearerTTL: false} {
		c["exp"] = now.Add(exp).Unix()
		r := req("GET", "/robots/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, c)))
		if ok {
			if d := k.core.Check(context.Background(), r); d.Outcome != core.Allow {
				t.Fatalf("exp-iat %s: %+v", exp, d)
			}
		} else {
			k.refused(t, r, "ttl")
		}
	}
	// A token issued a day ago with a short life is refused as expired, not accepted for its short exp - iat.
	old := k.claims()
	old["aud"] = "robots"
	old["iat"], old["exp"] = now.Add(-24*time.Hour).Unix(), now.Add(-24*time.Hour+time.Minute).Unix()
	k.refused(t, req("GET", "/robots/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, old))), "expired")
}

// A bearer that does not pass is never a fall back to the cookie (decision 0040): a good session beside it does not open the route.
func TestABadBearerNeverFallsBackToTheCookie(t *testing.T) {
	k := newBearerKit(t)
	id := k.signIn(t, "alice", "sid-1")
	gets := k.mem.Gets.Load()
	k.refused(t, req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.other, core.BearerTypATJWT, k.claims())), "Cookie", k.cookie(id)), "signature")
	// Even a navigation that would be redirected gets the 401.
	k.refused(t, nav("/api/x", "Authorization", bearerHeader("garbage"), "Cookie", k.cookie(id)), "malformed")
	if k.mem.Gets.Load() != gets {
		t.Fatal("the cookie was read beside a presented bearer")
	}
}

// A good bearer beside a cookie takes the bearer path alone: the cookie is not read, and there is no CSRF check on it.
func TestAGoodBearerBesidesACookieIsTheBearerAlone(t *testing.T) {
	k := newBearerKit(t)
	id := k.signIn(t, "alice", "sid-1")
	gets := k.mem.Gets.Load()
	d := k.core.Check(context.Background(), req("POST", "/api/x", "Authorization", bearerHeader(k.good(t)), "Cookie", k.cookie(id)))
	if d.Outcome != core.Allow || d.Reason != "bearer" || d.Subject != "alice" {
		t.Fatalf("got %+v", d)
	}
	if k.mem.Gets.Load() != gets {
		t.Fatal("the cookie was read beside a presented bearer")
	}
	// Without the bearer, the same POST is a browser request and S5 holds.
	if d := k.core.Check(context.Background(), req("POST", "/api/x", "Cookie", k.cookie(id))); d.Status != 403 || d.Reason != "csrf" {
		t.Fatalf("got %+v", d)
	}
}

// What counts as a presented bearer: the scheme in any case with a token. Another scheme is not presented.
func TestWhatIsAPresentedBearer(t *testing.T) {
	k := newBearerKit(t)
	good := k.good(t)
	for _, h := range []string{"Bearer " + good, "bearer " + good, "BEARER " + good, "Bearer   " + good + " "} {
		if d := k.core.Check(context.Background(), req("GET", "/api/x", "Authorization", h)); d.Outcome != core.Allow {
			t.Errorf("%.12q: %+v", h, d)
		}
	}
	calls := k.verifier.calls.Load()
	for _, h := range []string{"Basic dXNlcjpwYXNz", "Bearer", "Bearer ", "Token abc", good} {
		d := k.core.Check(context.Background(), req("GET", "/api/x", "Authorization", h))
		if d.Status != 401 || d.Reason != "login_required" {
			t.Errorf("%.12q: %+v", h, d)
		}
		// No credentials: the challenge without error, because no token was presented.
		if got := d.Headers["www-authenticate"]; len(got) != 1 || got[0] != challenge {
			t.Errorf("%.12q: www-authenticate %q", h, got)
		}
	}
	if k.verifier.calls.Load() != calls {
		t.Fatal("something that is no bearer reached the verifier")
	}
	// Two Authorization headers, or a token with white space in it, are not one credential: refused.
	k.refused(t, req("GET", "/api/x", "Authorization", bearerHeader(good), "Authorization", bearerHeader(good)), "malformed")
	k.refused(t, req("GET", "/api/x", "Authorization", "Bearer "+good+" extra"), "malformed")
}

// A bearer on a route that is browser only is never used: the header is ignored and stripped, and the route answers as before.
func TestABearerOnABrowserOnlyRouteIsIgnored(t *testing.T) {
	k := newBearerKit(t)
	good := k.good(t)
	for _, path := range []string{"/page/x", "/other"} {
		calls := k.verifier.calls.Load()
		d := k.core.Check(context.Background(), req("GET", path, "Authorization", bearerHeader(good)))
		if d.Outcome != core.Deny || d.Status != 401 || d.Reason != "login_required" || len(d.Headers) != 0 {
			t.Fatalf("%s: got %+v", path, d)
		}
		if b := body(t, d); b["login_url"] == "" {
			t.Fatalf("%s: body %v", path, b)
		}
		if k.verifier.calls.Load() != calls {
			t.Fatalf("%s: the bearer reached the verifier", path)
		}
		if n := len(k.audit.Events()); n != 0 {
			t.Fatalf("%s: %d audit events", path, n)
		}
	}
	// A navigation is still redirected, and a person with a session still passes, with the header stripped.
	if d := k.core.Check(context.Background(), nav("/page/x", "Authorization", bearerHeader(good))); d.Outcome != core.Redirect {
		t.Fatalf("got %+v", d)
	}
	id := k.signIn(t, "alice", "sid-1")
	d := k.core.Check(context.Background(), req("GET", "/page/x", "Authorization", bearerHeader(good), "Cookie", k.cookie(id)))
	if d.Outcome != core.Allow || !slices.Contains(d.Remove, "authorization") || d.Reason != "" {
		t.Fatalf("got %+v", d)
	}
}

// A route for bearer callers never reads the cookie, never redirects and always challenges.
func TestABearerOnlyRouteNeverReadsTheCookieAndNeverRedirects(t *testing.T) {
	k := newBearerKit(t)
	id := k.signIn(t, "alice", "sid-1")
	gets := k.mem.Gets.Load()
	d := k.core.Check(context.Background(), nav("/robots/x", "Cookie", k.cookie(id)))
	if d.Outcome != core.Deny || d.Status != 401 || d.Reason != "login_required" {
		t.Fatalf("got %+v", d)
	}
	if b := body(t, d); b["error"] != "login_required" || b["login_url"] != "" {
		t.Fatalf("body %v: a route that reads no session has no sign-in to offer", b)
	}
	if got := d.Headers["www-authenticate"]; len(got) != 1 || got[0] != challenge {
		t.Fatalf("www-authenticate %q", got)
	}
	if k.mem.Gets.Load() != gets {
		t.Fatal("the cookie was read on a bearer route")
	}
	c := k.claims()
	c["aud"], c["exp"] = "robots", k.clock.Now().Add(4*time.Minute).Unix()
	if d := k.core.Check(context.Background(), req("GET", "/robots/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, c)), "Cookie", "a=b")); d.Outcome != core.Allow ||
		d.Set["cookie"] != "a=b" || len(d.Set) != 1 {
		t.Fatalf("got %+v", d)
	}
}

// A route that takes both keeps the browser rules for a request with no credentials, and adds the challenge to its 401.
func TestABothRouteWithNoCredentialsKeepsTheBrowserRules(t *testing.T) {
	k := newBearerKit(t)
	d := k.core.Check(context.Background(), nav("/api/x"))
	if d.Outcome != core.Redirect || len(d.Headers) != 0 {
		t.Fatalf("got %+v", d)
	}
	d = k.core.Check(context.Background(), req("GET", "/api/x", "Accept", "application/json"))
	if d.Status != 401 || d.Reason != "login_required" || body(t, d)["login_url"] == "" ||
		len(d.Headers["www-authenticate"]) != 1 || d.Headers["www-authenticate"][0] != challenge {
		t.Fatalf("got %+v", d)
	}
}

// The issuer's keys cannot be had: 503, never an allow and never a 401.
func TestAnIssuerWhoseKeysAreUnavailableIsA503(t *testing.T) {
	k := newBearerKit(t)
	k.verifier.unavailable.Store(true)
	d := k.core.Check(context.Background(), req("GET", "/api/x", "Authorization", bearerHeader(k.good(t))))
	if d.Outcome != core.Unavailable || d.Status != 503 || body(t, d)["error"] != "unavailable" || d.Headers["www-authenticate"] != nil {
		t.Fatalf("got %+v", d)
	}
	if len(k.audit.Events()) != 0 {
		t.Fatal("an outage is no refusal of a token")
	}
	// Cheap checks come first: a token that fails them is a 401 without asking the keys.
	k.refused(t, req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.key, "JWT", k.claims()))), "typ")
}

// A site whose verifiers have not arrived answers 503 on a bearer route, and the browser routes are untouched.
func TestWithoutVerifiersABearerRouteIsUnavailable(t *testing.T) {
	e := newEnv(t, "storetest", func(o *core.Options) { o.Rules = bearerRules(); o.Identity = &fakeSigner{} })
	k := &bearerKit{env: e}
	k.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if d := e.core.Check(context.Background(), req("GET", "/api/x", "Authorization", bearerHeader(k.good(t)))); d.Outcome != core.Unavailable {
		t.Fatalf("got %+v", d)
	}
	v := &keyVerifier{pub: &k.key.PublicKey}
	e.core.SetBearer(map[string]core.BearerVerifier{corpIssuer: v})
	if d := e.core.Check(context.Background(), req("GET", "/api/x", "Authorization", bearerHeader(k.good(t)))); d.Outcome != core.Allow {
		t.Fatalf("got %+v", d)
	}
}

// Policy sees the bearer's person like a session's: the issuer, the groups, the route.
type recordingPolicy struct {
	in    core.PolicyInput
	allow bool
}

func (p *recordingPolicy) Decide(_ context.Context, in core.PolicyInput) (core.PolicyResult, error) {
	p.in = in
	return core.PolicyResult{Allow: p.allow, Digest: "d"}, nil
}

func TestThePolicyDecidesABearerLikeASession(t *testing.T) {
	pol := &recordingPolicy{}
	k := newBearerKit(t)
	c, err := core.New(core.Options{Rules: bearerRules(), Items: k.items, Seal: k.seal, Policy: pol, Identity: &fakeSigner{}, Audit: k.audit,
		Now: k.clock.Now, Bearer: map[string]core.BearerVerifier{corpIssuer: k.verifier}})
	if err != nil {
		t.Fatal(err)
	}
	d := c.Check(context.Background(), req(http.MethodPut, "/api/x", "Authorization", bearerHeader(k.good(t))))
	if d.Status != 403 || d.Reason != "forbidden" {
		t.Fatalf("got %+v", d)
	}
	if pol.in.Subject != "alice" || pol.in.Issuer != corpIssuer || pol.in.Route.Name != "both" || pol.in.Method != http.MethodPut ||
		pol.in.Path != "/api/x" || !slices.Equal(pol.in.Claims.Groups, []string{"staff"}) || pol.in.Claims.Name != "Test Person" {
		t.Fatalf("policy input %+v", pol.in)
	}
	if evs := k.audit.Events(); len(evs) != 1 || evs[0].Kind != core.EventDenied || evs[0].Subject != "alice" {
		t.Fatalf("events %+v", evs)
	}
	pol.allow = true
	if d := c.Check(context.Background(), req(http.MethodPut, "/api/x", "Authorization", bearerHeader(k.good(t)))); d.Outcome != core.Allow {
		t.Fatalf("got %+v", d)
	}
}

// groups come from the token's claim, always a list; a claim that is no list of strings is no groups.
func TestGroupsOfABearerAreAlwaysAList(t *testing.T) {
	k := newBearerKit(t)
	for name, g := range map[string]any{"none": nil, "a string": "staff", "numbers": []int{1}} {
		c := k.claims()
		delete(c, "groups")
		if g != nil {
			c["groups"] = g
		}
		got := identity(t, k.core.Check(context.Background(), req("GET", "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, c)))))
		if gs, ok := got["groups"].([]any); !ok || len(gs) != 0 {
			t.Errorf("%s: groups %v", name, got["groups"])
		}
	}
}

// The identity header of a bearer is reused for half its life, keyed by the token, and a token that fails is never served from it.
func TestTheIdentityHeaderOfABearerIsReusedButTheTokenIsCheckedEveryTime(t *testing.T) {
	k := newBearerKit(t)
	sig := &fakeSigner{}
	c, err := core.New(core.Options{Rules: bearerRules(), Items: k.items, Seal: k.seal, Identity: sig, Audit: k.audit, Now: k.clock.Now,
		Bearer: map[string]core.BearerVerifier{corpIssuer: k.verifier}})
	if err != nil {
		t.Fatal(err)
	}
	tok := k.good(t)
	for range 3 {
		if d := c.Check(context.Background(), req("GET", "/api/x", "Authorization", bearerHeader(tok))); d.Outcome != core.Allow {
			t.Fatalf("got %+v", d)
		}
	}
	if sig.signs.Load() != 1 {
		t.Fatalf("signed %d times for one token", sig.signs.Load())
	}
	// The token is judged on every request: after its exp the cached header serves nobody.
	k.clock.Add(20 * time.Minute)
	if d := c.Check(context.Background(), req("GET", "/api/x", "Authorization", bearerHeader(tok))); d.Status != 401 {
		t.Fatalf("got %+v", d)
	}
}

// What a site file may ask is refused when the block starts, with every problem named.
func TestBadBearerRulesAreRefused(t *testing.T) {
	k := newBearerKit(t)
	route := func(f func(r *core.Route)) core.Rules {
		r := bearerRules()
		f(&r.Routes[0])
		return r
	}
	cases := map[string]core.Rules{
		"callers unknown":              route(func(r *core.Route) { r.Callers = "robot" }),
		"bearer without an audience":   route(func(r *core.Route) { r.Bearer.Audience = "" }),
		"an audience with a space":     route(func(r *core.Route) { r.Bearer.Audience = "a b" }),
		"an audience that is http":     route(func(r *core.Route) { r.Bearer.Audience = "http://api.example.test/" }),
		"a cap over 15 minutes":        route(func(r *core.Route) { r.Bearer.MaxTTL = 16 * time.Minute }),
		"a negative cap":               route(func(r *core.Route) { r.Bearer.MaxTTL = -time.Second }),
		"settings on a browser route":  route(func(r *core.Route) { r.Callers = core.CallersBrowser }),
		"bearer on an exchange route":  route(func(r *core.Route) { r.Mode, r.Audience = core.ModeExchange, "billing" }),
		"a public route with callers":  route(func(r *core.Route) { r.Mode, r.Bearer = core.ModePublic, core.BearerRoute{} }),
		"bearer only that redirects":   route(func(r *core.Route) { r.Callers, r.Unauthenticated = core.CallersBearer, core.UnauthenticatedRedirect }),
		"a bad typ of an issuer":       func() core.Rules { r := bearerRules(); r.Issuers[0].BearerTyp = "jwt"; return r }(),
		"a bad audit of an issuer":     func() core.Rules { r := bearerRules(); r.Issuers[0].BearerAudit = "all"; return r }(),
		"bearer and no issuers at all": func() core.Rules { r := bearerRules(); r.Issuers = nil; return r }(),
	}
	for name, rules := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := core.New(core.Options{Rules: rules, Items: k.items, Seal: k.seal, Identity: &fakeSigner{},
				Issuers: map[string]core.Issuer{corpIssuer: &fakeIssuer{}, jwtIssuer: &fakeIssuer{}}})
			if err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if !bearerRules().HasBearerRoutes() || (core.Rules{}).HasBearerRoutes() {
		t.Fatal("HasBearerRoutes")
	}
}

// Defaults: a cap of 15 minutes, at+jwt, browser.
func TestBearerDefaults(t *testing.T) {
	k := newBearerKit(t)
	r := k.core.Rules()
	if r.Routes[0].Bearer.MaxTTL != core.MaxBearerTTL || r.Issuers[0].BearerTyp != core.BearerTypATJWT || r.Issuers[1].BearerTyp != core.BearerTypJWT ||
		r.Routes[2].Callers != "" {
		t.Fatalf("%+v %+v", r.Routes, r.Issuers)
	}
}

// The protected resource metadata (RFC 9728): the site's origin, the identifiers of its issuers in the file's order, the header as
// the way a token is sent; and none for a site with no route that takes a bearer.
func TestTheProtectedResourceMetadata(t *testing.T) {
	k := newBearerKit(t)
	doc, ok := k.core.ProtectedResource()
	want := `{"resource":"https://docs.example.test","authorization_servers":["` + corpIssuer + `","` + jwtIssuer + `"],"bearer_methods_supported":["header"]}`
	if !ok || string(doc) != want {
		t.Fatalf("got %s %v\nwant %s", doc, ok, want)
	}
	// It is what the challenge points at.
	if got := k.core.PRMURL(); got != prmURL {
		t.Fatalf("PRMURL %q", got)
	}
	browserOnly := newEnv(t, "storetest", func(o *core.Options) {
		o.Rules = core.Rules{Site: "docs", Host: "docs.example.test", Issuers: bearerRules().Issuers, Routes: []core.Route{{Prefix: "/", Mode: core.ModeSession}}}
	})
	if doc, ok := browserOnly.core.ProtectedResource(); ok || doc != nil {
		t.Fatalf("a site with no bearer route has a document: %s", doc)
	}
}
