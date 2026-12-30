package core_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// compactJWT is a compact JWS with the claims and no real signature: the core reads the payload, and the issuer's client says
// whether it verified.
func compactJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".c2ln"
}

const refreshAuthTime = 1_700_000_000

// refreshWith signs in with an ID token of alice's, lets a refresh answer with the ID token that change makes of the good
// one (nil: none at all), and runs the check that refreshes. It returns the decision, the two ID tokens and the session id.
func refreshWith(t *testing.T, verified bool, change func(map[string]any)) (e *env, d core.Decision, id, old, fresh string) {
	t.Helper()
	iss := &fakeIssuer{expiresIn: 5 * time.Minute, verified: verified}
	// Nothing here is about time: with the default timeouts a busy machine ends the sign-in of the setup, or the check.
	e = newEnv(t, "storetest", withExchange(iss, &fakeSigner{}), func(o *core.Options) {
		o.Rules.StoreTimeout, o.Rules.ExchangeTimeout = storeLimit, time.Minute
	})
	claims := map[string]any{"iss": "https://issuer.example.test", "sub": "alice", "aud": "session-docs",
		"iat": e.clock.Now().Add(-time.Hour).Unix(), "auth_time": refreshAuthTime}
	old = compactJWT(t, claims)
	if change != nil {
		next := maps.Clone(claims)
		next["iat"] = e.clock.Now().Unix()
		change(next)
		fresh = compactJWT(t, next)
		iss.idToken = fresh
	}
	ctx := context.Background()
	id, err := e.core.Create(ctx, &core.Record{Subject: "alice", Issuer: "https://issuer.example.test",
		Claims: core.Claims{AuthTime: refreshAuthTime}, IDToken: old, AccessToken: "access-token", RefreshToken: "refresh-1",
		AccessExpiry: e.clock.Now().Unix()}, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	d = e.core.Check(ctx, req("GET", "/api/billing/x", "Cookie", e.cookie(id)))
	return e, d, id, old, fresh
}

func refreshFailures(e *env) []string {
	var out []string
	for _, ev := range e.audit.Events() {
		if ev.Kind == core.EventRefreshFailed {
			out = append(out, ev.Reason)
		}
	}
	return out
}

// A refreshed ID token that passes is stored; a refresh without one keeps the old one and records nothing.
func TestARefreshedIDTokenReplacesTheOldOne(t *testing.T) {
	cases := map[string]func(map[string]any){
		"the same claims":      func(map[string]any) {},
		"no auth_time":         func(c map[string]any) { delete(c, "auth_time") },
		"aud as a list of one": func(c map[string]any) { c["aud"] = []string{"session-docs"} },
		"an iat with fraction": func(c map[string]any) { c["iat"] = float64(c["iat"].(int64)) + 0.5 },
		"no ID token":          nil,
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			e, d, id, old, fresh := refreshWith(t, true, change)
			bearer(t, d)
			s, err := e.core.Load(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			want := fresh
			if change == nil {
				want = old
			}
			if s.IDToken != want || s.AccessToken != "fresh-access" || s.RefreshToken != "refresh-1-rotated" {
				t.Fatalf("record %+v", s.Record)
			}
			if f := refreshFailures(e); len(f) != 0 {
				t.Fatalf("events %v", f)
			}
		})
	}
}

// A refreshed ID token that fails a check is not stored: the session keeps the old one, takes the other new tokens, so that a
// rotated refresh token is not lost, and the audit says why.
func TestABadRefreshedIDTokenKeepsTheOldOne(t *testing.T) {
	cases := map[string]struct {
		verified bool
		change   func(map[string]any)
	}{
		"not verified":      {false, func(map[string]any) {}},
		"no sub":            {true, func(c map[string]any) { delete(c, "sub") }},
		"no iss":            {true, func(c map[string]any) { delete(c, "iss") }},
		"another aud":       {true, func(c map[string]any) { c["aud"] = "another-client" }},
		"one more aud":      {true, func(c map[string]any) { c["aud"] = []string{"session-docs", "another-client"} }},
		"another azp":       {true, func(c map[string]any) { c["azp"] = "session-docs" }},
		"no iat":            {true, func(c map[string]any) { delete(c, "iat") }},
		"an old iat":        {true, func(c map[string]any) { c["iat"] = c["iat"].(int64) - 3600 }},
		"an iat ahead":      {true, func(c map[string]any) { c["iat"] = c["iat"].(int64) + 3600 }},
		"another auth_time": {true, func(c map[string]any) { c["auth_time"] = refreshAuthTime + 1 }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e, d, id, old, _ := refreshWith(t, tc.verified, tc.change)
			if tok := bearer(t, d); !strings.HasPrefix(tok, "tok-billing-fresh-access-") {
				t.Fatalf("token %q", tok)
			}
			s, err := e.core.Load(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if s.IDToken != old || s.AccessToken != "fresh-access" || s.RefreshToken != "refresh-1-rotated" {
				t.Fatalf("record %+v", s.Record)
			}
			if f := refreshFailures(e); len(f) != 1 || f[0] != "id_token" {
				t.Fatalf("events %v", f)
			}
		})
	}
}

// A refreshed ID token that names another person ends the session, verified or not: no token of that answer is ever used.
func TestARefreshedIDTokenOfAnotherPersonEndsTheSession(t *testing.T) {
	cases := map[string]struct {
		verified bool
		change   func(map[string]any)
	}{
		"another sub":               {true, func(c map[string]any) { c["sub"] = "mallory" }},
		"another sub, not verified": {false, func(c map[string]any) { c["sub"] = "mallory" }},
		"another iss":               {true, func(c map[string]any) { c["iss"] = "https://other.example.test" }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e, d, id, _, _ := refreshWith(t, tc.verified, tc.change)
			if d.Outcome == core.Allow || d.Status != 401 || d.Set["authorization"] != "" {
				t.Fatalf("decision %+v", d)
			}
			if _, err := e.core.Load(context.Background(), id); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("the session stayed: %v", err)
			}
			if f := refreshFailures(e); len(f) != 1 || f[0] != "id_token_subject" {
				t.Fatalf("events %v", f)
			}
			for _, ev := range e.audit.Events() {
				if ev.Kind == core.EventExchange {
					t.Fatalf("exchanged: %+v", ev)
				}
			}
		})
	}
}
