package signin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// The end of the sign-in access token is counted from before the token request: never later than the real one.
func TestTheEndOfTheSignInTokenIsCountedFromBeforeTheRequest(t *testing.T) {
	f := newFakeIssuer(t, true, http.StatusOK)
	s := newIssuersSite(t, 0, f)
	login := s.get(core.PathLogin)
	f.mu.Lock()
	par := f.pars[0]
	claims := map[string]any{"iss": f.srv.URL, "aud": "session-corp", "sub": "alice", "nonce": par.Get("nonce"),
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
	answer, err := json.Marshal(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300,
		"id_token": f.signClaims(t, claims)})
	if err != nil {
		t.Fatal(err)
	}
	f.token = answer
	f.mu.Unlock()
	// The issuer takes its time to answer.
	f.before = func(context.Context) { time.Sleep(2100 * time.Millisecond) }
	binding := login.Result().Cookies()[0]
	asked := time.Now().Unix()
	w := s.get(core.PathCallback+"?"+url.Values{"state": {par.Get("state")}, "code": {"c"}, "iss": {f.srv.URL}}.Encode(),
		binding.Name+"="+binding.Value)
	if w.Code != http.StatusFound {
		t.Fatalf("callback: %d %s", w.Code, w.Body.String())
	}
	var id string
	for _, c := range w.Result().Cookies() {
		if c.Name == s.core.CookieName() {
			id = c.Value
		}
	}
	sess, err := s.core.Load(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	// One second of room for a second that turns between the two readings of the clock.
	if sess.AccessExpiry > asked+301 {
		t.Fatalf("the token ends %d s after the request began, want 300", sess.AccessExpiry-asked)
	}
}

// The ID token checks of the callback that the library does not make (decision 0055): a token without iat or without sub is
// refused with the reason id_token. The sign-in as a whole is tested against Keycloak and in the conformance suite.
func TestTheCallbackRefusesAnIDTokenWithoutIatOrSub(t *testing.T) {
	cases := map[string]struct {
		drop   string
		status int
	}{
		"a whole token": {"", http.StatusFound},
		"no iat":        {"iat", http.StatusBadRequest},
		"no sub":        {"sub", http.StatusBadRequest},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeIssuer(t, true, http.StatusOK)
			s := newIssuersSite(t, 0, f)
			login := s.get(core.PathLogin)
			f.mu.Lock()
			if login.Code != http.StatusFound || len(f.pars) != 1 {
				t.Fatalf("login: %d, %d pushed requests", login.Code, len(f.pars))
			}
			par := f.pars[0]
			claims := map[string]any{"iss": f.srv.URL, "aud": "session-corp", "sub": "alice", "nonce": par.Get("nonce"),
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
			delete(claims, tc.drop)
			answer, err := json.Marshal(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": f.signClaims(t, claims)})
			if err != nil {
				t.Fatal(err)
			}
			f.token = answer
			f.mu.Unlock()
			binding := login.Result().Cookies()[0]
			w := s.get(core.PathCallback+"?"+url.Values{"state": {par.Get("state")}, "code": {"c"}, "iss": {f.srv.URL}}.Encode(),
				binding.Name+"="+binding.Value)
			if w.Code != tc.status {
				t.Fatalf("callback: %d %s", w.Code, w.Body.String())
			}
			s.audit.mu.Lock()
			defer s.audit.mu.Unlock()
			if len(s.audit.list) != 1 {
				t.Fatalf("events %+v", s.audit.list)
			}
			ev := s.audit.list[0]
			if tc.status == http.StatusFound {
				if ev.Kind != core.EventSignIn || ev.Subject != "alice" {
					t.Fatalf("event %+v", ev)
				}
			} else if ev.Kind != core.EventSignInFailed || ev.Reason != "id_token" {
				t.Fatalf("event %+v", ev)
			}
		})
	}
}
