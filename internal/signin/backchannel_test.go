package signin_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// postLogout posts a logout token to the site's back-channel path and returns the answer's status.
func (s *issuersSite) postLogout(t *testing.T, tok string) int {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "https://docs.example.test"+core.PathBackChannel,
		strings.NewReader(url.Values{"logout_token": {tok}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.handler.BackChannel(w, r)
	return w.Code
}

func (s *issuersSite) alive(id string) bool {
	_, err := s.core.Load(context.Background(), id)
	return err == nil
}

// A back-channel logout whose first try fails is retried by the issuer, and the retry ends the sessions (decision 0053).
func TestABackChannelLogoutThatFailedOnceEndsTheSessionsOnTheRetry(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	f := s.fakes[0]
	ctx := context.Background()
	id, err := s.core.Create(ctx, &core.Record{Subject: "alice", Issuer: f.srv.URL, SID: "sid-1"}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	tok := f.logoutToken(t, "session-corp", "alice", "sid-1", "j1", s.core.Now())
	s.mem.Down.Store(true)
	if code := s.postLogout(t, tok); code != http.StatusServiceUnavailable {
		t.Fatalf("the first try, with the store down: %d", code)
	}
	s.mem.Down.Store(false)
	if !s.alive(id) {
		t.Fatal("the session ended on a try that failed")
	}
	if code := s.postLogout(t, tok); code != http.StatusOK {
		t.Fatalf("the retry: %d", code)
	}
	if s.alive(id) {
		t.Fatal("the session is alive after the retry")
	}
	if code := s.postLogout(t, tok); code != http.StatusBadRequest {
		t.Fatalf("a replay after the logout: %d", code)
	}
}

// A logout whose jti is claimed ends nothing (decision 0053): the claim is written only after the sessions have ended, so the
// token is refused as a replay before the logout runs. That holds even for a claim written by a release before 0053, which
// claimed first; the sessions of such a failed try stay until they expire or are logged out again.
func TestABackChannelLogoutWhoseJtiIsClaimedEndsNothing(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	f := s.fakes[0]
	ctx := context.Background()
	id, err := s.core.Create(ctx, &core.Record{Subject: "alice", Issuer: f.srv.URL, SID: "sid-1"}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	if fresh, err := s.core.ClaimOnce(ctx, f.srv.URL+"\x00j1", s.core.Now().Add(10*time.Minute)); err != nil || !fresh {
		t.Fatalf("the earlier claim: %v, %v", fresh, err)
	}
	if code := s.postLogout(t, f.logoutToken(t, "session-corp", "alice", "sid-1", "j1", s.core.Now())); code != http.StatusBadRequest {
		t.Fatalf("the replay: %d", code)
	}
	if !s.alive(id) {
		t.Fatal("a replay ended a session")
	}
	if k := s.audit.kinds(); len(k) != 1 || k[0] != "back-channel-logout:replay" {
		t.Fatalf("events %v", k)
	}
}

// A replay of a logout by subject whose iat is in the future does not end a session opened after the logout: its cut would
// be its own arrival, so it is refused at the claim before the logout runs.
func TestAReplayOfALogoutWithAFutureIatEndsNoLaterSession(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	f := s.fakes[0]
	ctx := context.Background()
	before, err := s.core.Create(ctx, &core.Record{Subject: "alice", Issuer: f.srv.URL}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	tok := f.logoutTokenAt(t, "session-corp", "alice", "", "j-ahead", s.core.Now().Add(3*time.Minute).Unix())
	if code := s.postLogout(t, tok); code != http.StatusOK {
		t.Fatalf("the logout: %d", code)
	}
	if s.alive(before) {
		t.Fatal("the session opened before the logout is alive")
	}
	time.Sleep(5 * time.Millisecond) // the tombstone is in milliseconds: the next sign-in begins after it
	after, err := s.core.Create(ctx, &core.Record{Subject: "alice", Issuer: f.srv.URL}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	if code := s.postLogout(t, tok); code != http.StatusBadRequest {
		t.Fatalf("the replay: %d", code)
	}
	if !s.alive(after) {
		t.Fatal("the replay ended a session opened after the logout")
	}
	if k := s.audit.kinds(); len(k) != 2 || k[0] != "back-channel-logout:" || k[1] != "back-channel-logout:replay" {
		t.Fatalf("events %v", k)
	}
}

// A logout token with no sid ends the subject's sessions of that issuer, through the handler.
func TestABackChannelLogoutBySubjectEndsTheSubjectsSessions(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	f := s.fakes[0]
	ctx := context.Background()
	a1, err := s.core.Create(ctx, &core.Record{Subject: "alice", Issuer: f.srv.URL, SID: "sid-1"}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	a2, err := s.core.Create(ctx, &core.Record{Subject: "alice", Issuer: f.srv.URL, SID: "sid-2"}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	b1, err := s.core.Create(ctx, &core.Record{Subject: "bob", Issuer: f.srv.URL, SID: "sid-3"}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	if code := s.postLogout(t, f.logoutToken(t, "session-corp", "alice", "", "j3", s.core.Now())); code != http.StatusOK {
		t.Fatalf("the logout: %d", code)
	}
	if s.alive(a1) || s.alive(a2) || !s.alive(b1) {
		t.Fatalf("alive: %v %v %v", s.alive(a1), s.alive(a2), s.alive(b1))
	}
}

// An iat before 1970, or after the token's own exp (which no honest issuer sends), is refused, and nothing is claimed.
func TestABackChannelLogoutWithAnImplausibleIatIsRefused(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	f := s.fakes[0]
	ctx := context.Background()
	id, err := s.core.Create(ctx, &core.Record{Subject: "alice", Issuer: f.srv.URL}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, iat := range map[string]int64{"before-1970": -1, "after-exp": 1 << 62} {
		if code := s.postLogout(t, f.logoutTokenAt(t, "session-corp", "alice", "", "j-"+name, iat)); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
		if fresh, err := s.core.ClaimOnce(ctx, f.srv.URL+"\x00j-"+name, s.core.Now().Add(time.Minute)); err != nil || !fresh {
			t.Errorf("%s: the jti was claimed: %v, %v", name, fresh, err)
		}
	}
	if !s.alive(id) {
		t.Fatal("a refused token ended a session")
	}
}

// An iat in the future is an issuer's clock that runs ahead: the logout is taken as issued at its arrival, ends the subject's
// sessions and is counted.
func TestABackChannelLogoutWithAnIatInTheFutureEndsTheSessions(t *testing.T) {
	for name, ahead := range map[string]func(now time.Time) int64{
		"ahead": func(now time.Time) int64 { return now.Add(2 * core.LogoutSkew).Unix() },
	} {
		t.Run(name, func(t *testing.T) {
			s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
			f := s.fakes[0]
			id, err := s.core.Create(context.Background(), &core.Record{Subject: "alice", Issuer: f.srv.URL}, s.core.Now())
			if err != nil {
				t.Fatal(err)
			}
			if code := s.postLogout(t, f.logoutTokenAt(t, "session-corp", "alice", "", "j-"+name, ahead(s.core.Now()))); code != http.StatusOK {
				t.Fatalf("the logout: %d", code)
			}
			if s.alive(id) {
				t.Fatal("the session is alive")
			}
			if got := s.core.Metrics().LogoutsIatAhead(); got != 1 {
				t.Fatalf("counted %d", got)
			}
		})
	}
}

// A logout token with no exp is refused, and nothing is claimed or ended. Its claim would expire while a future iat is still
// ahead, and a replay after that would take a new cut (decision 0053).
func TestABackChannelLogoutWithNoExpIsRefused(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	f := s.fakes[0]
	ctx := context.Background()
	id, err := s.core.Create(ctx, &core.Record{Subject: "alice", Issuer: f.srv.URL}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	tok := f.signClaims(t, map[string]any{"iss": f.srv.URL, "aud": "session-corp", "sub": "alice", "jti": "j-no-exp",
		"iat":    s.core.Now().Add(time.Hour).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}})
	if code := s.postLogout(t, tok); code != http.StatusBadRequest {
		t.Fatalf("the logout: %d", code)
	}
	if fresh, err := s.core.ClaimOnce(ctx, f.srv.URL+"\x00j-no-exp", s.core.Now().Add(time.Minute)); err != nil || !fresh {
		t.Errorf("the jti was claimed: %v, %v", fresh, err)
	}
	if !s.alive(id) {
		t.Fatal("a refused token ended a session")
	}
}

// A claim of the jti whose outcome is unknown (unavailable) is a 503, after the sessions have ended. The issuer's retry then
// finds the claim if it landed, and is refused as a replay with nothing more to end, or claims it and answers 200.
func TestABackChannelLogoutWhoseClaimHasAnUnknownOutcome(t *testing.T) {
	for name, applied := range map[string]bool{"not applied": false, "applied": true} {
		t.Run(name, func(t *testing.T) {
			s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
			f := s.fakes[0]
			id, err := s.core.Create(context.Background(), &core.Record{Subject: "alice", Issuer: f.srv.URL, SID: "sid-1"}, s.core.Now())
			if err != nil {
				t.Fatal(err)
			}
			s.mem.FailTransactOnce(func(k []byte) bool { return strings.Contains(string(k), "/o/") }, applied)
			tok := f.logoutToken(t, "session-corp", "alice", "sid-1", "j-unknown", s.core.Now())
			if code := s.postLogout(t, tok); code != http.StatusServiceUnavailable {
				t.Fatalf("the first try: %d", code)
			}
			if s.alive(id) {
				t.Fatal("the session is alive after the first try")
			}
			want := http.StatusOK
			if applied {
				want = http.StatusBadRequest
			}
			if code := s.postLogout(t, tok); code != want {
				t.Fatalf("the retry: %d, want %d", code, want)
			}
		})
	}
}
