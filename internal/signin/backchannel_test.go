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

// The jti was claimed by an earlier try that still answered an error (a claim whose write had an unknown outcome): the
// issuer's retry ends the sessions, and is then refused as a replay. Before decision 0053 the claim came first, the retry was
// refused, and the sessions lived on.
func TestABackChannelLogoutWhoseClaimWasAppliedStillEndsTheSessions(t *testing.T) {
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
	tok := f.logoutToken(t, "session-corp", "alice", "sid-1", "j1", s.core.Now())
	if code := s.postLogout(t, tok); code != http.StatusBadRequest {
		t.Fatalf("the retry: %d", code)
	}
	if s.alive(id) {
		t.Fatal("the session is alive after a retry whose jti was already claimed")
	}
	// The logout is in the audit trail although its claim was refused: it was recorded when it ended the session.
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

// An iat before 1970 is refused, and nothing is claimed.
func TestABackChannelLogoutWithAnIatBefore1970IsRefused(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	f := s.fakes[0]
	ctx := context.Background()
	id, err := s.core.Create(ctx, &core.Record{Subject: "alice", Issuer: f.srv.URL}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	if code := s.postLogout(t, f.logoutTokenAt(t, "session-corp", "alice", "", "j-negative", -1)); code != http.StatusBadRequest {
		t.Fatalf("the logout: %d", code)
	}
	if fresh, err := s.core.ClaimOnce(ctx, f.srv.URL+"\x00j-negative", s.core.Now().Add(time.Minute)); err != nil || !fresh {
		t.Errorf("the jti was claimed: %v, %v", fresh, err)
	}
	if !s.alive(id) {
		t.Fatal("a refused token ended a session")
	}
}

// An iat in the future is an issuer's clock that runs ahead: the logout is taken as issued at its arrival, ends the subject's
// sessions and is counted, however far ahead the iat is.
func TestABackChannelLogoutWithAnIatInTheFutureEndsTheSessions(t *testing.T) {
	for name, ahead := range map[string]func(now time.Time) int64{
		"ahead": func(now time.Time) int64 { return now.Add(2 * core.LogoutSkew).Unix() },
		"huge":  func(time.Time) int64 { return 1 << 62 },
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
