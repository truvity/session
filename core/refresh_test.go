package core_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"connectrpc.com/connect"

	"github.com/truvity/session/core"
)

// everyRoute is the exchange rules with the refresh on every route (decision 0061).
func everyRoute(iss *fakeIssuer) option {
	return func(o *core.Options) {
		withExchange(iss, &fakeSigner{})(o)
		o.Rules.RefreshEveryRoute = true
	}
}

// Without the setting a session route never asks the issuer, however old the sign-in token is.
func TestARouteWithoutAnExchangeDoesNotRefreshByDefault(t *testing.T) {
	iss := &fakeIssuer{refuseRef: "invalid_grant"}
	e := newEnv(t, "storetest", withExchange(iss, &fakeSigner{}))
	id := e.signInWith(t, e.clock.Now().Add(-time.Hour), "refresh-token")
	d := e.core.Check(context.Background(), req("GET", "/app", "Cookie", e.cookie(id)))
	if d.Outcome != core.Allow || iss.refreshes.Load() != 0 {
		t.Fatalf("outcome %v after %d refreshes", d.Outcome, iss.refreshes.Load())
	}
}

// With the setting, a check refreshes when the sign-in token is due and not before.
func TestEveryRouteRefreshesWhenDue(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			iss := &fakeIssuer{}
			e := newEnv(t, backend, everyRoute(iss))
			id := e.signInWith(t, e.clock.Now().Add(5*time.Minute), "refresh-token")
			check := func(path string) {
				t.Helper()
				if d := e.core.Check(context.Background(), req("GET", path, "Cookie", e.cookie(id))); d.Outcome != core.Allow {
					t.Fatalf("%s: outcome %v reason %q", path, d.Outcome, d.Reason)
				}
			}
			check("/app")
			if n := iss.refreshes.Load(); n != 0 {
				t.Fatalf("%d refreshes of a token that is not due", n)
			}
			e.clock.Add(5 * time.Minute)
			check("/app")
			check("/hr/")
			if n := iss.refreshes.Load(); n != 1 {
				t.Fatalf("%d refreshes, want 1", n)
			}
			e.clock.Add(5 * time.Minute)
			check("/hr/")
			if n := iss.refreshes.Load(); n != 2 {
				t.Fatalf("%d refreshes, want 2", n)
			}
			s, err := e.core.Load(context.Background(), id)
			if err != nil || s.RefreshToken != "refresh-token-rotated-rotated" {
				t.Fatalf("the rotated refresh token: %v %v", s, err)
			}
		})
	}
}

// A refresh the issuer refuses, and a sign-in without a refresh token, end the session: the next request signs in again.
func TestARefusedRefreshOnAnyRouteEndsTheSession(t *testing.T) {
	for name, refresh := range map[string]string{"refused": "refresh-token", "no refresh token": ""} {
		t.Run(name, func(t *testing.T) {
			iss := &fakeIssuer{refuseRef: "invalid_grant"}
			e := newEnv(t, "storetest", everyRoute(iss))
			id := e.signInWith(t, e.clock.Now(), refresh)
			d := e.core.Check(context.Background(), req("GET", "/app", "Cookie", e.cookie(id)))
			if d.Outcome != core.Deny || d.Status != http.StatusUnauthorized || len(d.SetCookies) != 1 {
				t.Fatalf("outcome %v status %d cookies %v", d.Outcome, d.Status, d.SetCookies)
			}
			if _, err := e.core.Load(context.Background(), id); err == nil {
				t.Fatal("the session is still there")
			}
			var m strings.Builder
			if err := e.core.Metrics().WritePrometheus(&m, "docs"); err != nil || !strings.Contains(m.String(), `cause="no_session"} 1`) {
				t.Fatalf("the ended session is not counted: %v\n%s", err, m.String())
			}
		})
	}
}

// An issuer that does not answer closes the page with a 503 and keeps the session.
func TestARefreshOutageOnAnyRouteIs503(t *testing.T) {
	iss := &fakeIssuer{down: true}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, e.clock.Now(), "refresh-token")
	check := func() core.Decision {
		return e.core.Check(context.Background(), req("GET", "/app", "Cookie", e.cookie(id)))
	}
	if d := check(); d.Outcome != core.Unavailable {
		t.Fatalf("outcome %v", d.Outcome)
	}
	iss.mu.Lock()
	iss.down = false
	iss.mu.Unlock()
	if d := check(); d.Outcome != core.Allow {
		t.Fatalf("after the outage: outcome %v reason %q", d.Outcome, d.Reason)
	}
}

// Parallel checks of one session refresh once, also when they are exchanges for different audiences: a rotated refresh token
// is good once.
func TestParallelChecksRefreshOnce(t *testing.T) {
	for name, every := range map[string]bool{"every route": true, "two audiences": false} {
		for _, backend := range stores() {
			t.Run(name+"/"+backend, func(t *testing.T) {
				iss := &fakeIssuer{expiresIn: 5 * time.Minute, slowRef: 200 * time.Millisecond}
				e := newEnv(t, backend, func(o *core.Options) {
					withExchange(iss, &fakeSigner{})(o)
					o.Rules.RefreshEveryRoute = every
					o.Rules.Routes = []core.Route{
						{Name: "a", Prefix: "/a/", Mode: core.ModeExchange, Audience: "a"},
						{Name: "b", Prefix: "/b/", Mode: core.ModeExchange, Audience: "b"},
						{Prefix: "/", Mode: core.ModeSession},
					}
				})
				id := e.signInWith(t, e.clock.Now(), "refresh-token")
				paths := []string{"/a/x", "/b/x", "/a/y", "/b/y"}
				if every {
					paths = append(paths, "/", "/z")
				}
				var wg sync.WaitGroup
				for _, p := range paths {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if d := e.core.Check(context.Background(), req("GET", p, "Cookie", e.cookie(id))); d.Outcome != core.Allow {
							t.Errorf("%s: outcome %v reason %q", p, d.Outcome, d.Reason)
						}
					}()
				}
				wg.Wait()
				if n := iss.refreshes.Load(); n != 1 {
					t.Fatalf("%d refreshes, want 1", n)
				}
			})
		}
	}
}

// An issuer that names no lifetime, at sign-in or at a refresh, is still asked again.
func TestAnUnnamedLifetimeIsStillCheckedAgain(t *testing.T) {
	iss := &fakeIssuer{refLife: -1}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, time.Time{}, "refresh-token")
	for i, want := range []int64{0, 1, 2} {
		if i > 0 {
			e.clock.Add(5 * time.Minute)
		}
		if d := e.core.Check(context.Background(), req("GET", "/app", "Cookie", e.cookie(id))); d.Outcome != core.Allow {
			t.Fatalf("check %d: outcome %v reason %q", i, d.Outcome, d.Reason)
		}
		if n := iss.refreshes.Load(); n != want {
			t.Fatalf("check %d: %d refreshes, want %d", i, n, want)
		}
	}
}

// An access token that lives no longer than the skew is due as soon as it is stored: the checks that waited take it all the
// same, and do not refresh one after another.
func TestWaitingChecksDoNotRefreshOneAfterAnother(t *testing.T) {
	iss := &fakeIssuer{refLife: 10 * time.Second, slowRef: 200 * time.Millisecond}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, e.clock.Now(), "refresh-token")
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d := e.core.Check(context.Background(), req("GET", "/app", "Cookie", e.cookie(id))); d.Outcome != core.Allow {
				t.Errorf("outcome %v reason %q", d.Outcome, d.Reason)
			}
		}()
	}
	wg.Wait()
	if n := iss.refreshes.Load(); n != 1 {
		t.Fatalf("%d refreshes, want 1", n)
	}
}

// The issuer's call has the whole exchange timeout, however little its caller has left.
func TestTheRefreshCallHasItsOwnTime(t *testing.T) {
	iss := &fakeIssuer{}
	// An exchange timeout far above what the caller has: the call's time says which of the two it was given.
	e := newEnv(t, "storetest", everyRoute(iss), func(o *core.Options) { o.Rules.ExchangeTimeout = time.Hour })
	id := e.signInWith(t, e.clock.Now(), "refresh-token")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	e.core.Check(ctx, req("GET", "/app", "Cookie", e.cookie(id)))
	iss.mu.Lock()
	defer iss.mu.Unlock()
	if iss.refLeft < 30*time.Minute {
		t.Fatalf("the refresh had %v", iss.refLeft)
	}
}

// A caller that goes away does not lose a rotated refresh token: the refresh that has begun is stored.
func TestARefreshIsStoredWhenTheCallerGoesAway(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The caller goes away when the issuer has the refresh, not before: until then no token is rotated.
	iss := &fakeIssuer{onRefresh: cancel}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, e.clock.Now(), "refresh-token")
	e.core.Check(ctx, req("GET", "/app", "Cookie", e.cookie(id)))
	if iss.refreshes.Load() != 1 || ctx.Err() == nil {
		t.Fatalf("%d refreshes, the caller: %v", iss.refreshes.Load(), ctx.Err())
	}
	s, err := e.core.Load(context.Background(), id)
	if err != nil || s.RefreshToken != "refresh-token-rotated" {
		t.Fatalf("the rotated refresh token was not stored: %v %v", s, err)
	}
}

// flakyItems fails the next conditional write of a session once armed, as a store that answers too late does.
type flakyItems struct {
	storev1alpha1connect.ItemServiceClient
	armed atomic.Bool
}

func (f *flakyItems) Transact(ctx context.Context, r *connect.Request[storev1.TransactRequest]) (*connect.Response[storev1.TransactResponse], error) {
	if c := r.Msg.GetConditions(); len(c) == 1 && c[0].GetVersion() != 0 && len(r.Msg.GetPuts()) == 1 && f.armed.CompareAndSwap(true, false) {
		return nil, connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
	}
	return f.ItemServiceClient.Transact(ctx, r)
}

// A write that times out once does not lose a rotated refresh token.
func TestARefreshIsStoredAfterASlowWrite(t *testing.T) {
	iss := &fakeIssuer{}
	flaky := &flakyItems{}
	e := newEnv(t, "storetest", everyRoute(iss), func(o *core.Options) {
		flaky.ItemServiceClient, o.Items = o.Items, flaky
	})
	id := e.signInWith(t, e.clock.Now(), "refresh-token")
	flaky.armed.Store(true)
	if d := e.core.Check(context.Background(), req("GET", "/app", "Cookie", e.cookie(id))); d.Outcome != core.Allow {
		t.Fatalf("outcome %v reason %q", d.Outcome, d.Reason)
	}
	s, err := e.core.Load(context.Background(), id)
	if err != nil || s.RefreshToken != "refresh-token-rotated" || flaky.armed.Load() {
		t.Fatalf("the rotated refresh token was not stored: %v %v", s, err)
	}
}

// refusingSealer opens and hashes as the env's sealer does, and refuses to seal while err is set.
type refusingSealer struct {
	core.Sealer
	err atomic.Pointer[error]
}

func (s *refusingSealer) Seal(ctx context.Context, purpose string, aad, plaintext []byte) ([]byte, error) {
	if err := s.err.Load(); err != nil {
		return nil, *err
	}
	return s.Sealer.Seal(ctx, purpose, aad, plaintext)
}

// A server that cannot seal the session does not spend the refresh token: the issuer may take each one only once, and the new one
// could not be stored. The check says why, the session stays, and the refresh works when the server seals again.
func TestARefreshIsNotSpentWhenTheSessionCannotBeSealed(t *testing.T) {
	for reason, mark := range map[string]error{core.ReasonRotate: core.ErrRotate, core.ReasonKeyStore: core.ErrKeyStore} {
		for path, opt := range map[string]func(*fakeIssuer) option{
			"/app":           everyRoute,
			"/api/billing/x": func(iss *fakeIssuer) option { return withExchange(iss, &fakeSigner{}) },
		} {
			t.Run(reason+path, func(t *testing.T) {
				iss := &fakeIssuer{expiresIn: 5 * time.Minute}
				sealer := &refusingSealer{}
				e := newEnv(t, "storetest", opt(iss), func(o *core.Options) { sealer.Sealer, o.Seal = o.Seal, sealer })
				id := e.signInWith(t, e.clock.Now(), "refresh-token")
				err := fmt.Errorf("%w: refused", mark)
				sealer.err.Store(&err)
				for range 3 {
					if d := e.core.Check(context.Background(), req("GET", path, "Cookie", e.cookie(id))); d.Outcome != core.Unavailable || d.Reason != reason {
						t.Fatalf("outcome %v reason %q", d.Outcome, d.Reason)
					}
				}
				if n := iss.refreshes.Load(); n != 0 {
					t.Fatalf("%d refreshes at the issuer, want 0", n)
				}
				sealer.err.Store(nil)
				if d := e.core.Check(context.Background(), req("GET", path, "Cookie", e.cookie(id))); d.Outcome != core.Allow {
					t.Fatalf("after the repair: outcome %v reason %q", d.Outcome, d.Reason)
				}
				s, err := e.core.Load(context.Background(), id)
				if err != nil || s.RefreshToken != "refresh-token-rotated" || iss.refreshes.Load() != 1 {
					t.Fatalf("after the repair: %v, %v, %d refreshes", s, err, iss.refreshes.Load())
				}
			})
		}
	}
}

// A check refreshes once, also on an exchange route with a token that is due as soon as it is stored.
func TestAnExchangeRouteRefreshesOnceForACheck(t *testing.T) {
	iss := &fakeIssuer{refLife: 10 * time.Second, expiresIn: 5 * time.Minute}
	e := newEnv(t, "storetest", everyRoute(iss), func(o *core.Options) {
		o.Rules.Routes = []core.Route{{Name: "a", Prefix: "/a/", Mode: core.ModeExchange, Audience: "a"}}
	})
	id := e.signInWith(t, e.clock.Now(), "refresh-token")
	if d := e.core.Check(context.Background(), req("GET", "/a/x", "Cookie", e.cookie(id))); d.Outcome != core.Allow {
		t.Fatalf("outcome %v reason %q", d.Outcome, d.Reason)
	}
	if n := iss.refreshes.Load(); n != 1 {
		t.Fatalf("%d refreshes, want 1", n)
	}
}
