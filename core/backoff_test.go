package core_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/storetest"
)

// tooMany is a temporary failure of the token endpoint that names its Retry-After.
func tooMany(after time.Duration) error {
	return &core.TemporaryError{RetryAfter: after, HasRetryAfter: true, Err: errors.New("status 429")}
}

func (f *fakeIssuer) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failRef = err
}

func checkApp(c *core.Core, e *env, id, path string) core.Decision {
	return c.Check(context.Background(), req("GET", path, "Cookie", e.cookie(id)))
}

func allowed(t *testing.T, d core.Decision) {
	t.Helper()
	if d.Outcome != core.Allow {
		t.Fatalf("outcome %v status %d reason %q, want an allow", d.Outcome, d.Status, d.Reason)
	}
}

func unavailableFor(t *testing.T, d core.Decision, reason string) {
	t.Helper()
	if d.Outcome != core.Unavailable || d.Reason != reason {
		t.Fatalf("outcome %v reason %q, want a 503 with %q", d.Outcome, d.Reason, reason)
	}
}

func calls(t *testing.T, f *fakeIssuer, want int64) {
	t.Helper()
	if n := f.refreshes.Load(); n != want {
		t.Fatalf("%d refresh calls, want %d", n, want)
	}
}

// A 429 with a sign-in token that has not ended lets the request pass, the issuer is left alone for the time it asked for, and
// then asked once more (decision 0083).
func TestATemporaryFailurePassesOnTheOldTokenAndPauses(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			iss := &fakeIssuer{failRef: tooMany(5 * time.Second)}
			e := newEnv(t, backend, everyRoute(iss))
			id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
			allowed(t, checkApp(e.core, e, id, "/app"))
			calls(t, iss, 1)
			e.clock.Add(4 * time.Second)
			allowed(t, checkApp(e.core, e, id, "/app"))
			calls(t, iss, 1)
			var refreshes int64
			e.core.Metrics().Samples("docs", func(s core.Sample) {
				if s.Name == "session_refreshes_total" {
					refreshes += s.Value
				}
			})
			if refreshes != 1 {
				t.Fatalf("%d refreshes counted: a check answered from the mark is not one", refreshes)
			}
			e.clock.Add(time.Second)
			allowed(t, checkApp(e.core, e, id, "/app"))
			calls(t, iss, 2)
		})
	}
}

// Parallel checks at a failing issuer make one call, and so do two instances on one store.
func TestParallelChecksAtAFailingIssuerMakeOneCall(t *testing.T) {
	for _, instances := range []int{1, 2} {
		for _, backend := range stores() {
			t.Run(strconv.Itoa(instances)+"/"+backend, func(t *testing.T) {
				iss := &fakeIssuer{failRef: tooMany(10 * time.Second), slowRef: 300 * time.Millisecond}
				e := newEnv(t, backend, everyRoute(iss), func(o *core.Options) { o.Rules.ExchangeTimeout = 10 * time.Second })
				other, err := core.New(core.Options{Rules: e.core.Rules(), Items: e.items, Seal: e.seal, Audit: e.audit, Now: e.clock.Now,
					Issuers: map[string]core.Issuer{"https://issuer.example.test": iss}, Identity: &fakeSigner{}})
				if err != nil {
					t.Fatal(err)
				}
				cores := []*core.Core{e.core, other}[:instances]
				id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
				var wg sync.WaitGroup
				for i := range 20 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if d := checkApp(cores[i%len(cores)], e, id, "/app"); d.Outcome != core.Allow {
							t.Errorf("outcome %v reason %q", d.Outcome, d.Reason)
						}
					}()
				}
				wg.Wait()
				calls(t, iss, 1)
			})
		}
	}
}

// After the end of the access token the outage is a 503. The session and its refresh token stay, and the first request after
// the pause, with the issuer back, refreshes and passes.
func TestAnEndedTokenIs503UntilTheIssuerIsBack(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			iss := &fakeIssuer{failRef: tooMany(5 * time.Second)}
			e := newEnv(t, backend, everyRoute(iss))
			id := e.signInWith(t, e.clock.Now().Add(2*time.Second), "refresh-token")
			allowed(t, checkApp(e.core, e, id, "/app"))
			e.clock.Add(2 * time.Second)
			// From the mark, and then fresh.
			unavailableFor(t, checkApp(e.core, e, id, "/app"), "refresh")
			calls(t, iss, 1)
			e.clock.Add(3 * time.Second)
			unavailableFor(t, checkApp(e.core, e, id, "/app"), "refresh")
			calls(t, iss, 2)
			s, err := e.core.Load(context.Background(), id)
			if err != nil || s.RefreshToken != "refresh-token" {
				t.Fatalf("the session: %v %v", s, err)
			}
			iss.fail(nil)
			unavailableFor(t, checkApp(e.core, e, id, "/app"), "refresh")
			e.clock.Add(5 * time.Second)
			allowed(t, checkApp(e.core, e, id, "/app"))
			calls(t, iss, 3)
		})
	}
}

// The pause is what Retry-After asks for, between 1 s and 10 s, and 2 s without it.
func TestThePauseFollowsRetryAfterWithinItsBounds(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want time.Duration
	}{
		"none":    {&core.TemporaryError{}, 2 * time.Second},
		"zero":    {tooMany(0), time.Second},
		"short":   {tooMany(100 * time.Millisecond), time.Second},
		"seven":   {tooMany(7 * time.Second), 7 * time.Second},
		"huge":    {tooMany(24 * time.Hour), 10 * time.Second},
		"unnamed": {&core.TemporaryError{RetryAfter: time.Hour}, 2 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			iss := &fakeIssuer{failRef: tc.err}
			e := newEnv(t, "storetest", everyRoute(iss))
			id := e.signInWith(t, e.clock.Now().Add(25*time.Second), "refresh-token")
			allowed(t, checkApp(e.core, e, id, "/app"))
			e.clock.Add(tc.want - time.Millisecond)
			allowed(t, checkApp(e.core, e, id, "/app"))
			calls(t, iss, 1)
			e.clock.Add(time.Millisecond)
			allowed(t, checkApp(e.core, e, id, "/app"))
			calls(t, iss, 2)
		})
	}
}

// A mark that has ended is absent also while the store still holds it: here the store's clock stands still.
func TestAnEndedMarkIsAbsentWhileTheStoreStillHoldsIt(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(5 * time.Second)}
	var mem *storetest.Store
	e := newEnv(t, "storetest", everyRoute(iss), func(o *core.Options) {
		start := o.Now()
		mem = storetest.New(func() time.Time { return start })
		items, stop := mem.Client()
		t.Cleanup(stop)
		o.Items = items
	})
	id := e.signInWith(t, e.clock.Now().Add(25*time.Second), "refresh-token")
	allowed(t, checkApp(e.core, e, id, "/app"))
	e.clock.Add(5 * time.Second)
	if !slices.ContainsFunc(mem.Keys(), func(k string) bool { return strings.HasSuffix(k, "/r") }) {
		t.Fatal("the store does not hold the mark: the test proves nothing")
	}
	allowed(t, checkApp(e.core, e, id, "/app"))
	calls(t, iss, 2)
}

// invalid_grant ends the session as ever, also after a temporary failure.
func TestInvalidGrantEndsTheSessionAfterATemporaryFailure(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(time.Second)}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	allowed(t, checkApp(e.core, e, id, "/app"))
	iss.fail(&core.RefusedError{Code: "invalid_grant"})
	e.clock.Add(time.Second)
	d := checkApp(e.core, e, id, "/app")
	if d.Outcome != core.Deny || d.Status != 401 || len(d.SetCookies) != 1 {
		t.Fatalf("outcome %v status %d cookies %v", d.Outcome, d.Status, d.SetCookies)
	}
	if _, err := e.core.Load(context.Background(), id); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("the session: %v", err)
	}
}

// Any other failure of a refresh is a 503 as before, also with a token that has not ended.
func TestAFailureThatIsNotTemporaryStaysA503(t *testing.T) {
	for name, err := range map[string]error{"invalid_client": &core.RefusedError{Code: "invalid_client"},
		"other": errors.New("the client assertion")} {
		t.Run(name, func(t *testing.T) {
			iss := &fakeIssuer{failRef: err}
			e := newEnv(t, "storetest", everyRoute(iss))
			id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
			unavailableFor(t, checkApp(e.core, e, id, "/app"), "refresh")
			unavailableFor(t, checkApp(e.core, e, id, "/app"), "refresh")
			calls(t, iss, 2)
		})
	}
}

// A person who is taken out of a group at the issuer (decision 0082) during an outage keeps what the old access token gave
// until that token ends and no longer, and the first refresh that gets through takes the group away.
func TestARemovedGroupIsNotDelayedPastTheOldToken(t *testing.T) {
	g := newGroupSetup(t, groupCase{need: "staff", every: true, old: []string{"staff"}, change: setGroups([]string{"other"}),
		dueIn: time.Minute})
	g.e.clock.Add(time.Minute + 10*time.Second) // due, with 20 s left
	g.iss.fail(tooMany(time.Second))
	allowed(t, g.check("/app"))
	g.e.clock.Add(20 * time.Second)
	unavailableFor(t, g.check("/app"), "refresh")
	g.iss.fail(nil)
	g.e.clock.Add(time.Second)
	forbidden(t, g.check("/app"))
	g.iss.fail(tooMany(time.Second))
	g.e.clock.Add(5*time.Minute - 10*time.Second)
	forbidden(t, g.check("/app"))
	if got := g.groups(t); !slices.Equal(got, []string{"other"}) {
		t.Fatalf("stored groups %v", got)
	}
}

// A check that read the session before a logout, and then meets the failure, does not pass: the session is read again.
func TestALogoutDuringTheFailingCallEndsTheSession(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(5 * time.Second)}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	iss.onRefresh = func() {
		if err := e.core.Delete(context.Background(), id); err != nil {
			t.Error(err)
		}
	}
	d := checkApp(e.core, e, id, "/app")
	if d.Outcome != core.Deny || d.Status != 401 {
		t.Fatalf("outcome %v status %d reason %q", d.Outcome, d.Status, d.Reason)
	}
}

// A logout during the pause ends the session; the next check does not bring it back.
func TestALogoutDuringThePauseStays(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			iss := &fakeIssuer{failRef: tooMany(5 * time.Second)}
			e := newEnv(t, backend, everyRoute(iss))
			id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
			allowed(t, checkApp(e.core, e, id, "/app"))
			if err := e.core.Delete(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if d := checkApp(e.core, e, id, "/app"); d.Outcome != core.Deny || d.Status != 401 {
					t.Fatalf("outcome %v status %d", d.Outcome, d.Status)
				}
				e.clock.Add(5 * time.Second)
			}
			if _, err := e.core.Load(context.Background(), id); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("the session: %v", err)
			}
			calls(t, iss, 1)
		})
	}
}

// noMarks is a store that takes no mark of a failed refresh and everything else.
type noMarks struct {
	storev1alpha1connect.ItemServiceClient
	refused int
}

func (n *noMarks) Transact(ctx context.Context, r *connect.Request[storev1.TransactRequest]) (*connect.Response[storev1.TransactResponse], error) {
	for _, p := range r.Msg.GetPuts() {
		if strings.HasSuffix(string(p.GetKey()), "/r") && len(p.GetValue()) > 1 {
			n.refused++
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("engine"))
		}
	}
	return n.ItemServiceClient.Transact(ctx, r)
}

// When the mark cannot be written, the lock is released as before: the next check is not held up, and asks the issuer.
func TestAMarkThatCannotBeWrittenReleasesTheLock(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(5 * time.Second)}
	store := &noMarks{}
	e := newEnv(t, "storetest", everyRoute(iss), func(o *core.Options) {
		store.ItemServiceClient = o.Items
		o.Items = store
	})
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	allowed(t, checkApp(e.core, e, id, "/app"))
	began := time.Now()
	allowed(t, checkApp(e.core, e, id, "/app"))
	if took := time.Since(began); took > time.Second {
		t.Fatalf("the next check waited %v", took)
	}
	calls(t, iss, 2)
	if store.refused != 2 || slices.ContainsFunc(e.mem.Keys(), func(k string) bool { return strings.HasSuffix(k, "/r") }) {
		t.Fatalf("%d marks refused, keys %v", store.refused, e.mem.Keys())
	}
}

// On an exchange route a sign-in token that has not ended is still exchanged while the issuer fails the refresh, and one that
// has ended is not.
func TestAnExchangeRouteUsesTheOldTokenDuringARefreshOutage(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(5 * time.Second), expiresIn: 5 * time.Minute}
	e := newEnv(t, "storetest", withExchange(iss, &fakeSigner{}))
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	if tok := bearer(t, checkApp(e.core, e, id, "/api/billing/x")); !strings.HasPrefix(tok, "tok-billing-access-token-") {
		t.Fatalf("token %q", tok)
	}
	calls(t, iss, 1)
	ended := e.signInWith(t, e.clock.Now(), "refresh-token")
	unavailableFor(t, checkApp(e.core, e, ended, "/api/billing/x"), "exchange")
	if n := iss.exchanges.Load(); n != 1 {
		t.Fatalf("%d exchanges, want 1", n)
	}
}
