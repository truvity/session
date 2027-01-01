package core_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
)

// waitLimit is the exchange timeout of the checks that wait in these tests.
const waitLimit = 300 * time.Millisecond

// An issuer that does not answer: the first check fails when its call's time ends, and the checks that wait behind it pass
// on the old token, none held longer than the exchange timeout and its store calls (decision 0083). An ended token is a 503
// for all of them, and the session stays.
func TestChecksBehindAnIssuerThatDoesNotAnswer(t *testing.T) {
	for name, left := range map[string]time.Duration{"token valid": 20 * time.Second, "token ended": 0} {
		for _, backend := range stores() {
			t.Run(name+"/"+backend, func(t *testing.T) {
				iss := &fakeIssuer{hang: true}
				e := newEnv(t, backend, everyRoute(iss), func(o *core.Options) { o.Rules.ExchangeTimeout = waitLimit })
				id := e.signInWith(t, e.clock.Now().Add(left), "refresh-token")
				var wg sync.WaitGroup
				for range 20 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						began := time.Now()
						d := checkApp(e.core, e, id, "/app")
						if took := time.Since(began); took > waitLimit+time.Second {
							t.Errorf("a check took %v", took)
						}
						if left > 0 && d.Outcome != core.Allow {
							t.Errorf("outcome %v reason %q, want an allow", d.Outcome, d.Reason)
						}
						if left == 0 && (d.Outcome != core.Unavailable || d.Reason != "refresh") {
							t.Errorf("outcome %v reason %q, want a 503", d.Outcome, d.Reason)
						}
					}()
				}
				wg.Wait()
				calls(t, iss, 1)
				if s, err := e.core.Load(context.Background(), id); err != nil || s.RefreshToken != "refresh-token" {
					t.Fatalf("the session: %v %v", s, err)
				}
			})
		}
	}
}

// gets is a store whose at-th Get, and no other, is slow or fails.
type gets struct {
	storev1alpha1connect.ItemServiceClient
	n     atomic.Int64
	at    int64
	delay time.Duration
	fail  bool
	then  func() // runs before it
}

func (g *gets) Get(ctx context.Context, r *connect.Request[storev1.ItemGetRequest]) (*connect.Response[storev1.ItemGetResponse], error) {
	if g.n.Add(1) == g.at {
		if g.then != nil {
			g.then()
		}
		select {
		case <-time.After(g.delay):
		case <-ctx.Done():
			return nil, connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
		}
		if g.fail {
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("engine"))
		}
	}
	return g.ItemServiceClient.Get(ctx, r)
}

// A check that waits makes these reads: the session, the lock, and the session again after each pause.
const (
	getOfTheLock = 2
	getOfThePoll = 3
)

// held is a session whose refresh another check holds for as long as the test runs: the holder's issuer call does not end
// before the test does. waiter makes a second instance over the same store, which waits for at most waitLimit.
type held struct {
	e   *env
	iss *fakeIssuer
	id  string
}

func newHeld(t *testing.T, left time.Duration) held {
	t.Helper()
	iss := &fakeIssuer{failRef: tooMany(time.Second)}
	e := newEnv(t, "storetest", everyRoute(iss), func(o *core.Options) { o.Rules.ExchangeTimeout = time.Minute })
	id := e.signInWith(t, e.clock.Now().Add(left), "refresh-token")
	arrived, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	iss.onRefresh = func() {
		close(arrived)
		<-release
	}
	go func() {
		defer close(done)
		checkApp(e.core, e, id, "/app")
	}()
	<-arrived
	t.Cleanup(func() {
		close(release)
		<-done
	})
	return held{e: e, iss: iss, id: id}
}

func (h held) waiter(t *testing.T, items storev1alpha1connect.ItemServiceClient) *core.Core {
	t.Helper()
	return h.waiterFor(t, items, waitLimit)
}

func (h held) waiterFor(t *testing.T, items storev1alpha1connect.ItemServiceClient, limit time.Duration) *core.Core {
	t.Helper()
	rules := h.e.core.Rules()
	rules.ExchangeTimeout = limit
	if items == nil {
		items = h.e.items
	}
	c, err := core.New(core.Options{Rules: rules, Items: items, Seal: h.e.seal, Audit: h.e.audit, Now: h.e.clock.Now,
		Issuers: map[string]core.Issuer{"https://issuer.example.test": h.iss}, Identity: &fakeSigner{}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// lockValue is the value of the session's refresh lock.
func (h held) lockValue(t *testing.T) []byte {
	t.Helper()
	keys := h.e.mem.Keys()
	i := slices.IndexFunc(keys, func(k string) bool { return strings.HasSuffix(k, "/r") })
	if i < 0 {
		t.Fatalf("no refresh lock: %v", keys)
	}
	return h.e.mem.Item(keys[i]).GetValue()
}

// A check whose wait ends passes while the token has not ended. It writes no mark, takes no lock and counts no refresh.
func TestAWaitThatEndsPassesOnTheOldToken(t *testing.T) {
	h := newHeld(t, 20*time.Second)
	w := h.waiter(t, nil)
	began := time.Now()
	allowed(t, checkApp(w, h.e, h.id, "/app"))
	// The wait ends a few milliseconds before its limit, so that a read which the limit cuts is the end of the wait.
	if took := time.Since(began); took < waitLimit-50*time.Millisecond || took > waitLimit+time.Second {
		t.Fatalf("the check took %v", took)
	}
	calls(t, h.iss, 1)
	if v := h.lockValue(t); !slices.Equal(v, []byte{1}) {
		t.Fatalf("the lock of the holder was changed: %v", v)
	}
	w.Metrics().Samples("docs", func(s core.Sample) {
		if s.Name == "session_refreshes_total" && s.Value != 0 {
			t.Errorf("a wait counted as a refresh: %v", s)
		}
	})
}

// With a token that has ended, a check whose wait ends is a 503 as before, and the session stays.
func TestAWaitThatEndsAfterTheTokenIs503(t *testing.T) {
	h := newHeld(t, 2*time.Second)
	h.e.clock.Add(2 * time.Second)
	unavailableFor(t, checkApp(h.waiter(t, nil), h.e, h.id, "/app"), "refresh")
	if _, err := h.e.core.Load(context.Background(), h.id); err != nil {
		t.Fatal(err)
	}
}

// A caller that goes away, or runs out of time, while its check waits is answered as before: no pass.
func TestACallerThatEndsDuringTheWaitDoesNotPass(t *testing.T) {
	h := newHeld(t, 20*time.Second)
	w := h.waiter(t, nil)
	check := func(ctx context.Context) core.Decision {
		return w.Check(ctx, req("GET", "/app", "Cookie", h.e.cookie(h.id)))
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(waitLimit/3, cancel)
	unavailableFor(t, check(ctx), "gone")
	ctx, stop := context.WithTimeout(context.Background(), waitLimit/3)
	defer stop()
	unavailableFor(t, check(ctx), "refresh")
}

// A logout while a check waits: it does not pass.
func TestALogoutDuringTheWaitDoesNotPass(t *testing.T) {
	for name, at := range map[string]int64{"seen by the next read": getOfThePoll, "after the last read": getOfTheLock} {
		t.Run(name, func(t *testing.T) {
			h := newHeld(t, 20*time.Second)
			store := &gets{ItemServiceClient: h.e.items, at: at}
			store.then = func() {
				if err := h.e.core.Delete(context.Background(), h.id); err != nil {
					t.Error(err)
				}
			}
			// The read of the lock lasts beyond the wait's limit, so no read of the session follows it but the last one.
			if at == getOfTheLock {
				store.delay = waitLimit + 100*time.Millisecond
			}
			d := checkApp(h.waiter(t, store), h.e, h.id, "/app")
			if d.Outcome != core.Deny || d.Status != 401 {
				t.Fatalf("outcome %v status %d reason %q", d.Outcome, d.Status, d.Reason)
			}
		})
	}
}

// A store that fails while a check waits is a 503, also with a token that has not ended.
func TestAStoreThatFailsDuringTheWaitIs503(t *testing.T) {
	for name, at := range map[string]int64{"the read of the lock": getOfTheLock, "the read of the session": getOfThePoll} {
		t.Run(name, func(t *testing.T) {
			h := newHeld(t, 20*time.Second)
			store := &gets{ItemServiceClient: h.e.items, at: at, fail: true}
			unavailableFor(t, checkApp(h.waiter(t, store), h.e, h.id, "/app"), "refresh")
		})
	}
}

// A read that is under way when the wait's limit ends is not a failure of the store: it ends, and the check passes.
func TestAReadThatOutlastsTheWaitIsNotAStoreFailure(t *testing.T) {
	h := newHeld(t, 20*time.Second)
	store := &gets{ItemServiceClient: h.e.items, at: getOfThePoll, delay: waitLimit + 100*time.Millisecond}
	allowed(t, checkApp(h.waiter(t, store), h.e, h.id, "/app"))
	calls(t, h.iss, 1)
}
