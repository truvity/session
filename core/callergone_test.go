package core_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
)

// onWrite is a store that calls before ahead of each write of a key that holds part.
type onWrite struct {
	storev1alpha1connect.ItemServiceClient
	part   string
	before func(ctx context.Context) error
}

func (s *onWrite) Transact(ctx context.Context, req *connect.Request[storev1.TransactRequest]) (*connect.Response[storev1.TransactResponse], error) {
	if puts := req.Msg.GetPuts(); s.before != nil && len(puts) == 1 && strings.Contains(string(puts[0].GetKey()), s.part) {
		if err := s.before(ctx); err != nil {
			return nil, err
		}
	}
	return s.ItemServiceClient.Transact(ctx, req)
}

// onGet is a store that calls before ahead of each read, once before is set.
type onGet struct {
	storev1alpha1connect.ItemServiceClient
	before func(ctx context.Context) error
}

func (s *onGet) Get(ctx context.Context, req *connect.Request[storev1.ItemGetRequest]) (*connect.Response[storev1.ItemGetResponse], error) {
	if s.before != nil {
		if err := s.before(ctx); err != nil {
			return nil, err
		}
	}
	return s.ItemServiceClient.Get(ctx, req)
}

// storeLimit is the store timeout of the tests here: far more than any of their calls takes, so that none ends by it on a busy
// machine.
const storeLimit = time.Minute

// tooSlow is the answer of a store that is too slow: the end of the call's time, without the wait for it. The call must have been
// given a time limit, the store timeout at most.
func tooSlow(ctx context.Context, t *testing.T) error {
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > storeLimit {
		t.Errorf("the store call has no time limit of the store's: %v %v", end, ok)
	}
	return connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
}

func counted(t *testing.T, c *core.Core, series string) {
	t.Helper()
	var b bytes.Buffer
	if err := c.Metrics().WritePrometheus(&b, "docs"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), series+"\n") {
		t.Errorf("no line %q in\n%s", series, b.String())
	}
}

// A caller that goes away while the idle time is written is no failure of the store, and the write lands. A store that is too slow is
// one, whether the caller waits or not.
func TestACallerThatGoesAwayIsNoFailedIdleRefresh(t *testing.T) {
	for name, tc := range map[string]struct {
		goes, slow bool
		want       string
	}{
		"the caller goes":                       {true, false, "0"},
		"the store is slow":                     {false, true, "1"},
		"the caller goes and the store is slow": {true, true, "1"},
	} {
		t.Run(name, func(t *testing.T) {
			store := &onWrite{part: "/s/"}
			e := newEnv(t, "storetest", func(o *core.Options) {
				store.ItemServiceClient, o.Items = o.Items, store
				o.Rules.StoreTimeout = storeLimit
			})
			id := e.signIn(t, "alice", "sid-1")
			key := e.mem.Keys()[0]
			version := e.mem.Item(key).GetVersion()
			e.clock.Add(2 * time.Minute)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store.before = func(ctx context.Context) error {
				if tc.goes {
					cancel()
				}
				if tc.slow {
					return tooSlow(ctx, t)
				}
				return nil
			}
			if d := e.core.Check(ctx, req("GET", "/api/x", "Cookie", e.cookie(id))); d.Outcome != core.Allow {
				t.Fatalf("the check: %+v", d)
			}
			counted(t, e.core, `session_idle_refresh_failed_total{site="docs"} `+tc.want)
			if landed := e.mem.Item(key).GetVersion() != version; landed == tc.slow {
				t.Errorf("the write landed: %v", landed)
			}
		})
	}
}

// timedIssuer keeps the time limit of its last exchange, and calls at when an exchange reaches it.
type timedIssuer struct {
	*fakeIssuer
	end time.Time
	at  func()
}

func (i *timedIssuer) Exchange(ctx context.Context, subject, audience string) (core.Token, error) {
	i.end, _ = ctx.Deadline()
	if i.at != nil {
		i.at()
	}
	return i.fakeIssuer.Exchange(ctx, subject, audience)
}

// The write of an exchanged token and the write of the idle time do not end with the caller, but they do not get more time than there
// was: the token must be written before the lock of the exchange ends, and nothing outlives the time limit of the proxy.
func TestWhatOutlivesTheCallerKeepsItsTimeLimit(t *testing.T) {
	iss := &timedIssuer{fakeIssuer: &fakeIssuer{expiresIn: 5 * time.Minute}}
	cached, idle := &onWrite{part: "/e/"}, &onWrite{part: "/s/"}
	e := newEnv(t, "storetest", func(o *core.Options) {
		withExchange(iss.fakeIssuer, &fakeSigner{})(o)
		o.Issuers["https://issuer.example.test"] = iss
		cached.ItemServiceClient = o.Items
		idle.ItemServiceClient, o.Items = cached, idle
		o.Rules.StoreTimeout, o.Rules.ExchangeTimeout = time.Hour, time.Minute
	})
	id := e.signInWith(t, time.Time{}, "")
	e.clock.Add(2 * time.Minute)
	limits := map[string]time.Time{}
	of := func(what string) func(context.Context) error {
		return func(ctx context.Context) error {
			limits[what], _ = ctx.Deadline()
			return nil
		}
	}
	cached.before, idle.before = of("the cached token"), of("the idle time")
	proxy, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	bearer(t, e.core.Check(proxy, req("GET", "/api/billing/x", "Cookie", e.cookie(id))))
	if got := limits["the cached token"]; got.IsZero() || got.After(iss.end) {
		t.Errorf("the cached token may be written until %v, the exchange ends at %v", got, iss.end)
	}
	if end, _ := proxy.Deadline(); limits["the idle time"].IsZero() || limits["the idle time"].After(end) {
		t.Errorf("the idle time may be written until %v, the request ends at %v", limits["the idle time"], end)
	}
}

// A caller that goes away while the check waits is counted as that, whatever the check waited for, so that nobody can report an outage
// by hanging up. A call that took longer than a time limit is a fault of what was called.
func TestACheckWhoseCallerWentAwayIsCountedApart(t *testing.T) {
	const unavailable = "session_checks_total{site=docs,outcome=unavailable,reason="
	for name, tc := range map[string]struct {
		path   string
		store  bool // the store is what does not answer, else the issuer
		leaves bool
		want   []string
	}{
		"the store, the caller goes":     {"/app", true, true, []string{unavailable + "gone}"}},
		"the store, the time is over":    {"/app", true, false, []string{unavailable + "store}"}},
		"the exchange, the caller goes":  {"/api/billing/x", false, true, []string{unavailable + "gone}", "session_exchanges_total{site=docs,outcome=gone}"}},
		"the exchange, the time is over": {"/api/billing/x", false, false, []string{unavailable + "exchange}", "session_exchanges_total{site=docs,outcome=error}"}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			iss := &timedIssuer{fakeIssuer: &fakeIssuer{expiresIn: 5 * time.Minute, delay: time.Hour}}
			if tc.leaves {
				iss.at = cancel
			}
			store := &onGet{}
			e := newEnv(t, "storetest", func(o *core.Options) {
				withExchange(iss.fakeIssuer, &fakeSigner{})(o)
				o.Issuers["https://issuer.example.test"] = iss
				store.ItemServiceClient, o.Items = o.Items, store
				// Only the exchange whose time is over ends by a time limit of the check.
				o.Rules.StoreTimeout, o.Rules.ExchangeTimeout = storeLimit, time.Minute
				if !tc.store && !tc.leaves {
					o.Rules.ExchangeTimeout = 2 * time.Second
				}
			})
			id := e.signInWith(t, time.Time{}, "")
			if tc.store {
				// The caller goes when the store has its read, not after a time.
				store.before = func(ctx context.Context) error {
					if !tc.leaves {
						return tooSlow(ctx, t)
					}
					cancel()
					<-ctx.Done()
					if !errors.Is(ctx.Err(), context.Canceled) {
						t.Errorf("the read did not end with the caller: %v", ctx.Err())
					}
					return connect.NewError(connect.CodeCanceled, ctx.Err())
				}
			}
			if d := e.core.Check(ctx, req("GET", tc.path, "Cookie", e.cookie(id))); d.Outcome != core.Unavailable {
				t.Fatalf("the check: %+v", d)
			}
			got := series(e.core.Metrics())
			for _, s := range tc.want {
				if got[s] != 1 {
					t.Errorf("%s is %d, want 1", s, got[s])
				}
			}
			for s, n := range got {
				if strings.HasPrefix(s, unavailable) && n != 0 && s != tc.want[0] {
					t.Errorf("%s is %d too", s, n)
				}
			}
		})
	}
}

// The same for the write of an exchanged token: the next check finds it.
func TestACallerThatGoesAwayIsNoFailedCacheWrite(t *testing.T) {
	for name, tc := range map[string]struct {
		slow      bool
		want      string
		exchanges int64
	}{
		"the caller goes":   {false, "0", 1},
		"the store is slow": {true, "1", 2},
	} {
		t.Run(name, func(t *testing.T) {
			iss := &fakeIssuer{expiresIn: 5 * time.Minute}
			store := &onWrite{part: "/e/"}
			e := newEnv(t, "storetest", func(o *core.Options) {
				withExchange(iss, &fakeSigner{})(o)
				store.ItemServiceClient, o.Items = o.Items, store
				o.Rules.StoreTimeout = storeLimit
			})
			id := e.signInWith(t, time.Time{}, "")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store.before = func(ctx context.Context) error {
				if tc.slow {
					return tooSlow(ctx, t)
				}
				cancel()
				return nil
			}
			bearer(t, e.core.Check(ctx, req("GET", "/api/billing/x", "Cookie", e.cookie(id))))
			store.before = nil
			counted(t, e.core, `session_exchange_cache_write_failed_total{site="docs"} `+tc.want)
			bearer(t, e.core.Check(t.Context(), req("GET", "/api/billing/x", "Cookie", e.cookie(id))))
			if n := iss.exchanges.Load(); n != tc.exchanges {
				t.Errorf("%d exchanges, want %d", n, tc.exchanges)
			}
		})
	}
}
