package core_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// The store sites under a write whose outcome is unknown: atoom's store from 0.21.0 answers unavailable (reason engine) for
// a write that may or may not have been applied. Each site fails closed, and what it leaves behind is harmless. The write of
// refreshed tokens, which reads again and retries, is TestARefreshedTokenWriteWithAnUnknownOutcomeKeepsTheRotatedRefreshToken.

var outcomes = map[string]bool{"not applied": false, "applied": true}

// The exchange lock: the check is a 503, never an allow without the token. A lock that landed ends after the exchange
// timeout, and the next check then exchanges.
func TestAnExchangeLockWithAnUnknownOutcomeIs503(t *testing.T) {
	for name, applied := range outcomes {
		t.Run(name, func(t *testing.T) {
			iss := &fakeIssuer{}
			e := newEnv(t, "storetest", func(o *core.Options) {
				withExchange(iss, &fakeSigner{})(o)
				o.Rules.ExchangeTimeout = time.Minute // the life of the lock, on the test's clock
			})
			id := e.signInWith(t, time.Time{}, "")
			keys := e.mem.Keys()
			if len(keys) != 1 {
				t.Fatalf("keys after the sign-in: %d", len(keys))
			}
			session := keys[0]
			// The first write under the session item is the lock; the cache entry is written after the exchange.
			e.mem.FailTransactOnce(func(k []byte) bool { return strings.HasPrefix(string(k), session+"/") }, applied)
			ctx := context.Background()
			if d := e.core.Check(ctx, req("GET", "/api/billing/x", "Cookie", e.cookie(id))); d.Outcome != core.Unavailable || d.Status != 503 {
				t.Fatalf("the lock's unknown outcome: %+v", d)
			}
			if applied {
				e.clock.Add(time.Minute + time.Second) // the lock that landed has ended
			}
			if tok := bearer(t, e.core.Check(ctx, req("GET", "/api/billing/x", "Cookie", e.cookie(id)))); !strings.HasPrefix(tok, "tok-billing-") {
				t.Fatalf("the next check: %q", tok)
			}
		})
	}
}

// The take of a sign-in transaction: an error, never a transaction handed out twice. One that was not taken can be taken
// again; one whose delete landed is gone, and the person starts the sign-in again.
func TestATakeOfASignInWithAnUnknownOutcomeIsAnError(t *testing.T) {
	for name, applied := range outcomes {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, "storetest")
			ctx := context.Background()
			state := core.NewID()
			if err := e.core.PutSignIn(ctx, state, &core.SignIn{Verifier: "v", ReturnTo: "/app", Started: e.clock.Now()}); err != nil {
				t.Fatal(err)
			}
			e.mem.FailTransactOnce(func(k []byte) bool { return strings.Contains(string(k), "/x/") }, applied)
			if _, err := e.core.TakeSignIn(ctx, state); err == nil || errors.Is(err, core.ErrNotFound) {
				t.Fatalf("the take: %v", err)
			}
			got, err := e.core.TakeSignIn(ctx, state)
			switch {
			case applied && !errors.Is(err, core.ErrNotFound):
				t.Fatalf("a take after the delete landed: %+v %v", got, err)
			case !applied && (err != nil || got.ReturnTo != "/app"):
				t.Fatalf("a take after the delete did not land: %+v %v", got, err)
			}
		})
	}
}

// The idle refresh is best effort: a write with an unknown outcome is counted, and the check is still answered.
func TestAnIdleRefreshWithAnUnknownOutcomeIsCounted(t *testing.T) {
	for name, applied := range outcomes {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, "storetest")
			id := e.signIn(t, "alice", "sid-1")
			session := []byte(e.mem.Keys()[0])
			e.clock.Add(2 * time.Minute)
			e.mem.FailTransactOnce(func(k []byte) bool { return bytes.Equal(k, session) }, applied)
			if d := e.core.Check(context.Background(), req("GET", "/api/x", "Cookie", e.cookie(id))); d.Outcome != core.Allow {
				t.Fatalf("the check: %+v", d)
			}
			var b bytes.Buffer
			if err := e.core.Metrics().WritePrometheus(&b, "docs"); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(b.String(), `session_idle_refresh_failed_total{site="docs"} 1`) {
				t.Fatalf("not counted:\n%s", b.String())
			}
		})
	}
}

// The first write of a session: an error, so the sign-in fails and the person signs in again. A session whose write landed
// is never handed out and ends at its expiry.
func TestASessionCreateWithAnUnknownOutcomeIsAnError(t *testing.T) {
	for name, applied := range outcomes {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, "storetest")
			e.mem.FailTransactOnce(func(k []byte) bool { return strings.Contains(string(k), "/s/") }, applied)
			id, err := e.core.Create(context.Background(), &core.Record{Subject: "alice", Issuer: iss}, e.clock.Now())
			if err == nil || id != "" {
				t.Fatalf("the create: %q, %v", id, err)
			}
		})
	}
}
