package core_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

const iss = "https://issuer.example.test"

func TestEverySignInGetsANewIDAndTheStoreKeyIsNotTheCookie(t *testing.T) {
	e := newEnv(t, "storetest")
	a := e.signIn(t, "alice", "sid-1")
	b := e.signIn(t, "alice", "sid-1")
	if a == b || len(a) != 43 {
		t.Fatalf("ids %q %q", a, b)
	}
	for _, k := range e.mem.Keys() {
		if strings.Contains(k, a) || strings.Contains(k, b) || strings.Contains(k, "alice") || strings.Contains(k, "sid-1") {
			t.Fatalf("a store key holds a cookie id or a name in clear: %s", k)
		}
	}
	// A store key used as a cookie finds nothing.
	for _, k := range e.mem.Keys() {
		if strings.HasPrefix(k, e.core.StorePrefix()+"s/") {
			if _, err := e.core.Load(context.Background(), strings.TrimPrefix(k, e.core.StorePrefix()+"s/")); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("a store key opened a session: %v", err)
			}
		}
	}
}

// A sealed record is bound to its address: copied under another session's key it does not open, so the check fails closed.
func TestARecordCopiedToAnotherKeyDoesNotOpen(t *testing.T) {
	e := newEnv(t, "storetest")
	alice := e.signIn(t, "alice", "sid-a")
	bob := e.signIn(t, "bob", "sid-b")
	aliceItem := e.mem.Item(string(sessionKeyOf(t, e, alice)))
	bobItem := e.mem.Item(string(sessionKeyOf(t, e, bob)))
	if aliceItem == nil || bobItem == nil {
		t.Fatal("items not found")
	}
	bobItem.Value = aliceItem.GetValue()
	e.mem.SetItem(bobItem)
	if _, err := e.core.Load(context.Background(), bob); err == nil || errors.Is(err, core.ErrNotFound) {
		t.Fatalf("a copied record: %v", err)
	}
	if d := e.core.Check(context.Background(), req("GET", "/api/x", "Cookie", e.cookie(bob))); d.Outcome == core.Allow {
		t.Fatalf("a copied record passed: %+v", d)
	}
}

func sessionKeyOf(t *testing.T, e *env, id string) []byte {
	t.Helper()
	m, err := e.seal.Mac(context.Background(), core.PurposeSessionKey, []byte(id))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(e.core.StorePrefix() + "s/" + b64(m))
}

// Back-channel logout (decisions 0010 and 0031): by sid it ends that sid's sessions only; by subject, all the subject's
// sessions. The sessions are found by their index entries, so a session already gone is not counted.
func TestLogoutBySidAndBySubject(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			e := newEnv(t, backend)
			ctx := context.Background()
			a1 := e.signIn(t, "alice", "sid-1")
			a2 := e.signIn(t, "alice", "sid-1")
			a3 := e.signIn(t, "alice", "sid-2")
			b1 := e.signIn(t, "bob", "sid-3")
			alive := func(id string) bool { _, err := e.core.Load(ctx, id); return err == nil }
			n, err := e.core.LogoutBy(ctx, iss, "sid-1", "")
			if err != nil || n != 2 {
				t.Fatalf("by sid: %d, %v", n, err)
			}
			if alive(a1) || alive(a2) || !alive(a3) || !alive(b1) {
				t.Fatal("logout by sid ended the wrong sessions")
			}
			n, err = e.core.LogoutBy(ctx, iss, "", "alice")
			if err != nil || n != 1 {
				t.Fatalf("by subject: %d, %v", n, err)
			}
			if alive(a3) || !alive(b1) {
				t.Fatal("logout by subject ended the wrong sessions")
			}
			if n, err := e.core.LogoutBy(ctx, iss, "sid-unknown", ""); err != nil || n != 0 {
				t.Fatalf("unknown sid: %d, %v", n, err)
			}
			if n, err := e.core.LogoutBy(ctx, "https://other.example.test", "sid-3", ""); err != nil || n != 0 || !alive(b1) {
				t.Fatalf("another issuer's sid: %d, %v", n, err)
			}
		})
	}
}

// A logout by subject may run more than once for one token (an issuer's retry, decision 0053): it reaches only the sessions
// whose sign-in began up to its iat plus LogoutSkew, so running it again ends no session begun later, and its tombstone never
// moves back over a later logout's.
func TestALogoutBySubjectRunAgainEndsNoLaterSession(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			e := newEnv(t, backend)
			ctx := context.Background()
			alive := func(id string) bool { _, err := e.core.Load(ctx, id); return err == nil }
			issued := e.clock.Now()
			a1 := e.signIn(t, "alice", "")
			if n, err := e.core.LogoutUntil(ctx, iss, "", "alice", issued); err != nil || n != 1 || alive(a1) {
				t.Fatalf("the logout: %d, %v", n, err)
			}
			// A session begun after the logout, beyond the skew, survives the same logout run again.
			e.clock.Add(2 * core.LogoutSkew)
			a2 := e.signIn(t, "alice", "")
			if n, err := e.core.LogoutUntil(ctx, iss, "", "alice", issued); err != nil || n != 0 || !alive(a2) {
				t.Fatalf("the logout run again: %d, %v, alive %v", n, err, alive(a2))
			}
			// The token came more than LogoutSkew after its iat, so the session it left alone is counted, not passed silently.
			if got := e.core.Metrics().LogoutsSkippedLate(); got != 1 {
				t.Fatalf("sessions left alone after a late cut: %d", got)
			}
			// The skew: a token that arrives 90 s after its iat ends a session begun 30 s after iat (the issuer's clock may run
			// behind) and leaves one begun 75 s after iat.
			issued = e.clock.Now()
			e.clock.Add(30 * time.Second)
			within := e.signIn(t, "bob", "")
			e.clock.Add(45 * time.Second)
			beyond := e.signIn(t, "bob", "")
			e.clock.Add(15 * time.Second)
			if n, err := e.core.LogoutUntil(ctx, iss, "", "bob", issued); err != nil || n != 1 || alive(within) || !alive(beyond) {
				t.Fatalf("the skew: %d, %v, within %v, beyond %v", n, err, alive(within), alive(beyond))
			}
			// A later logout's tombstone stays when the earlier one runs again: a sign-in that began before the later logout is
			// still refused.
			e.clock.Add(2 * core.LogoutSkew)
			started := e.clock.Now()
			e.clock.Add(time.Millisecond)
			if _, err := e.core.LogoutUntil(ctx, iss, "", "alice", e.clock.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := e.core.LogoutUntil(ctx, iss, "", "alice", issued); err != nil {
				t.Fatal(err)
			}
			if _, err := e.core.Create(ctx, &core.Record{Subject: "alice", Issuer: iss}, started); !errors.Is(err, core.ErrLoggedOut) {
				t.Fatalf("a sign-in that began before the later logout: %v", err)
			}
		})
	}
}

// The race of decision 0010 for a logout by subject (decision 0053): a sign-in that began before the logout's cut and stored
// its session after it, past the tombstone read, is ended by the logout, although the session was created after the cut. The
// logout judges by the sign-in's start, as the sign-in's tombstone check does.
func TestALogoutBySubjectEndsASessionWhoseSignInBeganBeforeItsCut(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			e := newEnv(t, backend)
			ctx := context.Background()
			began := e.clock.Now()
			e.clock.Add(2 * core.LogoutSkew)
			// The session is stored now (created after the cut below), with a sign-in that began before it, and no tombstone yet.
			id, err := e.core.Create(ctx, &core.Record{Subject: "carol", Issuer: iss}, began)
			if err != nil {
				t.Fatal(err)
			}
			// The logout's cut: its iat plus the skew, 30 s after the sign-in began and well before the session was created.
			n, err := e.core.LogoutUntil(ctx, iss, "", "carol", began.Add(30*time.Second-core.LogoutSkew))
			if err != nil || n != 1 {
				t.Fatalf("the logout: %d, %v", n, err)
			}
			if _, err := e.core.Load(ctx, id); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("a session whose sign-in began before the cut survived: %v", err)
			}
		})
	}
}

// Logouts of one subject that run at once leave the latest cut as the tombstone, whatever order their writes land in.
func TestConcurrentLogoutsKeepTheLatestTombstone(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			e := newEnv(t, backend)
			ctx := context.Background()
			base := e.clock.Now().Add(-time.Hour)
			var wg sync.WaitGroup
			errs := make(chan error, 8)
			for i := range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, err := e.core.LogoutUntil(ctx, iss, "", "dave", base.Add(time.Duration(i)*time.Minute)); err != nil {
						errs <- err
					}
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}
			latest := base.Add(7*time.Minute + core.LogoutSkew)
			if _, err := e.core.Create(ctx, &core.Record{Subject: "dave", Issuer: iss}, latest); !errors.Is(err, core.ErrLoggedOut) {
				t.Fatalf("a sign-in that began at the latest cut: %v", err)
			}
			if _, err := e.core.Create(ctx, &core.Record{Subject: "dave", Issuer: iss}, latest.Add(time.Millisecond)); err != nil {
				t.Fatalf("a sign-in that began after the latest cut: %v", err)
			}
		})
	}
}

// The race of decision 0010: a logout that arrives while a sign-in is under way ends the session that sign-in makes.
func TestALogoutDuringTheSignInEndsTheNewSession(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			e := newEnv(t, backend)
			ctx := context.Background()
			started := e.clock.Now()
			e.clock.Add(time.Millisecond)
			if _, err := e.core.LogoutBy(ctx, iss, "sid-1", ""); err != nil {
				t.Fatal(err)
			}
			_, err := e.core.Create(ctx, &core.Record{Subject: "alice", Issuer: iss, SID: "sid-1"}, started)
			if !errors.Is(err, core.ErrLoggedOut) {
				t.Fatalf("by sid: %v", err)
			}
			if _, err := e.core.LogoutBy(ctx, iss, "", "carol"); err != nil {
				t.Fatal(err)
			}
			_, err = e.core.Create(ctx, &core.Record{Subject: "carol", Issuer: iss, SID: "sid-9"}, started)
			if !errors.Is(err, core.ErrLoggedOut) {
				t.Fatalf("by subject: %v", err)
			}
			if e.mem != nil {
				for _, k := range e.mem.Keys() {
					if strings.HasPrefix(k, e.core.StorePrefix()+"s/") {
						t.Fatalf("a refused session was left in the store: %s", k)
					}
				}
			}
			// A sign-in that starts after the logout is not refused, even in the same second.
			e.clock.Add(time.Millisecond)
			if _, err := e.core.Create(ctx, &core.Record{Subject: "alice", Issuer: iss, SID: "sid-1"}, e.clock.Now()); err != nil {
				t.Fatalf("a later sign-in: %v", err)
			}
		})
	}
}

// Parallel sign-ins of one subject are all found by its index entry: no sign-in reads or rewrites a shared item, so none
// loses a race (decision 0031; the pointer items of 0010 retried).
func TestParallelSignInsOfOneSubjectAreAllFound(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			e := newEnv(t, backend)
			ctx := context.Background()
			const n = 12
			ids := make([]string, n)
			errs := make([]error, n)
			var wg sync.WaitGroup
			for i := range n {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ids[i], errs[i] = e.core.Create(ctx, &core.Record{Subject: "alice", Issuer: iss, SID: fmt.Sprintf("sid-%d", i)}, e.clock.Now())
				}()
			}
			wg.Wait()
			for _, err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}
			if got, err := e.core.LogoutBy(ctx, iss, "", "alice"); err != nil || got != n {
				t.Fatalf("logout by subject found %d of %d: %v", got, n, err)
			}
			for _, id := range ids {
				if _, err := e.core.Load(ctx, id); !errors.Is(err, core.ErrNotFound) {
					t.Fatalf("a session survived: %v", err)
				}
			}
		})
	}
}

// Every put of the session item resends its index entries (decision 0031): a put that left one out would delete it, and a
// back-channel logout would then miss the session. The idle refresh is such a put.
func TestTheIdleRefreshKeepsTheIndexEntries(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			e := newEnv(t, backend)
			ctx := context.Background()
			a := e.signIn(t, "alice", "sid-1")
			b := e.signIn(t, "alice", "sid-2")
			e.clock.Add(2 * time.Minute)
			for _, id := range []string{a, b} {
				if d := e.core.Check(ctx, req("GET", "/api/x", "Cookie", e.cookie(id))); d.Outcome != core.Allow {
					t.Fatalf("check: %+v", d)
				}
				if s, err := e.core.Load(ctx, id); err != nil || !s.LastSeen.Equal(e.clock.Now().Truncate(time.Second)) {
					t.Fatalf("not refreshed: %v", err)
				}
			}
			if e.mem != nil {
				for _, id := range []string{a, b} {
					if it := e.mem.Item(string(sessionKeyOf(t, e, id))); len(it.GetIndexes()) != 2 {
						t.Fatalf("index entries after the idle refresh: %v", it.GetIndexes())
					}
				}
			}
			if n, err := e.core.LogoutBy(ctx, iss, "sid-1", ""); err != nil || n != 1 {
				t.Fatalf("by sid after the idle refresh: %d, %v", n, err)
			}
			if n, err := e.core.LogoutBy(ctx, iss, "", "alice"); err != nil || n != 1 {
				t.Fatalf("by subject after the idle refresh: %d, %v", n, err)
			}
		})
	}
}

func TestDeleteEndsTheSession(t *testing.T) {
	e := newEnv(t, "storetest")
	id := e.signIn(t, "alice", "sid-1")
	if err := e.core.Delete(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.core.Load(context.Background(), id); !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
}

// DeleteWithin is for a logout that is tried again apart from its request (decision 0074): Rules.StoreTimeout does not bound it,
// and a session that is gone is no error.
func TestDeleteWithinIsBoundedByItsContextAlone(t *testing.T) {
	e := newEnv(t, "storetest")
	id := e.signIn(t, "alice", "sid-1")
	hurried := e.withStoreTimeout(t, time.Millisecond)
	// A store that does not answer: only the store timeout can end this.
	e.mem.Delay.Store(int64(time.Hour))
	patient, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := hurried.Delete(patient, id); err == nil || patient.Err() != nil {
		t.Fatalf("Delete was not bounded by the store timeout: %v, the caller: %v", err, patient.Err())
	}
	// A store that answers, though later than the store timeout.
	e.mem.Delay.Store(int64(50 * time.Millisecond))
	if err := hurried.DeleteWithin(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	e.mem.Delay.Store(0)
	if _, err := e.core.Load(context.Background(), id); !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
	if err := hurried.DeleteWithin(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

func TestClaimOnce(t *testing.T) {
	e := newEnv(t, "storetest")
	ctx := context.Background()
	until := e.clock.Now().Add(time.Minute)
	first, err := e.core.ClaimOnce(ctx, "jti-1", until)
	if err != nil || !first {
		t.Fatalf("first: %v %v", first, err)
	}
	again, err := e.core.ClaimOnce(ctx, "jti-1", until)
	if err != nil || again {
		t.Fatalf("replay: %v %v", again, err)
	}
	e.clock.Add(2 * time.Minute)
	later, err := e.core.ClaimOnce(ctx, "jti-1", e.clock.Now().Add(time.Minute))
	if err != nil || !later {
		t.Fatalf("after expiry: %v %v", later, err)
	}
}

func TestASignInTransactionIsUsedOnce(t *testing.T) {
	for _, backend := range stores() {
		t.Run(backend, func(t *testing.T) {
			e := newEnv(t, backend)
			ctx := context.Background()
			state := core.NewID()
			tx := &core.SignIn{Verifier: "v", Nonce: "n", ReturnTo: "/app", BindingHash: "h", Started: e.clock.Now()}
			if err := e.core.PutSignIn(ctx, state, tx); err != nil {
				t.Fatal(err)
			}
			got, err := e.core.TakeSignIn(ctx, state)
			if err != nil || got.ReturnTo != "/app" || got.Verifier != "v" || !got.Started.Equal(tx.Started) {
				t.Fatalf("take: %+v %v", got, err)
			}
			if _, err := e.core.TakeSignIn(ctx, state); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("second take: %v", err)
			}
			if _, err := e.core.TakeSignIn(ctx, core.NewID()); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("unknown state: %v", err)
			}
		})
	}
}

// Two callbacks with one state at the same moment: both have read the transaction before either deletes it, and one gets it.
func TestASignInTransactionTakenTwiceAtOnce(t *testing.T) {
	e := newEnv(t, "storetest", func(o *core.Options) { o.Rules.StoreTimeout = time.Minute })
	ctx := context.Background()
	state := core.NewID()
	if err := e.core.PutSignIn(ctx, state, &core.SignIn{Started: e.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	e.mem.HoldWrites.Store(&release)
	before := e.mem.Transacts.Load()
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := e.core.TakeSignIn(ctx, state)
			results <- err
		}()
	}
	for end := time.Now().Add(20 * time.Second); e.mem.Transacts.Load() < before+2; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("waited for the two deletes")
		}
	}
	close(release)
	won := 0
	for range 2 {
		switch err := <-results; {
		case err == nil:
			won++
		case !errors.Is(err, core.ErrNotFound):
			t.Fatal(err)
		}
	}
	if won != 1 {
		t.Fatalf("%d callbacks got the transaction", won)
	}
}

// The idle refresh of a check that read the session before a sign-out, and writes after it, does not make the session again.
func TestAnIdleRefreshAfterASignOutDoesNotBringTheSessionBack(t *testing.T) {
	e := newEnv(t, "storetest", func(o *core.Options) { o.Rules.StoreTimeout = time.Minute })
	ctx := context.Background()
	id := e.signIn(t, "alice", "sid-1")
	key := string(sessionKeyOf(t, e, id))
	e.clock.Add(2 * core.DefaultTouchEvery)
	signedOut := false
	signOut := func() {
		signedOut = true
		if err := e.core.Delete(ctx, id); err != nil {
			t.Error(err)
		}
	}
	e.mem.BeforeTransact.Store(&signOut)
	if d := e.core.Check(ctx, nav("/app", "Cookie", e.cookie(id))); d.Outcome != core.Allow {
		t.Fatalf("the check, which read the session before the sign-out: %+v", d)
	}
	if !signedOut {
		t.Fatal("the check made no write")
	}
	if _, err := e.core.Load(ctx, id); !errors.Is(err, core.ErrNotFound) || e.mem.Item(key) != nil {
		t.Fatalf("the session is back: %v", err)
	}
}

// A logout that read the tombstone before a later logout raised it, and writes after it, leaves the later one in place.
func TestALogoutThatWritesLateDoesNotMoveTheTombstoneBack(t *testing.T) {
	e := newEnv(t, "storetest", func(o *core.Options) { o.Rules.StoreTimeout = time.Minute })
	ctx := context.Background()
	base := e.clock.Now().Add(-time.Hour)
	logout := func(issued time.Time) {
		if _, err := e.core.LogoutUntil(ctx, iss, "", "dave", issued); err != nil {
			t.Error(err)
		}
	}
	logout(base) // so that the two that follow find a tombstone, and write at its version
	later := base.Add(2 * time.Minute)
	raise := func() { logout(later) }
	e.mem.BeforeTransact.Store(&raise)
	logout(base.Add(time.Minute))
	_, err := e.core.Create(ctx, &core.Record{Subject: "dave", Issuer: iss}, later.Add(core.LogoutSkew))
	if !errors.Is(err, core.ErrLoggedOut) {
		t.Fatalf("a sign-in that began at the later cut: %v", err)
	}
}

func TestAnExpiredSignInTransactionIsRefused(t *testing.T) {
	e := newEnv(t, "storetest")
	ctx := context.Background()
	state := core.NewID()
	if err := e.core.PutSignIn(ctx, state, &core.SignIn{Started: e.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(core.SignInLifetime + time.Second)
	if _, err := e.core.TakeSignIn(ctx, state); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
