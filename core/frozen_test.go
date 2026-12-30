package core_test

import (
	"context"
	"testing"
	"time"

	"github.com/truvity/session/internal/freezetest"
)

// Decision 0075: a signed identity header is reused for half its life by the wall clock, also in a process that stood still, whose
// monotonic clock did not count that time.
func TestAnIdentityHeaderIsNotReusedAfterAFreeze(t *testing.T) {
	sig := &fakeSigner{}
	e := newEnv(t, "storetest", withExchange(&fakeIssuer{}, sig))
	// A clock with a monotonic reading, as time.Now has one.
	start := time.Now()
	e.clock.t = start
	cookie := e.cookie(e.signInWith(t, time.Time{}, ""))
	check := func() {
		t.Helper()
		identity(t, e.core.Check(context.Background(), req("GET", "/hr/x", "Cookie", cookie)))
	}
	check()
	check()
	if n := sig.signs.Load(); n != 1 {
		t.Fatalf("signed %d times", n)
	}
	e.clock.t = freezetest.Frozen(start, 45*time.Second)
	check()
	if n := sig.signs.Load(); n != 2 {
		t.Fatalf("signed %d times: the header of before the freeze was served", n)
	}
	// A clock that stepped back to before the header was made: it is not reused.
	e.clock.t = start.Add(10 * time.Second)
	check()
	if n := sig.signs.Load(); n != 3 {
		t.Fatalf("signed %d times: a header made ahead of the clock was served", n)
	}
}
