package core_test

import (
	"context"
	"encoding/binary"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
)

// slow is a store whose every read and write takes a time, and which notes when each call began and ended.
type slow struct {
	storev1alpha1connect.ItemServiceClient
	read, write time.Duration

	mu    sync.Mutex
	calls []slowCall
}

type slowCall struct {
	write      bool
	began, end time.Time
	cut        bool // its caller gave up before the store answered
}

func (s *slow) take(ctx context.Context, write bool, d time.Duration) (func(), error) {
	began := time.Now()
	note := func(cut bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.calls = append(s.calls, slowCall{write, began, time.Now(), cut})
	}
	select {
	case <-time.After(d):
		return func() { note(false) }, nil
	case <-ctx.Done():
		note(true)
		return nil, connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
	}
}

func (s *slow) Get(ctx context.Context, r *connect.Request[storev1.ItemGetRequest]) (*connect.Response[storev1.ItemGetResponse], error) {
	done, err := s.take(ctx, false, s.read)
	if err != nil {
		return nil, err
	}
	defer done()
	return s.ItemServiceClient.Get(ctx, r)
}

func (s *slow) Transact(ctx context.Context, r *connect.Request[storev1.TransactRequest]) (*connect.Response[storev1.TransactResponse], error) {
	done, err := s.take(ctx, true, s.write)
	if err != nil {
		return nil, err
	}
	defer done()
	return s.ItemServiceClient.Transact(ctx, r)
}

// With a slow store the wait and what follows it stay within the exchange timeout, one second for a write of the lock that
// began late enough, and one store timeout for the read of the session that follows. The limit of the wait ends a read under
// way; no write begins in the last half second of the wait (decision 0083).
func TestAWaitWithASlowStoreIsBounded(t *testing.T) {
	const limit, tolerance = 2 * time.Second, 150 * time.Millisecond
	const margin, overrun = 500 * time.Millisecond, time.Second
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	for name, d := range map[string][2]time.Duration{
		"300": {ms(300), ms(300)}, "600": {ms(600), ms(600)}, "900": {ms(900), ms(900)}, "1400": {ms(1400), ms(1400)},
		"writes only": {0, ms(1400)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHeld(t, 20*time.Second)
			store := &slow{ItemServiceClient: h.e.items, read: d[0], write: d[1]}
			w := h.waiterFor(t, store, limit)
			storeTimeout := w.Rules().StoreTimeout
			allowed(t, checkApp(w, h.e, h.id, "/app"))
			returned := time.Now()
			calls(t, h.iss, 1)
			store.mu.Lock()
			defer store.mu.Unlock()
			// The first call is the read of the session that every check makes; the wait begins with the write of the lock.
			wait := store.calls[1:]
			began := wait[0].began
			if took := returned.Sub(began); took > limit+overrun+storeTimeout+tolerance {
				t.Errorf("the wait and what follows took %v", took)
			}
			var after []slowCall
			for _, c := range wait {
				from, to := c.began.Sub(began), c.end.Sub(began)
				switch {
				case !c.write && c.cut && from < limit && to <= limit+tolerance:
					// A read of the wait that began just before the limit, which ended it.
				case from >= limit-tolerance/3:
					after = append(after, c)
				case c.write && from > limit-margin+tolerance/3:
					t.Errorf("a write of the wait began %v after its begin", from)
				case c.write && to > limit+overrun+tolerance, !c.write && to > limit+tolerance:
					t.Errorf("a call of the wait, a write %v, ended %v after its begin", c.write, to)
				}
			}
			if len(after) != 1 || after[0].write {
				t.Errorf("%d calls after the wait: %v", len(after), after)
			}
		})
	}
}

// halfway is a store in which every call takes a time, and a write takes effect halfway through it whatever its caller does:
// a caller that gives up in the second half does not learn of what was written.
type halfway struct {
	storev1alpha1connect.ItemServiceClient
	read, write time.Duration
}

func wait(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
	}
}

func (h *halfway) Get(ctx context.Context, r *connect.Request[storev1.ItemGetRequest]) (*connect.Response[storev1.ItemGetResponse], error) {
	if err := wait(ctx, h.read); err != nil {
		return nil, err
	}
	return h.ItemServiceClient.Get(ctx, r)
}

func (h *halfway) Transact(ctx context.Context, r *connect.Request[storev1.TransactRequest]) (*connect.Response[storev1.TransactResponse], error) {
	time.Sleep(h.write / 2)
	res, err := h.ItemServiceClient.Transact(context.WithoutCancel(ctx), r)
	if late := wait(ctx, h.write/2); late != nil {
		return nil, late
	}
	return res, err
}

// release ends the holder's lock, as its check does when it is done.
func (h held) release(t *testing.T) {
	t.Helper()
	_, err := h.e.items.Transact(context.Background(), connect.NewRequest(&storev1.TransactRequest{
		Deletes: []*storev1.Delete{{Key: []byte(refreshLock(t, h.e))}}}))
	if err != nil {
		t.Error(err)
	}
}

// waiterWithAnIssuer is a waiter whose own issuer answers, so that it can refresh when it gets the lock.
func (h held) waiterWithAnIssuer(t *testing.T, items storev1alpha1connect.ItemServiceClient, limit time.Duration) (*core.Core, *fakeIssuer) {
	t.Helper()
	rules := h.e.core.Rules()
	rules.ExchangeTimeout = limit
	iss := &fakeIssuer{}
	c, err := core.New(core.Options{Rules: rules, Items: items, Seal: h.e.seal, Audit: h.e.audit, Now: h.e.clock.Now,
		Issuers: map[string]core.Issuer{"https://issuer.example.test": iss}, Identity: &fakeSigner{}})
	if err != nil {
		t.Fatal(err)
	}
	return c, iss
}

// noLockIsLeft fails when the session's refresh lock is there: after the holder's was released and the waiter has returned,
// any lock is one that nobody holds.
func noLockIsLeft(t *testing.T, e *env) {
	t.Helper()
	if slices.ContainsFunc(e.mem.Keys(), func(k string) bool { return strings.HasSuffix(k, "/r") }) {
		t.Error("a lock is left behind that nobody holds")
	}
}

// Whenever the holder releases the lock during another check's wait, that check leaves no lock behind, also in a store whose
// writes arrive although their caller has stopped waiting (decision 0083).
func TestNoLockIsLeftWhenTheHolderReleasesDuringAWait(t *testing.T) {
	const limit, latency = 2 * time.Second, 300 * time.Millisecond
	for i := range 20 {
		after := time.Duration(i) * limit / 20
		t.Run(after.String(), func(t *testing.T) {
			t.Parallel()
			h := newHeld(t, 20*time.Second)
			w, _ := h.waiterWithAnIssuer(t, &halfway{ItemServiceClient: h.e.items, read: latency, write: latency}, limit)
			released := make(chan struct{})
			go func() {
				defer close(released)
				// The first read is the session's, before the wait.
				time.Sleep(latency + after)
				h.release(t)
			}()
			allowed(t, checkApp(w, h.e, h.id, "/app"))
			<-released
			noLockIsLeft(t, h.e)
		})
	}
}

// A lock that a check learns of only after the limit of its wait is released, and the check does not refresh.
func TestALockLearntOfAfterTheWaitIsReleased(t *testing.T) {
	const limit, write = 2 * time.Second, 1400 * time.Millisecond
	h := newHeld(t, 20*time.Second)
	w, iss := h.waiterWithAnIssuer(t, &halfway{ItemServiceClient: h.e.items, write: write}, limit)
	released := make(chan struct{})
	go func() {
		defer close(released)
		// After the first write has arrived, which found the lock held, and before the second begins.
		time.Sleep(time.Second)
		h.release(t)
	}()
	allowed(t, checkApp(w, h.e, h.id, "/app"))
	<-released
	calls(t, iss, 0)
	noLockIsLeft(t, h.e)
}

// A check that has waited takes no ended mark over in the last half second of its wait.
func TestAnEndedMarkIsNotTakenOverLateInAWait(t *testing.T) {
	const limit = 2 * time.Second
	h := newHeld(t, 20*time.Second)
	w, iss := h.waiterWithAnIssuer(t, h.e.items, limit)
	// A mark, of the format of one, that ended a second ago by the core's clock.
	mark := make([]byte, 9)
	mark[0] = 2
	binary.BigEndian.PutUint64(mark[1:], uint64(h.e.clock.Now().Add(-time.Second).UnixMilli()))
	key := refreshLock(t, h.e)
	written := make(chan struct{})
	go func() {
		defer close(written)
		time.Sleep(limit - 250*time.Millisecond)
		put(t, h.e.items, key, mark, h.e.clock.Now().Add(time.Hour))
	}()
	allowed(t, checkApp(w, h.e, h.id, "/app"))
	<-written
	calls(t, iss, 0)
	if v := h.e.mem.Item(key).GetValue(); !slices.Equal(v, mark) {
		t.Fatalf("the mark was taken over: %v", v)
	}
}

// Several replicas, each a few milliseconds behind the one before, all keep the longest pause: one refresh call in it.
func TestReplicasSlightlyBehindKeepTheLongestPause(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(30 * time.Second)}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	allowed(t, checkApp(e.core, e, id, "/app"))
	for i := range 5 {
		behind := time.Duration(i+1) * 5 * time.Millisecond
		replica, err := core.New(core.Options{Rules: e.core.Rules(), Items: e.items, Seal: e.seal, Audit: e.audit,
			Now:     func() time.Time { return e.clock.Now().Add(-behind) },
			Issuers: map[string]core.Issuer{"https://issuer.example.test": iss}, Identity: &fakeSigner{}})
		if err != nil {
			t.Fatal(err)
		}
		allowed(t, checkApp(replica, e, id, "/app"))
	}
	calls(t, iss, 1)
}

// A read of the session that fails after a temporary failure is a 503: the token has not ended, and nothing says that the
// session still exists.
func TestAStoreThatFailsAfterATemporaryFailureIs503(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(time.Second)}
	store := &gets{fail: true}
	e := newEnv(t, "storetest", everyRoute(iss), func(o *core.Options) {
		store.ItemServiceClient = o.Items
		o.Items = store
	})
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	// The session, the session again under the lock, and then the read after the failure.
	store.at = store.n.Load() + 3
	unavailableFor(t, checkApp(e.core, e, id, "/app"), "refresh")
	calls(t, iss, 1)
}

// refreshLock is the key of the session's refresh lock.
func refreshLock(t *testing.T, e *env) string {
	t.Helper()
	keys := e.mem.Keys()
	i := slices.IndexFunc(keys, func(k string) bool { return strings.HasSuffix(k, "/r") })
	if i < 0 {
		t.Fatalf("no refresh lock: %v", keys)
	}
	return keys[i]
}

// put writes an item with no condition, as another check would take a lock.
func put(t *testing.T, items storev1alpha1connect.ItemServiceClient, key string, value []byte, ends time.Time) {
	t.Helper()
	_, err := items.Transact(context.Background(), connect.NewRequest(&storev1.TransactRequest{
		Puts: []*storev1.Put{{Key: []byte(key), Value: value, ExpiresAt: timestamppb.New(ends)}}}))
	if err != nil {
		t.Error(err)
	}
}

// After a temporary failure a check goes on with the session as the store holds it then, not with what it read before: here
// another replica has refreshed while the call failed, and the exchange takes the new token.
func TestTheSessionReadAfterAFailureIsTheOneUsed(t *testing.T) {
	failing := &fakeIssuer{failRef: tooMany(time.Second), expiresIn: 5 * time.Minute}
	e := newEnv(t, "storetest", withExchange(failing, &fakeSigner{}))
	rules := e.core.Rules()
	rules.RefreshEveryRoute = true
	other, err := core.New(core.Options{Rules: rules, Items: e.items, Seal: e.seal, Audit: e.audit, Now: e.clock.Now,
		Issuers: map[string]core.Issuer{"https://issuer.example.test": &fakeIssuer{}}, Identity: &fakeSigner{}})
	if err != nil {
		t.Fatal(err)
	}
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	failing.onRefresh = func() {
		// The lock of the failing check has ended, and the other replica takes it and refreshes.
		_, err := e.items.Transact(context.Background(), connect.NewRequest(&storev1.TransactRequest{
			Deletes: []*storev1.Delete{{Key: []byte(refreshLock(t, e))}}}))
		if err != nil {
			t.Error(err)
		}
		allowed(t, checkApp(other, e, id, "/app"))
	}
	bearer(t, checkApp(e.core, e, id, "/api/billing/x"))
	if got := failing.subjectList(); !slices.Equal(got, []string{"fresh-access"}) {
		t.Fatalf("exchanged %v", got)
	}
}

// The mark takes the place of the lock that the check holds, and of no other: a lock that another check has taken since stays.
func TestAMarkIsNotWrittenOverAnotherLock(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(5 * time.Second)}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	var key string
	iss.onRefresh = func() {
		key = refreshLock(t, e)
		put(t, e.items, key, []byte{1}, e.clock.Now().Add(time.Minute))
	}
	allowed(t, checkApp(e.core, e, id, "/app"))
	if v := e.mem.Item(key).GetValue(); !slices.Equal(v, []byte{1}) {
		t.Fatalf("the lock of the other check is %v", v)
	}
}

// beaten is a store in which another check takes the lock just before this one takes an ended mark over.
type beaten struct {
	storev1alpha1connect.ItemServiceClient
	once  sync.Once
	first func(key string)
}

func (b *beaten) Transact(ctx context.Context, r *connect.Request[storev1.TransactRequest]) (*connect.Response[storev1.TransactResponse], error) {
	absent := len(r.Msg.GetConditions()) == 1 && r.Msg.GetConditions()[0].GetAbsent()
	for _, p := range r.Msg.GetPuts() {
		if strings.HasSuffix(string(p.GetKey()), "/r") && len(p.GetValue()) == 1 && !absent && b.first != nil {
			b.once.Do(func() { b.first(string(p.GetKey())) })
		}
	}
	return b.ItemServiceClient.Transact(ctx, r)
}

// Two checks that see one ended mark do not both take it over.
func TestAnEndedMarkIsTakenOverOnce(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(time.Second)}
	store := &beaten{}
	e := newEnv(t, "storetest", everyRoute(iss), func(o *core.Options) {
		store.ItemServiceClient = o.Items
		o.Items = store
		o.Rules.ExchangeTimeout = waitLimit
	})
	id := e.signInWith(t, e.clock.Now().Add(25*time.Second), "refresh-token")
	allowed(t, checkApp(e.core, e, id, "/app"))
	// The mark has ended for the core, and the store, on the same clock, no longer holds it: it is written again as ended.
	until := e.clock.Now().Add(time.Second)
	value := e.mem.Item(refreshLock(t, e)).GetValue()
	put(t, store.ItemServiceClient, refreshLock(t, e), value, until.Add(time.Hour))
	e.clock.Add(time.Second)
	taken := false
	store.first = func(key string) {
		taken = true
		put(t, store.ItemServiceClient, key, []byte{1}, e.clock.Now().Add(time.Minute))
	}
	allowed(t, checkApp(e.core, e, id, "/app"))
	if !taken {
		t.Fatal("no take over: the test proves nothing")
	}
	calls(t, iss, 1)
}

// The store holds the mark for the pause and no longer.
func TestTheMarkEndsWithThePause(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(5 * time.Second)}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	allowed(t, checkApp(e.core, e, id, "/app"))
	want := e.clock.Now().Add(5 * time.Second)
	if got := e.mem.Item(refreshLock(t, e)).GetExpiresAt().AsTime(); got.Sub(want).Abs() > time.Millisecond {
		t.Fatalf("the item of the mark ends at %v, want %v", got, want)
	}
}

// A mark written by a replica whose clock is ahead ends later than any pause from now: it counts as ended.
func TestAMarkFromAFastClockDoesNotHoldTheOthers(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(5 * time.Second)}
	e := newEnv(t, "storetest", everyRoute(iss))
	fast, err := core.New(core.Options{Rules: e.core.Rules(), Items: e.items, Seal: e.seal, Audit: e.audit,
		Now:     func() time.Time { return e.clock.Now().Add(time.Minute) },
		Issuers: map[string]core.Issuer{"https://issuer.example.test": iss}, Identity: &fakeSigner{}})
	if err != nil {
		t.Fatal(err)
	}
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	checkApp(fast, e, id, "/app")
	calls(t, iss, 1)
	allowed(t, checkApp(e.core, e, id, "/app"))
	calls(t, iss, 2)
}

// A check that has passed on the old token does not try the refresh again for the exchange that follows, even when no mark
// holds it back.
func TestACheckRefreshesOnceAlsoAfterAFailure(t *testing.T) {
	iss := &fakeIssuer{failRef: tooMany(5 * time.Second), expiresIn: 5 * time.Minute}
	store := &noMarks{}
	e := newEnv(t, "storetest", everyRoute(iss), func(o *core.Options) {
		store.ItemServiceClient = o.Items
		o.Items = store
	})
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	bearer(t, checkApp(e.core, e, id, "/api/billing/x"))
	calls(t, iss, 1)
}

// A sign-in token that has ended is not exchanged, also when a refresh that succeeded gave one that has.
func TestAnEndedTokenIsNotExchanged(t *testing.T) {
	iss := &fakeIssuer{refLife: time.Millisecond, expiresIn: 5 * time.Minute}
	e := newEnv(t, "storetest", withExchange(iss, &fakeSigner{}))
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	unavailableFor(t, checkApp(e.core, e, id, "/api/billing/x"), "exchange")
	calls(t, iss, 1)
	if n := iss.exchanges.Load(); n != 0 {
		t.Fatalf("%d exchanges", n)
	}
}

// The end of a refreshed access token is counted from before the call: never later than the real one.
func TestTheEndOfARefreshedTokenIsCountedFromBeforeTheCall(t *testing.T) {
	iss := &fakeIssuer{}
	e := newEnv(t, "storetest", everyRoute(iss))
	id := e.signInWith(t, e.clock.Now().Add(20*time.Second), "refresh-token")
	want := e.clock.Now().Add(5 * time.Minute).Unix()
	iss.onRefresh = func() { e.clock.Add(10 * time.Second) }
	allowed(t, checkApp(e.core, e, id, "/app"))
	s, err := e.core.Load(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if s.AccessExpiry != want {
		t.Fatalf("the token ends at %d, want %d", s.AccessExpiry, want)
	}
}
