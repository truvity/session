// Package storetest is atoom's memory driver (store/memory) with what a test of session needs around it: faults, call counts, a
// look at the items and a clock of the test's own. It is served as the generated ConnectRPC handler and reached through the
// generated client on the in-memory transport, as a real driver is. The item contract (versions, conditions, queries, what a
// request may be) is the driver's; nothing of it is repeated here. It is for tests only.
//
// The driver expires items by the wall clock and takes no other. So an expiry is kept in the driver far beyond the wall clock, and
// an item is removed here, before each call, when the test's clock has reached the expiry that its writer named.
package storetest

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/call"
	"atoom.id/common/refusal"
	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"atoom.id/store/memory"

	"github.com/truvity/session/internal/atoomx"
)

// Store is the double.
type Store struct {
	// The calls session does not make stay unimplemented, so that none of the driver's goes around the faults.
	storev1alpha1connect.UnimplementedItemServiceHandler

	mu    sync.Mutex // one call of the driver at a time, so that no write comes between an expiry and its removal
	items *memory.Store
	now   func() time.Time

	// Gets counts the Get calls, LinearGets those with linearizable set; Transacts counts the Transact calls.
	Gets, LinearGets, Transacts atomic.Int64
	// Down, when set, makes every call fail with unavailable, reason engine.
	Down atomic.Bool
	// Delay, when set, holds every call this long, or until the caller's deadline.
	Delay atomic.Int64
	// WritesDown, when set, makes every Transact fail with unavailable, reason engine; reads go on.
	WritesDown atomic.Bool
	// HoldWrites, when set, holds every Transact until the channel is closed, or until the caller's deadline.
	HoldWrites atomic.Pointer[chan struct{}]
	// BeforeGet, when set, is called by the next Get, once, before it reads.
	BeforeGet atomic.Pointer[func()]
	// BeforeTransact, when set, is called by the next Transact, once, before it writes.
	BeforeTransact atomic.Pointer[func()]

	fail *failure // FailTransactOnce's pending failure, under mu
}

// failure is a Transact to fail once with unavailable, reason engine: the first that puts or deletes a key match accepts.
type failure struct {
	match   func(key []byte) bool
	applied bool
}

// FailTransactOnce makes the next Transact that puts or deletes a key match accepts fail with unavailable, reason engine, as atoom's
// DynamoDB store reports a write whose outcome is unknown. applied says whether the transaction takes effect first (the
// write landed) or not at all. Later calls are not affected.
func (s *Store) FailTransactOnce(match func(key []byte) bool, applied bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = &failure{match: match, applied: applied}
}

// takeFailure returns and clears the pending failure if req puts or deletes a key it matches.
func (s *Store) takeFailure(req *storev1.TransactRequest) *failure {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail == nil {
		return nil
	}
	var keys [][]byte
	for _, p := range req.GetPuts() {
		keys = append(keys, p.GetKey())
	}
	for _, d := range req.GetDeletes() {
		keys = append(keys, d.GetKey())
	}
	for _, k := range keys {
		if s.fail.match(k) {
			f := s.fail
			s.fail = nil
			return f
		}
	}
	return nil
}

// New returns an empty store. now may be nil.
func New(now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	items, err := memory.New(memory.Options{AllowRestore: true}) // SetItem restores
	must(err)
	return &Store{items: items, now: now}
}

// Client mounts the double on the in-memory transport and returns the generated client and a stop function.
func (s *Store) Client() (storev1alpha1connect.ItemServiceClient, func()) {
	path, h := storev1alpha1connect.NewItemServiceHandler(s)
	hc, stop := atoomx.Mount(path, h)
	return storev1alpha1connect.NewItemServiceClient(hc, "http://store", call.ClientOptions()...), stop
}

// beyond is added to the expiry of an item in the driver, which by its own clock then never reaches it.
const beyond = 200 * 365 * 24 * time.Hour

func shift(t *timestamppb.Timestamp, by time.Duration) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(t.AsTime().Add(by))
}

// restored gives items that came from the driver the expiry their writer named.
func restored(items ...*storev1.DriverItem) {
	for _, it := range items {
		it.ExpiresAt = shift(it.GetExpiresAt(), -beyond)
	}
}

// live removes the items whose expiry the test's clock has reached and returns the others, in key order. The caller holds mu.
func (s *Store) live() []*storev1.DriverItem {
	var out []*storev1.DriverItem
	var expired []*storev1.Delete
	for token := []byte(nil); ; {
		res, err := s.items.Query(context.Background(), connect.NewRequest(&storev1.QueryRequest{PageToken: token, PageSize: 500}))
		must(err)
		restored(res.Msg.GetItems()...)
		for _, it := range res.Msg.GetItems() {
			if it.GetExpiresAt() == nil || s.now().Before(it.GetExpiresAt().AsTime()) {
				out = append(out, it)
			} else {
				expired = append(expired, &storev1.Delete{Key: it.GetKey()})
			}
		}
		if token = res.Msg.GetNextPageToken(); len(token) == 0 {
			break
		}
	}
	for _, d := range expired {
		s.remove(d)
	}
	return out
}

// remove deletes one item of the driver. The caller holds mu.
func (s *Store) remove(d *storev1.Delete) {
	_, err := s.items.Transact(context.Background(), connect.NewRequest(&storev1.TransactRequest{Deletes: []*storev1.Delete{d}}))
	must(err)
}

// must panics on an error that only a fault of this double could cause.
func must(err error) {
	if err != nil {
		panic("storetest: " + err.Error())
	}
}

// Len is the number of live items.
func (s *Store) Len() int { return len(s.Keys()) }

// Keys returns the live keys, sorted.
func (s *Store) Keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, it := range s.live() {
		out = append(out, string(it.GetKey()))
	}
	return out
}

// Item returns a copy of the live item under key, or nil.
func (s *Store) Item(key string) *storev1.DriverItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range s.live() {
		if string(it.GetKey()) == key {
			return it
		}
	}
	return nil
}

// SetItem writes an item as it is, its version too, whatever is there (to test a tampered store).
func (s *Store) SetItem(it *storev1.DriverItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it = proto.Clone(it).(*storev1.DriverItem)
	it.ExpiresAt = shift(it.GetExpiresAt(), beyond)
	s.remove(&storev1.Delete{Key: it.GetKey()})
	res, err := s.items.Restore(context.Background(), connect.NewRequest(&storev1.RestoreRequest{Items: []*storev1.StoredItem{{Item: it}}}))
	must(err)
	if res.Msg.GetOutcomes()[0] != storev1.RestoreOutcome_RESTORE_OUTCOME_RESTORED {
		panic("storetest: the item was not set: " + res.Msg.GetOutcomes()[0].String())
	}
}

func (s *Store) gate(ctx context.Context) error {
	if d := time.Duration(s.Delay.Load()); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
		}
	}
	if s.Down.Load() {
		return refusal.New(connect.CodeUnavailable, "engine", "")
	}
	return nil
}

// Capabilities names the double.
func (s *Store) Capabilities(context.Context, *connect.Request[storev1.CapabilitiesRequest]) (*connect.Response[storev1.CapabilitiesResponse], error) {
	return connect.NewResponse(&storev1.CapabilitiesResponse{Store: "storetest"}), nil
}

// Get is the driver's Get.
func (s *Store) Get(ctx context.Context, req *connect.Request[storev1.ItemGetRequest]) (*connect.Response[storev1.ItemGetResponse], error) {
	s.Gets.Add(1)
	if req.Msg.GetLinearizable() {
		s.LinearGets.Add(1)
	}
	if hook := s.BeforeGet.Swap(nil); hook != nil {
		(*hook)()
	}
	if err := s.gate(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live()
	res, err := s.items.Get(ctx, req)
	if err == nil {
		restored(res.Msg.GetItem())
	}
	return res, err
}

// Query is the driver's Query.
func (s *Store) Query(ctx context.Context, req *connect.Request[storev1.QueryRequest]) (*connect.Response[storev1.QueryResponse], error) {
	if err := s.gate(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live()
	res, err := s.items.Query(ctx, req)
	if err == nil {
		restored(res.Msg.GetItems()...)
	}
	return res, err
}

// Transact is the driver's Transact, behind the faults of writes.
func (s *Store) Transact(ctx context.Context, req *connect.Request[storev1.TransactRequest]) (*connect.Response[storev1.TransactResponse], error) {
	s.Transacts.Add(1)
	if hook := s.BeforeTransact.Swap(nil); hook != nil {
		(*hook)()
	}
	if err := s.gate(ctx); err != nil {
		return nil, err
	}
	if hold := s.HoldWrites.Load(); hold != nil {
		select {
		case <-*hold:
		case <-ctx.Done():
			return nil, connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
		}
	}
	if s.WritesDown.Load() {
		return nil, refusal.New(connect.CodeUnavailable, "engine", "")
	}
	f := s.takeFailure(req.Msg)
	if f == nil {
		return s.transact(ctx, req.Msg)
	}
	if f.applied {
		if _, err := s.transact(ctx, req.Msg); err != nil {
			return nil, err
		}
	}
	return nil, refusal.New(connect.CodeUnavailable, "engine", "")
}

func (s *Store) transact(ctx context.Context, m *storev1.TransactRequest) (*connect.Response[storev1.TransactResponse], error) {
	m = proto.Clone(m).(*storev1.TransactRequest)
	for _, p := range m.GetPuts() {
		p.ExpiresAt = shift(p.GetExpiresAt(), beyond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live()
	res, err := s.items.Transact(ctx, connect.NewRequest(m))
	if err == nil {
		restored(res.Msg.GetItems()...)
	}
	return res, err
}
