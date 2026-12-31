package policy_test

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	sourcev1 "atoom.id/source/gen/atoom/source/v1alpha1"
	"atoom.id/source/gen/atoom/source/v1alpha1/sourcev1alpha1connect"

	"github.com/truvity/session/internal/freezetest"
	"github.com/truvity/session/internal/policy"
	"github.com/truvity/session/internal/policy/policytest"
)

// hangingSource is a source that, when told to, does not answer until its caller gives up.
type hangingSource struct {
	sourcev1alpha1connect.SourceServiceClient
	hang  atomic.Bool
	reads atomic.Int32
}

func (s *hangingSource) Read(ctx context.Context, r *connect.Request[sourcev1.ReadRequest]) (*connect.Response[sourcev1.ReadResponse], error) {
	s.reads.Add(1)
	if s.hang.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.SourceServiceClient.Read(ctx, r)
}

// pollingSource names a poll_after in every answer, and can be told to fail.
type pollingSource struct {
	sourcev1alpha1connect.SourceServiceClient
	pollAfter time.Duration
	fail      atomic.Bool
	reads     atomic.Int32
}

func (s *pollingSource) Read(ctx context.Context, r *connect.Request[sourcev1.ReadRequest]) (*connect.Response[sourcev1.ReadResponse], error) {
	s.reads.Add(1)
	if s.fail.Load() {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("away"))
	}
	res, err := s.SourceServiceClient.Read(ctx, r)
	if err == nil {
		res.Msg.PollAfter = durationpb.New(s.pollAfter)
	}
	return res, err
}

// Decision 0078: ReloadIfDue waits for the source's poll_after, and after a read that did not reach the document at least 30 s,
// also when poll_after is shorter.
func TestReloadIfDueByPollAfter(t *testing.T) {
	for _, c := range []struct {
		name      string
		pollAfter time.Duration
		fail      bool          // the read at failAt fails
		early     time.Duration // nothing is read then
		due       time.Duration // the source is read then
	}{
		{name: "a long poll_after", pollAfter: 5 * time.Minute, early: 4 * time.Minute, due: 6 * time.Minute},
		{name: "a short poll_after after a failed read", pollAfter: time.Second, fail: true, early: 20 * time.Second, due: 40 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			o := policytest.NewDir(t, policytest.Payload(t, map[string]string{"all": `permit (principal, action, resource);`})).Options()
			source := &pollingSource{SourceServiceClient: o.Source, pollAfter: c.pollAfter}
			start := time.Now()
			var now atomic.Pointer[time.Time]
			now.Store(&start)
			at := func(d time.Duration) {
				later := freezetest.Frozen(start, d)
				now.Store(&later)
			}
			o.Source, o.Now = source, func() time.Time { return *now.Load() }
			e, err := policy.Start(ctx, o)
			if err != nil {
				t.Fatal(err)
			}
			read := func(d time.Duration) int32 {
				at(d)
				before := source.reads.Load()
				e.ReloadIfDue(ctx)
				return source.reads.Load() - before
			}
			var last time.Duration // when the last read began
			if c.fail {
				source.fail.Store(true)
				last = 2 * time.Second
				if n := read(last); n != 1 {
					t.Fatalf("the read that fails: %d reads", n)
				}
			}
			if n := read(last + c.early); n != 0 {
				t.Fatalf("after %v: %d reads, want none", c.early, n)
			}
			if n := read(last + c.due); n != 1 {
				t.Fatalf("after %v: %d reads, want one", c.due, n)
			}
		})
	}
}

// Decision 0078: ReloadIfDue reads when the source is due by a clock that counts a freeze, and a read that fails or does not answer
// keeps the set in force, holds the caller no longer than its context, and is not made again at once.
func TestReloadIfDue(t *testing.T) {
	ctx := context.Background()
	allow := policytest.Payload(t, map[string]string{"all": `permit (principal, action, resource);`})
	deny := policytest.Payload(t, map[string]string{"none": `forbid (principal, action, resource);`})
	dir := policytest.NewDir(t, allow)
	o := dir.Options()
	source := &hangingSource{SourceServiceClient: o.Source}
	start := time.Now()
	var now atomic.Pointer[time.Time]
	now.Store(&start)
	after := func(d time.Duration) {
		later := freezetest.Frozen(start, d)
		now.Store(&later)
	}
	o.Source, o.Now = source, func() time.Time { return *now.Load() }
	e, err := policy.Start(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	allows := func() bool {
		t.Helper()
		res, err := e.Decide(ctx, in("x"))
		if err != nil {
			t.Fatal(err)
		}
		return res.Allow
	}

	dir.Write(t, deny)
	after(policy.DefaultPollEvery - time.Second)
	e.ReloadIfDue(ctx)
	if n := source.reads.Load(); n != 1 || !allows() {
		t.Fatalf("before it was due: %d reads", n)
	}
	after(time.Hour)
	e.ReloadIfDue(ctx)
	if n := source.reads.Load(); n != 2 || allows() {
		t.Fatalf("when it was due: %d reads", n)
	}

	dir.Write(t, allow)
	source.hang.Store(true)
	after(2 * time.Hour)
	bounded, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	began := time.Now()
	e.ReloadIfDue(bounded)
	if held := time.Since(began); held > 5*time.Second {
		t.Fatalf("held for %v", held)
	}
	if allows() {
		t.Fatal("a read with no answer changed the set")
	}
	e.ReloadIfDue(ctx)
	if n := source.reads.Load(); n != 3 {
		t.Fatalf("a failed read was made again at once: %d reads", n)
	}

	source.hang.Store(false)
	if err := os.Remove(dir.Path + "/policy-bundle.jws"); err != nil {
		t.Fatal(err)
	}
	after(3 * time.Hour)
	e.ReloadIfDue(ctx)
	if n := source.reads.Load(); n != 4 || allows() {
		t.Fatalf("a document that cannot be read: %d reads", n)
	}
	dir.Write(t, allow)
	after(4 * time.Hour)
	e.ReloadIfDue(ctx)
	if !allows() {
		t.Fatal("the document that is back was not read")
	}
}
