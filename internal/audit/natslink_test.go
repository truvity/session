package audit

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	natsgo "github.com/nats-io/nats.go"

	transportv1alpha1 "atoom.id/transport/gen/atoom/transport/v1alpha1"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
)

// atoom's driver asks its host for a connection that keeps no publish while it is away.
func TestTheConnectionKeepsNoPublishWhileAway(t *testing.T) {
	o := natsgo.GetDefaultOptions()
	for _, option := range newNATSLink(nil).options() {
		if err := option(&o); err != nil {
			t.Fatal(err)
		}
	}
	if o.ReconnectBufSize != -1 {
		t.Errorf("ReconnectBufSize %d, want -1", o.ReconnectBufSize)
	}
}

// calls is a driver that tells of each emit.
type calls struct {
	transportv1alpha1connect.TransportServiceClient
	came chan struct{}
}

func (c calls) Emit(context.Context, *connect.Request[transportv1alpha1.EmitRequest]) (*connect.Response[transportv1alpha1.EmitResponse], error) {
	c.came <- struct{}{}
	return connect.NewResponse(&transportv1alpha1.EmitResponse{}), nil
}

// The driver is not called while there is no connection, and is as soon as one is up, or when the connection is closed for good.
func TestARecordWaitsHereWhileTheConnectionIsAway(t *testing.T) {
	driver := calls{came: make(chan struct{}, 1)}
	l := newNATSLink(nil)
	l.TransportServiceClient = driver
	held := func(release func()) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			_, err := l.Emit(t.Context(), connect.NewRequest(&transportv1alpha1.EmitRequest{}))
			done <- err
		}()
		select {
		case <-driver.came:
			t.Fatal("the driver is called while there is no connection")
		case <-time.After(20 * time.Millisecond):
		}
		release()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the record still waits")
		}
		<-driver.came
	}
	held(func() { l.up(nil) }) // before the first connection
	l.up(nil)                  // a second one without an end between them does no harm
	l.down(nil, nil)
	held(func() { l.up(nil) })
	l.down(nil, nil)
	held(func() { l.stop(); l.closed(nil) })
	l.down(nil, nil) // an end that is told late does not hold records again
	if _, err := l.Emit(t.Context(), connect.NewRequest(&transportv1alpha1.EmitRequest{})); err != nil {
		t.Fatal(err)
	}
}

// Two attempts to connect again fit in the time of a best-effort record, with room for the connection itself, and later ones come at
// most once in 2 to 4 seconds, not all at one moment.
func TestTheFirstAttemptsFitInABestEffortRecord(t *testing.T) {
	longest := func(n int) (d time.Duration) {
		for range 1000 {
			d = max(d, reconnectDelay(n))
		}
		return d
	}
	if first := longest(1); first > DefaultTimeout/5 {
		t.Errorf("the first attempt after up to %v", first)
	}
	if two := longest(1) + longest(2); two > DefaultTimeout*3/5 {
		t.Errorf("the second attempt after up to %v", two)
	}
	seen := map[time.Duration]bool{}
	for _, n := range []int{6, 7, 1_000_000} {
		for range 100 {
			d := reconnectDelay(n)
			if d < reconnectMax/2 || d > reconnectMax {
				t.Fatalf("the attempt %d after %v", n, d)
			}
			seen[d] = true
		}
	}
	if len(seen) < 100 {
		t.Errorf("the waits are not spread: %d of 300 differ", len(seen))
	}
}

// A connection that lasted has its two lines each time, two in one minute too. One that ends at once again and again has them once in a
// minute, and the warning of a server that does not come back is followed by the line that it did.
func TestShortLivedConnectionsDoNotFillTheLog(t *testing.T) {
	var out bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	count := func(what string) int { return strings.Count(out.String(), what) }
	l := newNATSLink(nil)
	l.up(nil)
	for range 2 {
		l.began = time.Now().Add(-time.Hour)
		l.down(nil, nil)
		l.up(nil)
	}
	if e, b := count("NATS ended"), count("NATS is back"); e != 2 || b != 2 {
		t.Errorf("two connections that lasted: %d lines of the end and %d of the return", e, b)
	}
	out.Reset()
	for range 20 {
		l.down(nil, nil)
		l.up(nil)
	}
	if e, b := count("NATS ended"), count("NATS is back"); e != 1 || b != 1 {
		t.Errorf("20 short-lived connections: %d lines of the end and %d of the return", e, b)
	}
	out.Reset()
	l.down(nil, nil)
	l.delay(2)
	l.up(nil)
	if w, b := count("NATS is not up"), count("NATS is back"); w != 1 || b != 1 {
		t.Errorf("%d warnings and %d lines of the return after it", w, b)
	}
}

// A server that takes each connection and ends it at once is not asked at the pace of the first attempt for ever.
func TestShortLivedConnectionsSlowTheAttemptsDown(t *testing.T) {
	l := newNATSLink(nil)
	for range 10 {
		l.up(nil)
		l.delay(1)
	}
	if d := l.delay(1); d < reconnectMax/2 {
		t.Errorf("after ten short connections the wait is %v", d)
	}
	l.began = time.Now().Add(-time.Hour) // the last one was up for an hour
	if d := l.delay(1); d > reconnectFirst {
		t.Errorf("after an hour of connection the wait is %v", d)
	}
}
