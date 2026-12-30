package audit

import (
	"testing"
	"time"
)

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
