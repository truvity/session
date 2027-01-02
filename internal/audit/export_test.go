package audit

import (
	"testing"
	"time"
)

// SetReconnectWait gives the connections that are made during the test this one wait before every attempt to connect again, in place
// of reconnectDelay's random and growing one.
func SetReconnectWait(t testing.TB, d time.Duration) {
	t.Helper()
	prev := reconnectWait
	reconnectWait = func(int) time.Duration { return d }
	t.Cleanup(func() { reconnectWait = prev })
}
