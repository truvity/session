package signin

import (
	"log/slog"
	"time"
)

// SetLog replaces the operational log for a test.
func (h *Handler) SetLog(l *slog.Logger) { h.log = l }

// MaxUnverified is maxUnverified.
const MaxUnverified = maxUnverified

// ReceivedLogouts is the number of requests that are worked on, and UnverifiedLogouts of those whose token is checked apart from
// its request.
func (h *Handler) ReceivedLogouts() (received, unverified int) {
	h.logouts.mu.Lock()
	defer h.logouts.mu.Unlock()
	return h.logouts.received, h.logouts.unverified
}

// HurryLogouts shortens the times of finish.go for a test.
func (h *Handler) HurryLogouts(answer, patience, pause time.Duration) {
	h.logoutAnswer, h.logoutPatience, h.logoutPause = answer, patience, pause
}

// MaxLogouts is maxLogouts.
const MaxLogouts = maxLogouts

// RunningLogouts is the number of verified logouts that are worked on.
func (h *Handler) RunningLogouts() int {
	h.logouts.mu.Lock()
	defer h.logouts.mu.Unlock()
	return len(h.logouts.runs)
}
