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

// OwnLogouts is the number of the people's logouts that run, and of what holds them: the requests and the runs.
func (h *Handler) OwnLogouts() (running, held int) {
	h.logouts.mu.Lock()
	defer h.logouts.mu.Unlock()
	for _, o := range h.logouts.own {
		held += o.refs
	}
	return h.logouts.owning, held
}

// HoldOwn holds the entry of the session id, as a request that is still under way does, until release is called.
func (h *Handler) HoldOwn(id string) (release func()) {
	key := hashOf(id)
	h.logouts.mu.Lock()
	defer h.logouts.mu.Unlock()
	o := h.logouts.own[key]
	if o == nil {
		o = &ownLogout{}
		h.logouts.own[key] = o
	}
	o.refs++
	return func() { h.releaseOwn(key, o) }
}

// SetOwnRunning says that n logouts of people run, for the test of the limit.
func (h *Handler) SetOwnRunning(n int) {
	h.logouts.mu.Lock()
	defer h.logouts.mu.Unlock()
	h.logouts.owning = n
}

// MaxLogouts is maxLogouts.
const MaxLogouts = maxLogouts

// RunningLogouts is the number of verified logouts that are worked on.
func (h *Handler) RunningLogouts() int {
	h.logouts.mu.Lock()
	defer h.logouts.mu.Unlock()
	return len(h.logouts.runs)
}
