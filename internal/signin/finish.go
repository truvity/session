package signin

import (
	"context"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/truvity/session/core"
)

// A back-channel logout is finished also when the store is slow, or when the issuer no longer waits (decision 0072): an issuer may
// send a logout once and never again.
const (
	// logoutAnswer is how long the issuer waits for the answer at most. Keycloak waits 5 s and does not try again.
	logoutAnswer = 4 * time.Second
	// logoutPatience is how long session goes on with a logout.
	logoutPatience = 2 * time.Minute
	// logoutTry bounds one try. It is longer than Rules.StoreTimeout, which is short because a browser waits for a check.
	logoutTry = 15 * time.Second
	// logoutPause is the wait before the second try; it doubles up to logoutPauseMax.
	logoutPause    = 500 * time.Millisecond
	logoutPauseMax = 10 * time.Second
	// logoutVerify bounds the check of a token's signature, which may have to fetch the issuer's keys.
	logoutVerify = 10 * time.Second
	// maxLogouts bounds the verified logouts of a site that run at once.
	maxLogouts = 1000
	// maxUnverified bounds the tokens of a site whose signature is checked apart from their requests. Above it the check ends with
	// the request, so a caller must keep its request open. No token is refused for it: a stranger could then push out an issuer's.
	maxUnverified = 1000
)

// logoutKey names a verified logout token: one jti should be one logout, and nothing but the issuer's care makes it so.
type logoutKey struct {
	jti, sid, subject string // jti has the issuer in front
	iat               int64
}

// logoutToken is a verified logout token.
type logoutToken struct {
	logoutKey
	issuer string
	// until is when the claim of the jti may go.
	until time.Time
	// issued and arrived bound the sessions that it reaches (core.LogoutArrived). No try moves them.
	issued, arrived time.Time
}

// logoutRun is the work on one verified token. status is read after done is closed.
type logoutRun struct {
	done   chan struct{}
	status int
}

// logoutRuns is the work of a site on logout tokens.
type logoutRuns struct {
	mu   sync.Mutex
	runs map[logoutKey]*logoutRun
	// received counts the requests that are worked on, those whose token is not verified yet among them, and the runs of the
	// people's own logouts.
	received int
	// own are the sessions that are being signed out by their people (ownlogout.go), and owning the runs among them, at most
	// maxLogouts.
	own    map[string]*ownLogout
	owning int
	// unverified counts the tokens whose signature is checked apart from their requests, at most maxUnverified.
	unverified int
	// stop ends the work of the site; stopped is its context.
	stopped context.Context //nolint:containedctx // the life of the handler, not of a call
	stop    context.CancelFunc
}

func newLogoutRuns() logoutRuns {
	ctx, cancel := context.WithCancel(context.Background())
	return logoutRuns{runs: map[logoutKey]*logoutRun{}, own: map[string]*ownLogout{}, stopped: ctx, stop: cancel}
}

// receiveLogout works on a logout token of the issuer apart from its request, and returns the status for it: 503 when the work is not
// done in time, or the issuer is gone; the work goes on.
func (h *Handler) receiveLogout(ctx context.Context, is *issuer, raw string) int {
	wait := time.NewTimer(h.logoutAnswer)
	defer wait.Stop()
	done := make(chan int, 1)
	answered := make(chan struct{})
	defer close(answered)
	h.logouts.mu.Lock()
	h.logouts.received++
	apart := h.logouts.unverified < maxUnverified
	if apart {
		h.logouts.unverified++
	}
	h.logouts.mu.Unlock()
	checked := sync.OnceFunc(func() {
		if apart {
			h.logouts.mu.Lock()
			h.logouts.unverified--
			h.logouts.mu.Unlock()
		}
	})
	go func() {
		work, cancel := context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		defer context.AfterFunc(h.logouts.stopped, cancel)()
		defer func() {
			h.logouts.mu.Lock()
			h.logouts.received--
			h.logouts.mu.Unlock()
		}()
		// Outside the server's own recover: a panic here must not end the process.
		defer func() {
			if p := recover(); p != nil {
				h.log.Error("back-channel logout: panic", "issuer", is.URL, "stack", string(debug.Stack()))
				done <- http.StatusServiceUnavailable
			}
		}()
		defer checked() // also when the check panics
		check := work
		if !apart {
			own, ownCancel := context.WithCancel(ctx)
			defer ownCancel()
			defer context.AfterFunc(h.logouts.stopped, ownCancel)()
			check = own
		}
		done <- h.logout(work, check, checked, answered, is, raw)
	}()
	select {
	case status := <-done:
		return status
	case <-wait.C:
	case <-ctx.Done():
	}
	return http.StatusServiceUnavailable
}

// FinishLogouts waits for the logouts that are worked on, until ctx ends. It then gives up those that are left, each with its line in
// the log. It is for a server that has stopped taking requests, before its store and its keys close.
func (h *Handler) FinishLogouts(ctx context.Context) {
	idle := func() bool {
		h.logouts.mu.Lock()
		defer h.logouts.mu.Unlock()
		return h.logouts.received == 0
	}
	for !idle() && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	h.logouts.stop()
	end := time.Now().Add(time.Second)
	for !idle() && time.Now().Before(end) {
		time.Sleep(10 * time.Millisecond)
	}
}

// finishLogout does the work on a verified token, or waits for the one that is under way, and returns the status for the issuer. It
// waits for another's work only until answered is closed; that work goes on.
func (h *Handler) finishLogout(ctx context.Context, answered <-chan struct{}, tok logoutToken) int {
	h.logouts.mu.Lock()
	run := h.logouts.runs[tok.logoutKey]
	if run != nil {
		h.logouts.mu.Unlock()
		select {
		case <-run.done:
			return run.status
		case <-answered:
			return http.StatusServiceUnavailable
		}
	}
	if len(h.logouts.runs) >= maxLogouts {
		h.logouts.mu.Unlock()
		h.core.Metrics().CountLogoutUnfinished()
		h.log.Error("back-channel logout: too many are running, this one is not done", "issuer", tok.issuer, "running", maxLogouts)
		return http.StatusServiceUnavailable
	}
	run = &logoutRun{done: make(chan struct{}), status: http.StatusServiceUnavailable}
	h.logouts.runs[tok.logoutKey] = run
	h.logouts.mu.Unlock()
	defer func() {
		h.logouts.mu.Lock()
		delete(h.logouts.runs, tok.logoutKey)
		h.logouts.mu.Unlock()
		close(run.done)
	}()
	ctx, cancel := context.WithTimeout(ctx, h.logoutPatience)
	defer cancel()
	run.status = h.runLogout(ctx, tok)
	return run.status
}

// runLogout tries until the sessions have ended and the token is claimed, or ctx ends.
func (h *Handler) runLogout(ctx context.Context, tok logoutToken) int {
	var r logoutProgress
	done := false
	// Also when a try panics: each logout that is not done counts once, unless its sessions have ended.
	defer func() {
		if !done && !r.ended {
			h.core.Metrics().CountLogoutUnfinished()
		}
	}()
	pause := h.logoutPause
	for try := 1; ; try++ {
		status, err := h.tryLogout(ctx, tok, &r)
		if err == nil {
			done = true
			if try > 1 {
				h.log.Info("back-channel logout: done after more than one try", "issuer", tok.issuer, "tries", try)
			}
			return status
		}
		if try == 1 {
			h.log.Warn("back-channel logout: not done yet, session goes on with it", "issuer", tok.issuer, "sessions_ended", r.ended,
				"error", err.Error())
		}
		select {
		case <-ctx.Done():
			h.log.Error("back-channel logout: given up", "issuer", tok.issuer, "sessions_ended", r.ended, "tries", try, "error", err.Error())
			return http.StatusServiceUnavailable
		case <-time.After(pause):
		}
		pause = min(2*pause, logoutPauseMax)
	}
}

// logoutProgress is what the tries of one run have done.
type logoutProgress struct {
	ended    bool // the sessions have ended
	recorded bool // the audit trail has the logout
	claiming bool // a claim was sent whose outcome is not known: one that is there may be this run's own
}

// tryLogout goes on where the try before stopped. The jti is read first (decision 0053): the claim is written only after the sessions
// have ended, so a claim that is there proves that they did, and a replay is refused and ends nothing. Without that read, a replay of
// a token whose iat is in the future would take a new cut, now, at each arrival, and end sessions opened after the logout. A claim
// that fails leaves the token to an issuer that sends it again.
func (h *Handler) tryLogout(ctx context.Context, tok logoutToken, r *logoutProgress) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, logoutTry)
	defer cancel()
	if !r.ended {
		claimed, err := h.core.Claimed(ctx, tok.jti)
		if err != nil {
			return 0, err
		}
		if claimed {
			r.ended = true // the claim is written only after that
			return h.replayed(ctx, tok), nil
		}
		n, err := h.core.LogoutArrived(ctx, tok.issuer, tok.sid, tok.subject, tok.issued, tok.arrived)
		if err != nil {
			return 0, err
		}
		r.ended = true
		// A run that ended sessions is recorded at once, so a claim that then fails still leaves the logout in the audit trail.
		if n > 0 {
			h.recordLogout(ctx, tok, r)
		}
	}
	fresh, err := h.core.ClaimOnce(ctx, tok.jti, tok.until)
	if err != nil {
		r.claiming = true
		return 0, err
	}
	if !fresh && !r.claiming {
		return h.replayed(ctx, tok), nil // another replica was first
	}
	if !r.recorded {
		h.recordLogout(ctx, tok, r)
	}
	return http.StatusOK, nil
}

func (h *Handler) recordLogout(ctx context.Context, tok logoutToken, r *logoutProgress) {
	r.recorded = true
	// Not within what is left of the try: the auditor has a limit of its own.
	h.core.Emit(context.WithoutCancel(ctx), core.Event{Kind: core.EventBackChannelLogout, Subject: tok.subject, Issuer: tok.issuer})
}

func (h *Handler) replayed(ctx context.Context, tok logoutToken) int {
	h.core.Emit(ctx, core.Event{Kind: core.EventBackChannelLogout, Reason: "replay", Issuer: tok.issuer})
	return http.StatusBadRequest
}

// keysNotFetched says that a token was not judged, because the issuer's keys could not be had. go-oidc has no error of its own for it.
func keysNotFetched(err error) bool {
	return strings.HasPrefix(err.Error(), "failed to verify signature: fetching keys")
}
