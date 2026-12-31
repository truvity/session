package signin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"runtime/debug"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/session/core"
)

// The person's own logout is finished too (decision 0074). Once its session was read, the deletion, the audit event and the
// revocation go on apart from the request, with the times of finish.go: a retry of the person finds no session when the store has
// applied a delete whose answer was lost, and nothing would then record the logout or revoke the refresh token.

// ownLogout is one session that requests are signing out, by the hash of its cookie id. It is there while a request or a run holds
// it, so that a request that read the session before the run deleted it joins that run and does not start a second one. A run
// that ends without deleting the session is taken off, so that the next request starts its own.
type ownLogout struct {
	refs int
	run  *ownRun
}

// ownRun is the work on one logout.
type ownRun struct {
	session *core.Session
	// ended is closed when the deletion is confirmed, done when the run is over.
	ended, done chan struct{}
}

// endSession signs out the session of the cookie id, and returns the status for the request: 200, with the session when there was
// a live one, or 503 when the session could not be read, or is not deleted in time (the work goes on).
func (h *Handler) endSession(ctx context.Context, id string) (*core.Session, int) {
	key := hashOf(id)
	l := &h.logouts
	l.mu.Lock()
	o := l.own[key]
	if o == nil {
		o = &ownLogout{}
		l.own[key] = o
	}
	o.refs++
	run := o.run
	l.mu.Unlock()
	defer h.releaseOwn(key, o)

	if run == nil {
		s, err := h.core.Load(ctx, id)
		gone := errors.Is(err, core.ErrNotFound)
		if err != nil && !gone {
			reason := core.FailedStore(err)
			if core.CallerGone(ctx, err) {
				reason = "caller_gone"
			}
			h.log.Warn("person's logout: not done, the session could not be read",
				slog.String("step", "load"), slog.String("reason", reason), failure(err))
			return nil, http.StatusServiceUnavailable
		}
		l.mu.Lock()
		// The run of another request may have deleted the session before this one read it: this one joins that run too.
		if run = o.run; run == nil {
			if gone {
				l.mu.Unlock()
				return nil, http.StatusOK
			}
			if l.owning >= maxLogouts {
				l.mu.Unlock()
				h.core.Metrics().CountLogoutUnfinished()
				h.log.Error("person's logout: too many are running, this one is not done", "step", "delete", "reason", "limit",
					"running", maxLogouts)
				return nil, http.StatusServiceUnavailable
			}
			run = &ownRun{session: s, ended: make(chan struct{}), done: make(chan struct{})}
			o.run = run
			o.refs++
			l.owning++
			l.received++
			// The end of the request does not end the work.
			go h.runOwnLogout(context.WithoutCancel(ctx), id, key, o, run)
		}
		l.mu.Unlock()
	}

	wait := time.NewTimer(h.logoutAnswer)
	defer wait.Stop()
	select {
	case <-run.done:
	case <-wait.C:
	case <-ctx.Done():
	}
	// A session that is deleted is signed out, also when its revocation is still under way.
	select {
	case <-run.ended:
		return run.session, http.StatusOK
	default:
		return nil, http.StatusServiceUnavailable
	}
}

func (h *Handler) releaseOwn(key string, o *ownLogout) {
	h.logouts.mu.Lock()
	defer h.logouts.mu.Unlock()
	if o.refs--; o.refs == 0 {
		delete(h.logouts.own, key)
	}
}

// runOwnLogout deletes the session, then records the logout and revokes the refresh token, each once.
func (h *Handler) runOwnLogout(ctx context.Context, id, key string, o *ownLogout, run *ownRun) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(h.logouts.stopped, cancel)()
	deleted := false
	defer func() {
		// Outside the server's own recover: a panic here must not end the process.
		if p := recover(); p != nil {
			h.log.Error("person's logout: panic", "stack", string(debug.Stack()))
		}
		if !deleted {
			h.core.Metrics().CountLogoutUnfinished()
		}
		h.releaseOwn(key, o)
		h.logouts.mu.Lock()
		h.logouts.owning--
		h.logouts.received--
		if !deleted {
			// The requests that wait hold the run itself; a new one must not join it.
			o.run = nil
		}
		h.logouts.mu.Unlock()
		close(run.done)
	}()
	if !h.deleteOwn(ctx, id) {
		return
	}
	deleted = true
	close(run.ended)
	s := run.session
	h.core.Emit(context.WithoutCancel(ctx), core.Event{Kind: core.EventLogout, Subject: s.Subject, Issuer: s.Issuer})
	if is := h.byURL[s.Issuer]; is != nil && s.RefreshToken != "" {
		h.revoke(ctx, is, s.RefreshToken)
	}
}

// deleteOwn tries until the deletion is confirmed, or the patience or ctx ends. A session that is already gone is deleted: this
// run's request has read it live.
func (h *Handler) deleteOwn(ctx context.Context, id string) bool {
	ctx, cancel := context.WithTimeout(ctx, h.logoutPatience)
	defer cancel()
	pause := h.logoutPause
	for try := 1; ; try++ {
		tctx, tcancel := context.WithTimeout(ctx, logoutTry)
		err := h.core.DeleteWithin(tctx, id)
		tcancel()
		if err == nil {
			if try > 1 {
				h.log.Info("person's logout: done after more than one try", "step", "delete", "try", try)
			}
			return true
		}
		if try == 1 {
			h.log.Warn("person's logout: not done yet, session goes on with it",
				slog.String("step", "delete"), slog.String("reason", core.FailedStore(err)), failure(err), slog.Int("try", try))
		}
		select {
		case <-ctx.Done():
			h.log.Error("person's logout: given up",
				slog.String("step", "delete"), slog.String("reason", core.FailedStore(err)), failure(err), slog.Int("try", try))
			return false
		case <-time.After(pause):
		}
		pause = min(2*pause, logoutPauseMax)
	}
}

// failure says how a store call failed, without the text of the error: it could name a key of the store.
func failure(err error) slog.Attr {
	if errors.Is(err, context.DeadlineExceeded) || connect.CodeOf(err) == connect.CodeDeadlineExceeded {
		return slog.Bool("timeout", true)
	}
	return slog.String("code", connect.CodeOf(err).String())
}
