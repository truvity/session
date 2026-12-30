package signin

import (
	"context"
	"net/http"

	"github.com/truvity/session/core"
)

// answer keeps the status that a handler answers with, for the span of the path (decision 0071). Nothing else of the request or the
// answer is kept.
type answer struct {
	http.ResponseWriter
	status int
}

func (a *answer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
	a.ResponseWriter.WriteHeader(status)
}

func (a *answer) Write(b []byte) (int, error) {
	if a.status == 0 {
		a.status = http.StatusOK
	}
	return a.ResponseWriter.Write(b)
}

// Unwrap gives the writer below to http.ResponseController.
func (a *answer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

// outcome is the word of a status: what session answers with 502 is a fault of the issuer, with another 5xx one of its own.
func (a *answer) outcome() string {
	switch {
	case a.status == http.StatusBadGateway:
		return core.OutcomeIssuer
	case a.status >= http.StatusInternalServerError:
		return core.OutcomeUnavailable
	case a.status >= http.StatusBadRequest:
		return core.OutcomeRefused
	}
	return core.OutcomeOK
}

// traced makes the span of a path. When the traces are off the handler runs as it is.
func (h *Handler) traced(span string, next http.HandlerFunc) http.HandlerFunc {
	trace := h.core.Trace()
	if trace == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, end := trace(r.Context(), span)
		a := &answer{ResponseWriter: w}
		next(a, r.WithContext(ctx))
		end(a.outcome(), "")
	}
}

// leftAt is the step that a browser waited for when it went away (store, par or token), or empty when the call failed by itself: err is
// what the call returned, and status what the issuer answered, 0 without an answer. An issuer that answered with a status that is no
// success has failed, whoever still waited. Ask it right after the call: a record that is written first gives the browser time to leave.
func leftAt(ctx context.Context, step string, status int, err error) string {
	if status < http.StatusMultipleChoices && core.CallerGone(ctx, err) {
		return step
	}
	return ""
}

// countRefused counts a sign-in that ended at a step without a session. The pages that begin and end nothing are no sign-in.
func (h *Handler) countRefused(step, reason string) {
	switch {
	case step == "par":
		h.core.Metrics().CountSignIn("par") // the reason of the log line is the status
	case step == "login" && reason == "no_login_issuer":
	case step == "login", step == "callback":
		h.core.Metrics().CountSignIn(reason)
	}
}
