package audit_test

import (
	"context"
	"testing"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
)

// The record of what happened does not depend on whether the caller still waits: with a context that has ended, it is written.
func TestACallerThatGoesAwayLosesNoRecord(t *testing.T) {
	var out syncBuffer
	a := newAuditor(t, &out, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, e := range []core.Event{
		{Kind: core.EventDenied, Route: "admin", Reason: "policy"},
		{Kind: core.EventLogout, Subject: subject, Issuer: issuer},
		{Kind: core.EventSignIn, Subject: subject, Issuer: issuer},
	} {
		e.Site = "docs"
		if err := a.Emit(ctx, e); err != nil {
			t.Errorf("%s: %v", e.Kind, err)
		}
	}
	if err := a.EmitKey(ctx, audit.KeyChange{Site: "docs", Purpose: "identity-header", Kid: "kid-1", Change: "revoked", State: "revoked"}); err != nil {
		t.Errorf("a key change: %v", err)
	}
	if n := len(out.lines()); n != 4 || a.Lost() != 0 {
		t.Errorf("%d records and %d lost, want 4 and 0", n, a.Lost())
	}
}

// hangingWriter takes no write until it is let go.
type hangingWriter chan struct{}

func (w hangingWriter) Write(p []byte) (int, error) { <-w; return len(p), nil }

// A transport that never answers ends each emit at its own time, that of a sign-in too, and the caller learns of the loss.
func TestATransportThatHangsEndsEveryEmitInTime(t *testing.T) {
	w := make(hangingWriter)
	tr, stop := audit.NewLines(w).Mount()
	t.Cleanup(stop)
	t.Cleanup(func() { close(w) })
	a, err := audit.New(audit.Options{Transport: tr, Pseudonyms: sealertest.New(t).(*sealer.Sealer), Release: "0.0.0-dev", Scope: "development", Now: clock,
		Timeout: 50 * time.Millisecond, SignInTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	for _, kind := range []core.EventKind{core.EventLogout, core.EventSignIn} {
		if err := a.Emit(t.Context(), core.Event{Kind: kind, Site: "docs", Subject: subject, Issuer: issuer}); err == nil {
			t.Errorf("%s: no error", kind)
		}
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("the emits took %v", took)
	}
	if a.Lost() != 1 {
		t.Errorf("%d lost, want the one that nobody fails for", a.Lost())
	}
}

// An emit takes no longer than what called it may: the record of an exchange is a part of the time of the exchange.
func TestAnEmitKeepsTheTimeLimitOfItsCaller(t *testing.T) {
	w := make(hangingWriter)
	tr, stop := audit.NewLines(w).Mount()
	t.Cleanup(stop)
	t.Cleanup(func() { close(w) })
	a, err := audit.New(audit.Options{Transport: tr, Pseudonyms: sealertest.New(t).(*sealer.Sealer), Release: "0.0.0-dev", Scope: "development", Now: clock,
		Timeout: time.Hour, SignInTimeout: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []core.EventKind{core.EventExchange, core.EventSignIn} {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		if err := a.Emit(ctx, core.Event{Kind: kind, Site: "docs", Subject: subject, Issuer: issuer}); err == nil {
			t.Errorf("%s: no error", kind)
		}
		cancel()
	}
}
