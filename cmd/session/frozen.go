package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/truvity/session/internal/apigateway"
)

// What a process that may be frozen after its answer does differently (decision 0075).

const (
	// recordsLimit bounds the wait of a request for the audit records of a ring's change. One record is bounded by
	// audit.DefaultTimeout, and the records of one change are sent side by side.
	recordsLimit = 1500 * time.Millisecond
	// recordsMargin is what is left of an invocation's time for the answer: an invocation that runs out of time is an error, and the
	// answer is worth more than the record.
	recordsMargin = 500 * time.Millisecond
)

// pairsLimit bounds the opening of the pairs at the authorizer's start, all sites together: Lambda gives the whole start 10 s, and
// the start has its other steps. A test shortens it.
var pairsLimit = 5 * time.Second

// openPairsAtStart opens the pairs that sign now of every site, side by side, so that the first request makes no call on the root. It
// is best effort: a key store that is away, a refusal or a call that does not answer in pairsLimit is a warning for that site, the
// start goes on, and the request that needs the pair opens it.
func (a *app) openPairsAtStart(ctx context.Context) {
	a.openAtStart(ctx, pairsLimit, func(ctx context.Context, s *siteApp) error { return s.openPairs(ctx, a.anchors[s.name]) },
		func(ctx context.Context, site string, err error) {
			slog.WarnContext(ctx, "the signing pair is not opened at the start; a request that needs it tries again",
				"site", site, "error", err.Error())
		})
}

// openAtStart runs open for every site, side by side, all within limit. A site whose open fails or does not return in time is told to
// failed, once, and the start goes on.
func (a *app) openAtStart(ctx context.Context, limit time.Duration, open func(context.Context, *siteApp) error,
	failed func(context.Context, string, error)) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	results := make([]chan error, len(a.sites))
	for i, s := range a.sites {
		results[i] = make(chan error, 1)
		go func() { results[i] <- open(ctx, s) }()
	}
	for i, s := range a.sites {
		var err error
		select {
		case err = <-results[i]:
		case <-ctx.Done():
			// A driver that does not watch the context is left behind.
			select {
			case err = <-results[i]:
			default:
				err = ctx.Err()
			}
		}
		if err != nil {
			failed(context.WithoutCancel(ctx), s.name, err)
		}
	}
}

// policyLimit bounds what a check waits for a policy document that is due, all sites together: what a call of the store may take
// (--store-timeout's default). A test shortens it.
var policyLimit = 1500 * time.Millisecond

// reloadPolicies reads the policy documents that are due again before a check decides: the timer of the engine's Run does not
// advance while the function is frozen. A document that cannot be read in policyLimit leaves the set in force, as a failed read
// always does.
func (a *app) reloadPolicies(ctx context.Context) {
	end := time.Now().Add(policyLimit)
	if d, ok := ctx.Deadline(); ok && d.Add(-recordsMargin).Before(end) {
		end = d.Add(-recordsMargin)
	}
	ctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	for _, s := range a.sites {
		if s.policy != nil {
			s.policy.ReloadIfDue(ctx)
		}
	}
}

// reloadingPolicies is handle with reloadPolicies before it.
func (a *app) reloadingPolicies(handle func(context.Context, json.RawMessage) (any, error)) func(context.Context, json.RawMessage) (any, error) {
	return func(ctx context.Context, event json.RawMessage) (any, error) {
		a.reloadPolicies(ctx)
		return handle(ctx, event)
	}
}

// authorizerHandler is the handler of the authorizer function: the policy documents that are due are read, the check decides, and
// the audit records of the rings' changes are sent before the answer.
func (a *app) authorizerHandler() func(context.Context, json.RawMessage) (any, error) {
	return a.finishingRecords(a.reloadingPolicies((&apigateway.Authorizer{Core: a.table}).Handle))
}

// wallClock is time.Now without its monotonic reading, which does not count the time a process stood still.
func wallClock() time.Time { return time.Now().Round(0) }

// finishRecords waits, for a bounded time, until the audit records of the rings' changes are sent or lost.
func (a *app) finishRecords(ctx context.Context) {
	end := time.Now().Add(recordsLimit)
	if d, ok := ctx.Deadline(); ok && d.Add(-recordsMargin).Before(end) {
		end = d.Add(-recordsMargin)
	}
	ctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	for _, s := range a.sites {
		if s.keyRing == nil {
			continue
		}
		if err := s.keyRing.Flush(ctx); err != nil {
			slog.WarnContext(ctx, "the audit record of a signing key's change is not sent yet, and is lost if the process is not run again",
				"site", s.name)
		}
	}
}

// finishingRecords is handle with finishRecords before its answer goes out.
func (a *app) finishingRecords(handle func(context.Context, json.RawMessage) (any, error)) func(context.Context, json.RawMessage) (any, error) {
	return func(ctx context.Context, event json.RawMessage) (any, error) {
		defer a.finishRecords(ctx)
		return handle(ctx, event)
	}
}
