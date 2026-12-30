package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"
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
