package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"atoom.id/blocks/seal"
	"atoom.id/blocks/token"
	"atoom.id/common/refusal"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sites"
)

// The stage of an installation (decision 0068): what --wraps and --entries take. A new installation runs on the defaults, proven and
// proven. One that holds data of an earlier release goes through first-form and unproven, then proven and unproven, then proven and
// proven (docs/key-rotation.md).
const (
	wrapsFirstForm  = "first-form"
	wrapsProven     = "proven"
	entriesUnproven = "unproven"
	entriesProven   = "proven"
)

// stageChoice refuses a value of --wraps or --entries that is none, and --entries proven with --wraps first-form.
func (f serveFlags) stageChoice() error {
	switch f.wraps {
	case "", wrapsProven, wrapsFirstForm:
	default:
		return fmt.Errorf("--wraps %q: %s or %s", f.wraps, wrapsFirstForm, wrapsProven)
	}
	switch f.entries {
	case "", entriesProven, entriesUnproven:
	default:
		return fmt.Errorf("--entries %q: %s or %s", f.entries, entriesUnproven, entriesProven)
	}
	if f.wraps == wrapsFirstForm && f.entries != entriesUnproven {
		return errors.New("--wraps first-form goes with --entries unproven (docs/key-rotation.md)")
	}
	return nil
}

func (f serveFlags) wrapForm() seal.WrapForm {
	if f.wraps == wrapsFirstForm {
		return seal.WrapsFirstForm
	}
	return seal.WrapsProven
}

func (f serveFlags) ringEntries() token.Entries {
	if f.entries == entriesUnproven {
		return token.EntriesUnproven
	}
	return token.EntriesProven
}

// moveUnfinished says that the installation runs in a stage of the move and not on the defaults.
func (f serveFlags) moveUnfinished() bool {
	return f.wrapForm() != seal.WrapsProven || f.ringEntries() != token.EntriesProven
}

// warnUnfinished says at a start that the move is not finished (decision 0068).
func (f serveFlags) warnUnfinished() {
	if f.moveUnfinished() {
		// A move that is not finished has at least one of the two set.
		slog.Warn("the move is not finished: follow docs/key-rotation.md to the defaults", "wraps", cmp.Or(f.wraps, wrapsProven),
			"entries", cmp.Or(f.entries, entriesProven))
	}
}

// errEarlierData is the refusal of the defaults over a store that an earlier release wrote.
var errEarlierData = errors.New("the store holds data of an earlier release: follow the stages of the move in docs/key-rotation.md " +
	"(--wraps first-form --entries unproven, then --wraps proven --entries unproven, then the defaults)")

// refuseEarlierData refuses to open a site on the defaults over a store whose data keys are all of the first form: the sessions in
// it would be lost without a word (decision 0068). The stages of the move are not refused. It sees that a second stage has run at
// some time, not that it was the last one: an installation that went back to the first stage is not refused.
func (a *app) refuseEarlierData(ctx context.Context, site string) error {
	// Under the root there are no wraps of any form: the guard of --data-keys refuses a store that holds one (datakeys.go).
	if a.f.moveUnfinished() || a.f.underRoot() {
		return nil
	}
	earlier, err := sealer.HoldsOnlyFirstFormData(ctx, a.store.Items, site)
	if err != nil {
		return err
	}
	if earlier {
		return fmt.Errorf("site %q: %w", site, errEarlierData)
	}
	return nil
}

// firstProvenKey makes a data key with a proven wrap in the second stage, when the site has none, so that a site without traffic
// can go on to the defaults: refuseEarlierData looks for one.
func (a *app) firstProvenKey(ctx context.Context, b *sealer.Block) error {
	if a.f.underRoot() || a.f.wrapForm() != seal.WrapsProven || a.f.ringEntries() != token.EntriesUnproven {
		return nil
	}
	if _, err := b.Mac(ctx, core.PurposeLookupKey, []byte("session/move")); err != nil {
		return fmt.Errorf("the first data key of proven wraps: %w", err)
	}
	return nil
}

// ringHint adds, on the defaults, what to run when a ring cannot be opened because the seal block has no data key for it.
func (a *app) ringHint(err error) error {
	// The seal block does not make a data key that is not there.
	if reason, ok := refusal.Reason(err); !ok || reason != seal.ReasonCreate || a.f.moveUnfinished() {
		return err
	}
	if a.f.underRoot() {
		return fmt.Errorf("%w (when this is the first start of serve and `session mint` has run since an earlier UTC day: stop serve, "+
			"empty the store, run `session mint` and start serve the same UTC day; docs/key-rotation.md)", err)
	}
	return fmt.Errorf("%w (when this is the first start of serve and `session mint` has run since an earlier UTC day, or the "+
		"move is not finished: with serve stopped, run `session ring show` once for this site (--ring-site) with --wraps proven "+
		"--entries unproven, then start again; docs/key-rotation.md)", err)
}

// The kinds of the counter session_items_skipped_total.
const (
	skippedWrap      = "wrap"
	skippedRingEntry = "ring-entry"
)

// sealFacts and ringFacts report the items that a block skipped: a warning, and the site's counter. st is nil in a command that
// serves no metrics. sealFacts also logs the block's own warnings about a generation, and the refusals that end only with a restart
// (decision 0077). The state of a ring's entry is what the entry says; nothing proves it, so it is in the log for a reader and changes
// no count. now is the time of the limit of those lines; nil is time.Now.
func sealFacts(name string, st *sites.Site, now func() time.Time) func(context.Context, seal.Event) {
	missing := &rotateLines{now: now}
	return func(ctx context.Context, e seal.Event) {
		attrs := []any{"event", e.Action, "site", name, "purpose", e.Purpose, "scope", e.Scope, "generation", e.Generation}
		switch e.Action {
		case seal.EventUntrusted:
			st.ItemSkipped(skippedWrap)
			slog.WarnContext(ctx, "item skipped", append(attrs, "recipient", e.Recipient)...)
		case seal.EventRefuse:
			// The refusal names no scope and no generation: the warning before it did.
			if e.Reason == seal.ReasonRotate && missing.due(e.Purpose) {
				slog.ErrorContext(ctx, needsRestart, "event", e.Action, "site", name, "purpose", e.Purpose, "reason", e.Reason)
			}
		case seal.EventWarning:
			attrs = append(attrs, "reason", e.Reason)
			switch e.Reason {
			case seal.WarningRotate:
				if missing.due(e.Purpose) {
					slog.ErrorContext(ctx, needsRestart, attrs...)
				}
			case seal.WarningPassedOver:
				slog.WarnContext(ctx, passedOver, attrs...)
			case seal.WarningUnfinished:
				slog.WarnContext(ctx, "a rotation of the data keys is not finished: run `session data-keys rotate` (docs/key-rotation.md)", attrs...)
			default:
				slog.WarnContext(ctx, "the generation of a data key is not the expected one", attrs...)
			}
		}
	}
}

// passedOver is the line of a data key that is not used for new values. It says what to do; the rule is atoom's.
const passedOver = "a data key is not used for new values, and session goes on: nothing to do, unless the purpose is session-key or " +
	"lookup-key (docs/key-rotation.md, Rotating the data keys)"

// needsRestart is the line of a server that refuses to seal because the newest data key that it has used is gone from the store. The
// order matters: a rotation by another process does not know which generation this server has used. After an older copy of the store
// neither helps: it holds sessions that were signed out and pairs that were revoked.
const needsRestart = "the newest data key is gone from the store, and this server answers 503 where it needs one: first look why. " +
	"If an older copy of the store was put back, do not rotate: empty the store (docs/choose-installation.md, When the store is lost). " +
	"Otherwise restart ALL servers of the installation, one after the other, and wait until the last old one is gone; then run " +
	"`session data-keys rotate` once (docs/key-rotation.md)"

// rotateLineEvery is how often a server repeats needsRestart for one purpose while it refuses.
const rotateLineEvery = 10 * time.Minute

// rotateLines limits the lines of needsRestart: one for a purpose in rotateLineEvery.
type rotateLines struct {
	now  func() time.Time
	mu   sync.Mutex
	last map[string]time.Time
}

func (l *rotateLines) due(purpose string) bool {
	now := time.Now
	if l.now != nil {
		now = l.now
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := now()
	if last, ok := l.last[purpose]; ok && t.Sub(last) < rotateLineEvery {
		return false
	}
	if l.last == nil {
		l.last = map[string]time.Time{}
	}
	l.last[purpose] = t
	return true
}

func ringFacts(name string, st *sites.Site, next func(context.Context, token.Event)) func(context.Context, token.Event) {
	return func(ctx context.Context, e token.Event) {
		if e.Action == token.EventUntrustedKey {
			st.ItemSkipped(skippedRingEntry)
			slog.WarnContext(ctx, "item skipped", "event", e.Action, "site", name, "purpose", e.Purpose, "kid", e.Kid,
				"state", e.State)
		}
		if next != nil {
			next(ctx, e)
		}
	}
}
