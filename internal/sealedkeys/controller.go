package sealedkeys

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/truvity/session/internal/sealedkeys/recipients"
)

var (
	// ErrNoAcceptedList says the node has no verified list to run with, so it does not start. It never runs unsealed (record 0046,
	// decision 5). The error of the list that failed, if there was one, is wrapped beside it.
	ErrNoAcceptedList = errors.New("sealedkeys: no accepted recipients list: start refused")
	// ErrNotStarted says Update was called before a successful Start.
	ErrNotStarted = errors.New("sealedkeys: the controller was not started")
	// ErrRewrap says the re-wrap failed. The version was not advanced and the last good list stays.
	ErrRewrap = errors.New("sealedkeys: the re-wrap failed")
	// ErrVersionStore says the version store could not be read or written.
	ErrVersionStore = errors.New("sealedkeys: the version store failed")
	// ErrEmit says a list was accepted (or refused) as reported, and an audit or alert event could not be delivered. The state is as the
	// event says; the error is there so that the caller does not take a silent alert for a sent one.
	ErrEmit = errors.New("sealedkeys: an audit or alert event was not delivered")
)

// Config is the Controller's dependencies. All are required except Now.
type Config struct {
	Verifier *recipients.Verifier
	Store    VersionStore
	Rewrap   Rewrapper
	Audit    Auditor
	Alert    Alerter
	Now      func() time.Time // nil is time.Now
}

// Controller applies the signed recipients list (record 0046): it verifies each list, re-wraps on a newer one, persists the version
// after the re-wrap, and says what happened. It holds the last good list in memory for as long as the process runs.
type Controller struct {
	cfg Config

	mu      sync.Mutex
	current *recipients.Verified // nil until Start succeeded
}

// New returns a Controller, or an error for a missing dependency.
func New(cfg Config) (*Controller, error) {
	if cfg.Verifier == nil || cfg.Store == nil || cfg.Rewrap == nil || cfg.Audit == nil || cfg.Alert == nil {
		return nil, errors.New("sealedkeys: the verifier, the version store, the rewrapper, the auditor and the alerter are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Controller{cfg: cfg}, nil
}

// Current returns the last good list, or false before a successful Start.
func (c *Controller) Current() (recipients.List, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil {
		return recipients.List{}, false
	}
	return c.current.List, true
}

// Start takes the list the node starts with, which the caller read from the list's source (nil when the source had none). The node
// has no list in memory at start, so a list is needed even when a version was accepted before: the store keeps a version and a
// digest, not the list. Start refuses with ErrNoAcceptedList when it has no list that verifies, whatever the store says, and the
// node must not run unsealed or on software keys then. A list newer than the stored version is applied as Update applies it; the
// stored list itself (same version, same bytes) is taken without a re-wrap and without an event.
func (c *Controller) Start(ctx context.Context, s *recipients.Signed) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s == nil {
		return c.refuseStart(ctx, 0, ErrNoAcceptedList)
	}
	if err := c.apply(ctx, *s); err != nil {
		if c.current == nil {
			return fmt.Errorf("%w: %w", ErrNoAcceptedList, err)
		}
		return err
	}
	return nil
}

// Update takes a list that arrived while the node runs. A list that fails any check changes nothing: the last good list stays, an
// alert is raised and the typed error of package recipients is returned. A list that verifies with a higher version is re-wrapped to,
// then its version is persisted, then the audit event and the alert are emitted, every time.
func (c *Controller) Update(ctx context.Context, s recipients.Signed) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil {
		return ErrNotStarted
	}
	return c.apply(ctx, s)
}

func (c *Controller) refuseStart(ctx context.Context, version uint64, err error) error {
	e := c.event(EventStartRefused, version, err)
	if aerr := c.cfg.Alert.Alert(ctx, e); aerr != nil {
		return errors.Join(err, fmt.Errorf("%w: %w", ErrEmit, aerr))
	}
	return err
}

// apply is Start's and Update's one path; c.mu is held.
func (c *Controller) apply(ctx context.Context, s recipients.Signed) error {
	starting := c.current == nil
	last, err := c.last()
	if err != nil {
		return c.fail(ctx, EventListRefused, 0, err)
	}
	v, err := c.cfg.Verifier.Verify(s, last)
	if err != nil {
		kind := EventListRefused
		if starting {
			kind = EventStartRefused
		}
		return c.fail(ctx, kind, 0, err)
	}
	if v.Same {
		c.current = v // the list the node already has: not an event
		return nil
	}
	if err := c.cfg.Rewrap.RewrapRemoveUnlisted(ctx, &v.List); err != nil {
		return c.fail(ctx, EventRewrapFailed, v.List.Version, fmt.Errorf("%w: %w", ErrRewrap, err))
	}
	// The version is written only after the re-wrap completed: a stop in between leaves the old version, and the next start redoes
	// the re-wrap (Rewrapper is idempotent).
	if err := c.cfg.Store.Accept(v.List.Version, v.Digest); err != nil {
		return c.fail(ctx, EventPersistFailed, v.List.Version, fmt.Errorf("%w: %w", ErrVersionStore, err))
	}
	e := c.change(v, last)
	c.current = v
	var emitErr error
	if err := c.cfg.Audit.Audit(ctx, e); err != nil {
		emitErr = errors.Join(emitErr, fmt.Errorf("audit: %w", err))
	}
	if err := c.cfg.Alert.Alert(ctx, e); err != nil {
		emitErr = errors.Join(emitErr, fmt.Errorf("alert: %w", err))
	}
	if emitErr != nil {
		return fmt.Errorf("%w: %w", ErrEmit, emitErr)
	}
	return nil
}

func (c *Controller) last() (*recipients.Last, error) {
	version, digest, ok, err := c.cfg.Store.Last()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVersionStore, err)
	}
	if !ok {
		return nil, nil
	}
	return &recipients.Last{Version: version, Digest: digest}, nil
}

// fail raises the alert for a refusal and returns the error, with the alert's own error beside it if it was not delivered.
func (c *Controller) fail(ctx context.Context, kind EventKind, version uint64, err error) error {
	if aerr := c.cfg.Alert.Alert(ctx, c.event(kind, version, err)); aerr != nil {
		return errors.Join(err, fmt.Errorf("%w: alert: %w", ErrEmit, aerr))
	}
	return err
}

func (c *Controller) event(kind EventKind, version uint64, err error) Event {
	e := Event{Time: c.cfg.Now().UTC(), Kind: kind, Installation: c.cfg.Verifier.Installation(), NewVersion: version, Reason: reason(err), Err: err.Error()}
	if c.current != nil {
		e.OldVersion = c.current.List.Version
	}
	return e
}

// change is the event of an accepted list: the versions, and the recipients added and removed against the list this process held.
func (c *Controller) change(v *recipients.Verified, last *recipients.Last) Event {
	e := Event{
		Time: c.cfg.Now().UTC(), Kind: EventListAccepted, Installation: v.List.Installation,
		NewVersion: v.List.Version, Recipients: refs(v.List.Recipients),
	}
	if last != nil {
		e.OldVersion = last.Version
	}
	if c.current != nil {
		e.PreviousKnown = true
		e.Added, e.Removed = diff(c.current.List.Recipients, v.List.Recipients)
	} else if last == nil {
		e.PreviousKnown = true // nothing before it: everything is added
		e.Added = e.Recipients
	}
	return e
}

func refs(rs []recipients.Recipient) []RecipientRef {
	out := make([]RecipientRef, 0, len(rs))
	for _, r := range rs {
		out = append(out, RecipientRef{Node: r.Node, Fingerprint: r.Fingerprint})
	}
	return out
}

// diff compares by fingerprint: a node that changed its card is one removed and one added.
func diff(old, cur []recipients.Recipient) (added, removed []RecipientRef) {
	has := func(rs []recipients.Recipient, fp string) bool {
		for _, r := range rs {
			if r.Fingerprint == fp {
				return true
			}
		}
		return false
	}
	for _, r := range cur {
		if !has(old, r.Fingerprint) {
			added = append(added, RecipientRef{Node: r.Node, Fingerprint: r.Fingerprint})
		}
	}
	for _, r := range old {
		if !has(cur, r.Fingerprint) {
			removed = append(removed, RecipientRef{Node: r.Node, Fingerprint: r.Fingerprint})
		}
	}
	return added, removed
}

// reason is the machine word of an error for an event.
func reason(err error) string {
	for _, c := range []struct {
		err  error
		word string
	}{
		{recipients.ErrBadSignature, "bad-signature"},
		{recipients.ErrUnknownSigner, "unknown-signer"},
		{recipients.ErrWrongInstallation, "wrong-installation"},
		{recipients.ErrVersionRollback, "version-rollback"},
		{recipients.ErrSameVersionOtherBytes, "same-version-other-bytes"},
		{recipients.ErrFingerprintMismatch, "fingerprint-mismatch"},
		{recipients.ErrNotP384, "not-p384"},
		{recipients.ErrMalformed, "malformed"},
		{ErrNoAcceptedList, "no-accepted-list"},
		{ErrRewrap, "rewrap-failed"},
		{ErrVersionStore, "version-store"},
	} {
		if errors.Is(err, c.err) {
			return c.word
		}
	}
	return "error"
}
