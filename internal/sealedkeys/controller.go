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
	// ErrCacheRefused says the cached copy of the last good signed list was not used at start: it did not verify against the pinned
	// operator keys, or its version and digest differ from the stored ones (record 0046, decision 7). The cause is wrapped beside it.
	ErrCacheRefused = errors.New("sealedkeys: the cached signed list was refused")
	// ErrCacheMismatch says the cached list verifies but is not the stored one: its version is above the stored version. (A lower
	// version, or the same version with other bytes, is the typed error of package recipients.)
	ErrCacheMismatch = errors.New("sealedkeys: the cached signed list is not the one the version store accepted")
	// errNoCache says there is no stored version or no cached list: the cache has nothing to give. It is not a refusal of a cache.
	errNoCache = errors.New("sealedkeys: no cached signed list")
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

// Start takes the list the node starts with, which the caller read from the list's source (nil when the source had none or was
// unreachable). Record 0046 decision 8 says the list arrives inside the signed site file or the policy bundle; taking it out of that
// file is the wiring of part 2 (cmd/session), and this package gets a recipients.Signed.
//
// A list from the source that verifies is applied as Update applies it (a list above the stored version is re-wrapped to and
// persisted; the stored list itself is taken with no re-wrap and no event), and it wins over the cache. With no list from the source,
// or a list that does not verify, Start falls back to the cached copy of the last good signed list (decision 7). The cache is never a
// trust source: it is used only if it verifies against the pinned operator keys AND its version and digest equal the stored ones. So a
// node starts when the source is unreachable. A cache that fails either check raises an alert and Start refuses. With no list and no
// cache Start refuses with ErrNoAcceptedList, and the node must not run unsealed or on software keys then.
func (c *Controller) Start(ctx context.Context, s *recipients.Signed) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var held *refusal
	if s != nil {
		r, emitErr := c.attempt(ctx, *s)
		if r == nil {
			return emitErr
		}
		held = r // alerted below, once it is known whether the node starts from the cache
	}
	version, cerr := c.fromCache()
	switch {
	case cerr == nil:
		if held != nil {
			return c.emitRefusal(ctx, held.kind, held.version, held.err)
		}
		return nil
	case errors.Is(cerr, errNoCache):
		if held == nil {
			return c.fail(ctx, EventStartRefused, 0, ErrNoAcceptedList)
		}
		err := c.fail(ctx, EventStartRefused, held.version, held.err)
		return fmt.Errorf("%w: %w", ErrNoAcceptedList, err)
	default:
		var alertErr error
		if held != nil {
			alertErr = c.emitRefusal(ctx, held.kind, held.version, held.err)
		}
		kind := EventStartRefused
		if errors.Is(cerr, ErrCacheRefused) {
			kind = EventCacheRefused
		}
		err := c.fail(ctx, kind, version, cerr)
		return errors.Join(fmt.Errorf("%w: %w", ErrNoAcceptedList, err), alertErr)
	}
}

// fromCache puts the cached signed list in force if it is the stored one. It returns errNoCache when there is no stored version or no
// cached list; an error that wraps ErrCacheRefused when the copy does not verify against the pinned keys or does not match the
// stored version and digest; and the store's own error when it cannot be read. Nothing is re-wrapped and no event is made: the list
// is the one the node accepted before, whose re-wrap was done before its version was written. c.mu is held.
func (c *Controller) fromCache() (uint64, error) {
	last, err := c.last()
	if err != nil {
		return 0, err
	}
	if last == nil {
		return 0, errNoCache
	}
	cached, ok, err := c.cfg.Store.Cached()
	if err != nil {
		return last.Version, fmt.Errorf("%w: %w: %w", ErrVersionStore, ErrCacheRefused, err)
	}
	if !ok {
		return last.Version, errNoCache
	}
	// Verify checks the signature against the pinned keys and the list against its installation, then the version and digest against
	// the stored ones: a lower version, or the same version with other bytes, is an error, and v.Same is true only when both are equal.
	v, err := c.cfg.Verifier.Verify(cached, last)
	if err != nil {
		return last.Version, fmt.Errorf("%w: %w", ErrCacheRefused, err)
	}
	if !v.Same {
		return last.Version, fmt.Errorf("%w: %w: cached version %d, stored %d", ErrCacheRefused, ErrCacheMismatch, v.List.Version, last.Version)
	}
	c.current = v
	return last.Version, nil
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

// refusal is a list that was not accepted: what to say and why. Its alert is raised by the caller.
type refusal struct {
	kind    EventKind
	version uint64
	err     error
}

// apply is Update's path; c.mu is held.
func (c *Controller) apply(ctx context.Context, s recipients.Signed) error {
	r, emitErr := c.attempt(ctx, s)
	if r != nil {
		return c.fail(ctx, r.kind, r.version, r.err)
	}
	return emitErr
}

// emitRefusal raises the alert of a refusal and returns only the alert's own error (wrapped in ErrEmit), for the caller that goes on.
func (c *Controller) emitRefusal(ctx context.Context, kind EventKind, version uint64, err error) error {
	if aerr := c.cfg.Alert.Alert(ctx, c.event(kind, version, err)); aerr != nil {
		return fmt.Errorf("%w: alert: %w", ErrEmit, aerr)
	}
	return nil
}

// attempt verifies a list and, if it is a newer one, re-wraps to it and persists it with the signed copy. It returns the refusal, if
// the list was not accepted (no alert is raised here), or the error of an audit or alert that was not delivered for an accepted one.
func (c *Controller) attempt(ctx context.Context, s recipients.Signed) (*refusal, error) {
	last, err := c.last()
	if err != nil {
		return &refusal{EventListRefused, 0, err}, nil
	}
	v, err := c.cfg.Verifier.Verify(s, last)
	if err != nil {
		return &refusal{EventListRefused, 0, err}, nil
	}
	if v.Same {
		c.current = v // the list the node already has: not an event
		return nil, nil
	}
	if err := c.cfg.Rewrap.RewrapRemoveUnlisted(ctx, &v.List); err != nil {
		return &refusal{EventRewrapFailed, v.List.Version, fmt.Errorf("%w: %w", ErrRewrap, err)}, nil
	}
	// The version is written only after the re-wrap completed: a stop in between leaves the old version, and the next start redoes
	// the re-wrap (Rewrapper is idempotent). The signed copy goes in the same record, so the cache and the version never disagree.
	if err := c.cfg.Store.Accept(v.List.Version, v.Digest, s); err != nil {
		return &refusal{EventPersistFailed, v.List.Version, fmt.Errorf("%w: %w", ErrVersionStore, err)}, nil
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
		return nil, fmt.Errorf("%w: %w", ErrEmit, emitErr)
	}
	return nil, nil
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
		{ErrCacheRefused, "cache-refused"},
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
