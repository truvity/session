package sealedkeys

import (
	"context"
	"time"
)

// EventKind names what happened to the recipients list.
type EventKind string

const (
	// EventListAccepted says a list with a higher version was verified, the seal blocks were re-wrapped to it and its version persisted.
	// It is emitted, as an audit event and as an alert, every time, whatever the change was (record 0046, decision 4).
	EventListAccepted EventKind = "recipients-list-accepted"
	// EventListRefused says a list did not verify; the last good list stays in use and no wrap changed (decision 5). Alert only.
	EventListRefused EventKind = "recipients-list-refused"
	// EventRewrapFailed says a list verified and the re-wrap failed; the version was not advanced and the last good list stays. Alert only.
	EventRewrapFailed EventKind = "recipients-rewrap-failed"
	// EventPersistFailed says the re-wrap completed and the version could not be written; the next start redoes the re-wrap. Alert only.
	EventPersistFailed EventKind = "recipients-version-not-persisted"
	// EventStartRefused says the node has no accepted list at start and does not start (decision 5). Alert only.
	EventStartRefused EventKind = "recipients-start-refused"
	// EventCacheRefused says the node's cached copy of the last good signed list did not verify against the pinned keys, or its
	// version and digest differ from the stored ones, so the node does not start (decisions 5 and 7). Alert only.
	EventCacheRefused EventKind = "recipients-cache-refused"
)

// RecipientRef names a recipient by name and fingerprint: never a key.
type RecipientRef struct {
	Node        string
	Fingerprint string
}

// Event is what the Controller tells the audit and the alert. It carries names, versions and fingerprints, and no key material.
type Event struct {
	Time         time.Time
	Kind         EventKind
	Installation string
	OldVersion   uint64 // 0 when none was accepted before
	NewVersion   uint64 // the version of the list the event is about; 0 when it did not parse
	// PreviousKnown says whether this process held the previous list: it does not right after a restart, where only the version and
	// the digest survive, and Added and Removed are then empty. Recipients is the whole new set in any case.
	PreviousKnown bool
	Added         []RecipientRef
	Removed       []RecipientRef
	Recipients    []RecipientRef
	Reason        string // a short machine word on a refusal: the typed error's name
	Err           string // the error's text, which has no key material
}

// Auditor takes the audit record of a change. The repository's own emitter (internal/audit, core.Auditor) has a fixed table of
// actions, and adding a row is a change of the catalogue that needs the deployment's review (AGENTS.md). The owner decided on
// 2026-12-09 (Q12) that the row of the re-wrap event is added in part 2, the wiring into cmd/session, under that change's deployment
// review and not in this one; until then the driver says its events through this interface.
type Auditor interface {
	Audit(ctx context.Context, e Event) error
}

// Alerter raises an alert. Who is told, and how, is not decided here (record 0046, "Not decided here").
type Alerter interface {
	Alert(ctx context.Context, e Event) error
}
