package audit

import (
	"context"
	"errors"
	"slices"
	"sync"

	"atoom.id/blocks/token"
	"github.com/truvity/audit/emitter"
)

// KeyChange is one change of a signing key's ring, as the token block reports it (token.EventRing), for the action signing-key
// (decision 0038). It names no subject.
type KeyChange struct {
	Site    string
	Purpose string
	Kid     string
	// Change is what happened to the key: joined, activated, retired, dropped, forgotten, revoked or confirmed.
	Change string
	// State is the state the key is in after it: pre_published, active, retiring, dropped or revoked.
	State string
	// Reason is shortcut when the key skipped its lead; empty otherwise.
	Reason string
	// Operation is the token block's call whose write made the change: sign, key_set, verify, reconcile, revoke or
	// confirm_published.
	Operation string
}

// The changes and states a ring reports (atoom's blocks/token).
var (
	keyChanges = []string{token.ChangeJoined, token.ChangeActivated, token.ChangeRetired, token.ChangeDropped, token.ChangeForgotten,
		token.ChangeRevoked, token.ChangeConfirmed}
	keyStates = []string{"pre_published", "active", "retiring", "dropped", "revoked"}
)

// KeyEvent maps a ring change to the emitter's event: API Activity, activity Other "Key Ring", outcome success. The caller is
// session itself (the change is its own act, made by the instance whose write won), and the operation the token block's call.
func (a *Auditor) KeyEvent(k KeyChange) (emitter.Event, error) {
	if k.Site == "" || k.Purpose == "" || k.Kid == "" || !slices.Contains(keyChanges, k.Change) || !slices.Contains(keyStates, k.State) {
		return emitter.Event{}, errors.New("audit: a ring change without its site, purpose, kid, change or state")
	}
	r := rowOf(ActionSigningKey)
	obj := map[string]any{fieldSite: k.Site, fieldPurpose: k.Purpose, fieldKid: k.Kid, fieldChange: k.Change, fieldState: k.State}
	if k.Reason != "" {
		obj[fieldReason] = k.Reason
	}
	op := k.Operation
	if op == "" {
		op = string(token.OpReconcile)
	}
	return emitter.Event{
		Action: emitter.Action{Name: r.Name, ClassUID: r.Class, ActivityID: r.Activities[0].ID, ActivityName: r.Activities[0].Name},
		Status: emitter.StatusSuccess, ProductObject: obj, Caller: Component, Operation: op,
	}, nil
}

// EmitKey sends one ring change, best effort, and it is counted as lost when it fails. It is bounded by the timeout alone: nobody waits
// for it (KeyRing), so the time of the request on whose path the ring changed does not hold here.
func (a *Auditor) EmitKey(ctx context.Context, k KeyChange) error {
	ev, err := a.KeyEvent(k)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.timeout)
	defer cancel()
	return a.e.Emit(ctx, ev)
}

// KeyRecord builds the record of a ring change without sending it, for the tests.
func (a *Auditor) KeyRecord(ctx context.Context, k KeyChange) ([]byte, error) {
	ev, err := a.KeyEvent(k)
	if err != nil {
		return nil, err
	}
	rec, _, err := a.e.Record(ctx, ev)
	return rec, err
}

// KeyRing is the token block's Observe for the action signing-key (decision 0038). The block reports each change of a ring once,
// from the instance whose write made it, on the path of a signature: KeyRing hands the record to the emitter without waiting.
// The block starts, and may change its rings, before the auditor exists (the auditor's pseudonyms are the seal block's), so the
// changes before Attach are kept and sent at Attach.
type KeyRing struct {
	// Lost, when set before the first change, is told of each change whose record the transport did not take.
	Lost func(KeyChange, error)

	site string

	mu      sync.Mutex
	auditor *Auditor
	pending []KeyChange
	// sending is the number of records that are under way; idle is closed when it falls to none, and nil while nobody waits.
	sending int
	idle    chan struct{}
}

// NewKeyRing returns the observer of the rings of a site.
func NewKeyRing(site string) *KeyRing { return &KeyRing{site: site} }

// Observe is token.Options.Observe: a ring change is sent in the background, every other fact is ignored.
func (k *KeyRing) Observe(_ context.Context, e token.Event) {
	if e.Action != token.EventRing {
		return
	}
	c := KeyChange{Site: k.site, Purpose: e.Purpose, Kid: e.Kid, Change: e.Change, State: e.State, Reason: e.Reason, Operation: string(e.Op)}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.auditor == nil {
		k.pending = append(k.pending, c)
		return
	}
	k.send(k.auditor, c)
}

// send emits one change in the background; k.mu is held.
func (k *KeyRing) send(a *Auditor, c KeyChange) {
	k.sending++
	go func() {
		defer k.sent()
		// Best effort: the emitter counts a failure as lost, and its next record carries the total.
		if err := a.EmitKey(context.Background(), c); err != nil && k.Lost != nil {
			k.Lost(c, err)
		}
	}()
}

// Attach names the auditor and sends the changes kept until now.
func (k *KeyRing) Attach(a *Auditor) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.auditor = a
	for _, c := range k.pending {
		k.send(a, c)
	}
	k.pending = nil
}

// sent counts one record as done.
func (k *KeyRing) sent() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.sending--
	if k.sending == 0 && k.idle != nil {
		close(k.idle)
		k.idle = nil
	}
}

// Wait returns when every change handed to the emitter has been sent or lost: a command that exits waits for its records.
func (k *KeyRing) Wait() { _ = k.Flush(context.Background()) }

// Flush is Wait that gives up when ctx ends, with its error: a process that may be frozen after its answer finishes its records
// inside the request (decision 0075). The records that are left go on.
func (k *KeyRing) Flush(ctx context.Context) error {
	k.mu.Lock()
	if k.sending == 0 {
		k.mu.Unlock()
		return nil
	}
	if k.idle == nil {
		k.idle = make(chan struct{})
	}
	idle := k.idle
	k.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
