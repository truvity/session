package audit

import (
	"context"
	"errors"

	"github.com/truvity/audit/emitter"

	"github.com/truvity/session/core"
)

// SiteErasure is the offboarding of one site, as `session site erase` reports it (decision 0039, D9): the site whose seal scope
// and store items are gone. It names no subject and no count: the record says that it happened, and who ran it is the command's
// caller, the writer's actor.
type SiteErasure struct {
	Site string
}

// SiteEraseEvent maps an offboarding to the emitter's event: API Activity, activity Other "Site Erase", outcome success. The caller
// is session itself, and the operation is erase.
func (a *Auditor) SiteEraseEvent(e SiteErasure) (emitter.Event, error) {
	if !core.ValidSiteName(e.Site) {
		return emitter.Event{}, errors.New("audit: a site erasure without a site name")
	}
	r := rowOf(ActionSiteErase)
	return emitter.Event{
		Action: emitter.Action{Name: r.Name, ClassUID: r.Class, ActivityID: r.Activities[0].ID, ActivityName: r.Activities[0].Name},
		Status: emitter.StatusSuccess, ProductObject: map[string]any{fieldSite: e.Site}, Caller: Component, Operation: "erase",
	}, nil
}

// EmitSiteErase sends the record of an offboarding and waits until the transport says it is durable: the command that erased a site
// has nothing else to do, and an erasure whose record was not accepted is reported to the person who ran it.
func (a *Auditor) EmitSiteErase(ctx context.Context, e SiteErasure) error {
	ev, err := a.SiteEraseEvent(e)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	return a.e.EmitBlocking(ctx, ev)
}

// SiteEraseRecord builds the record of an offboarding without sending it, for the tests.
func (a *Auditor) SiteEraseRecord(ctx context.Context, e SiteErasure) ([]byte, error) {
	ev, err := a.SiteEraseEvent(e)
	if err != nil {
		return nil, err
	}
	rec, _, err := a.e.Record(ctx, ev)
	return rec, err
}
