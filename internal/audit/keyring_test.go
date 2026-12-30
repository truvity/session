package audit_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"atoom.id/blocks/token"

	"github.com/truvity/session/internal/audit"
)

// Decision 0038: each change of a ring is one record of the action signing-key: API Activity, activity Other "Key Ring", outcome
// success, the product object with the site, the purpose, the kid, the change, the state and the reason, and never a subject.
func TestARingChangeIsASigningKeyRecord(t *testing.T) {
	a := newAuditor(t, &syncBuffer{}, nil)
	table, err := audit.Table()
	if err != nil {
		t.Fatal(err)
	}
	k := audit.KeyChange{Site: "docs", Purpose: "identity-header", Kid: "arn:aws:kms:eu-west-1:000000000000:key/k#0123", Change: token.ChangeJoined,
		State: "active", Reason: token.ReasonShortcut, Operation: string(token.OpReconcile)}
	b, err := a.KeyRecord(context.Background(), k)
	if err != nil {
		t.Fatal(err)
	}
	if err := table.Validate(b); err != nil {
		t.Fatalf("the schema refuses the record: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if at(m, "metadata", "event_code") != "session.signing-key" || at(m, "class_uid") != 6003.0 || at(m, "activity_id") != 99.0 ||
		at(m, "activity_name") != "Key Ring" || at(m, "status_id") != 1.0 {
		t.Fatalf("action: %s", b)
	}
	if at(m, "api", "operation") != "reconcile" || at(m, "src_endpoint", "name") != "session" {
		t.Fatalf("api: %s", b)
	}
	obj, _ := at(m, "unmapped", "session").(map[string]any)
	for f, v := range map[string]string{"site": "docs", "purpose": "identity-header", "kid": k.Kid, "change": "joined", "state": "active", "reason": "shortcut"} {
		if obj[f] != v {
			t.Errorf("%s: %v", f, obj[f])
		}
	}
	if m["user"] != nil || m["resources"] != nil || m["status_code"] != nil {
		t.Fatalf("a subject or a failure in the record: %s", b)
	}
	// Without a reason the member is absent, and the record still validates.
	k.Reason, k.Change, k.State = "", token.ChangeRetired, "retiring"
	if b, err = a.KeyRecord(context.Background(), k); err != nil {
		t.Fatal(err)
	}
	if err := table.Validate(b); err != nil || strings.Contains(string(b), `"reason"`) {
		t.Fatalf("%v: %s", err, b)
	}
	// A change without its facts, or of a kind the ring does not report, is refused.
	for _, bad := range []audit.KeyChange{
		{Purpose: "identity-header", Kid: "k", Change: "joined", State: "active"},
		{Site: "docs", Kid: "k", Change: "joined", State: "active"},
		{Site: "docs", Purpose: "identity-header", Change: "joined", State: "active"},
		{Site: "docs", Purpose: "identity-header", Kid: "k", Change: "rotated", State: "active"},
		{Site: "docs", Purpose: "identity-header", Kid: "k", Change: "joined", State: "signing"},
	} {
		if _, err := a.KeyEvent(bad); err == nil {
			t.Errorf("%+v: accepted", bad)
		}
	}
	// The schema refuses a subject in a signing-key record.
	var withUser map[string]any
	_ = json.Unmarshal(b, &withUser)
	withUser["unmapped"].(map[string]any)["session"].(map[string]any)["subject"] = "alice"
	nb, _ := json.Marshal(withUser)
	if err := table.Validate(nb); err == nil {
		t.Fatal("the schema took a member it does not name")
	}
	var missing map[string]any
	_ = json.Unmarshal(b, &missing)
	delete(missing["unmapped"].(map[string]any)["session"].(map[string]any), "kid")
	nb, _ = json.Marshal(missing)
	if err := table.Validate(nb); err == nil {
		t.Fatal("the schema took a record without its kid")
	}
}

// KeyRing keeps the changes a ring makes before the auditor exists and sends them at Attach; after it, each change is sent in the
// background. It sends only the ring's facts.
func TestTheKeyRingSendsEachChangeOnce(t *testing.T) {
	buf := &syncBuffer{}
	a := newAuditor(t, buf, nil)
	kr := audit.NewKeyRing("docs")
	ctx := context.Background()
	kr.Observe(ctx, token.Event{Action: token.EventRing, Op: token.OpReconcile, Purpose: "client-assertion", Kid: "kid-a", Change: token.ChangeJoined,
		State: "active", Reason: token.ReasonShortcut})
	kr.Observe(ctx, token.Event{Action: token.EventSign, Op: token.OpSign, Purpose: "client-assertion", Kid: "kid-a"})
	kr.Observe(ctx, token.Event{Action: token.EventRefuse, Op: token.OpSign, Purpose: "client-assertion", Reason: "ring"})
	kr.Wait()
	if got := strings.TrimSpace(strings.Join(buf.lines(), "")); got != "" {
		t.Fatalf("sent before Attach: %s", got)
	}
	kr.Attach(a)
	kr.Observe(ctx, token.Event{Action: token.EventRing, Op: token.OpRevoke, Purpose: "client-assertion", Kid: "kid-a", Change: token.ChangeRevoked,
		State: "revoked"})
	kr.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for len(buf.lines()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	lines := buf.lines()
	if len(lines) != 2 {
		t.Fatalf("records: %d: %v", len(lines), lines)
	}
	changes := map[string]bool{}
	for _, l := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		changes[at(m, "unmapped", "session", "change").(string)] = true
	}
	if !changes["joined"] || !changes["revoked"] {
		t.Fatalf("changes: %v", changes)
	}
}

// A record that the transport does not take is told to Lost, once for each change, those kept until Attach included.
func TestTheKeyRingTellsOfEachLostRecord(t *testing.T) {
	a := newAuditor(t, failingWriter{}, nil)
	kr := audit.NewKeyRing("docs")
	var mu sync.Mutex
	lost := map[string]bool{}
	kr.Lost = func(c audit.KeyChange, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err == nil || c.Site != "docs" || c.Purpose != "client-assertion" || lost[c.Change] {
			t.Errorf("lost: %+v: %v", c, err)
		}
		lost[c.Change] = true
	}
	ctx := context.Background()
	kr.Observe(ctx, token.Event{Action: token.EventRing, Op: token.OpReconcile, Purpose: "client-assertion", Kid: "kid-a", Change: token.ChangeJoined, State: "active"})
	kr.Attach(a)
	kr.Observe(ctx, token.Event{Action: token.EventRing, Op: token.OpRevoke, Purpose: "client-assertion", Kid: "kid-a", Change: token.ChangeRevoked, State: "revoked"})
	kr.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(lost) != 2 || !lost[token.ChangeJoined] || !lost[token.ChangeRevoked] {
		t.Fatalf("lost: %v", lost)
	}
}

// Decision 0039, D9: the offboarding of a site is one record of the action site-erase: API Activity, activity Other "Site Erase",
// outcome success, the product object with the site only, and never a subject.
func TestASiteErasureIsASiteEraseRecord(t *testing.T) {
	a := newAuditor(t, &syncBuffer{}, nil)
	table, err := audit.Table()
	if err != nil {
		t.Fatal(err)
	}
	b, err := a.SiteEraseRecord(context.Background(), audit.SiteErasure{Site: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	if err := table.Validate(b); err != nil {
		t.Fatalf("the schema refuses the record: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if at(m, "metadata", "event_code") != "session.site-erase" || at(m, "class_uid") != 6003.0 || at(m, "activity_id") != 99.0 ||
		at(m, "activity_name") != "Site Erase" || at(m, "status_id") != 1.0 || at(m, "api", "operation") != "erase" {
		t.Fatalf("action: %s", b)
	}
	obj, _ := at(m, "unmapped", "session").(map[string]any)
	if obj["site"] != "docs" || len(obj) != 1 || m["user"] != nil || m["resources"] != nil {
		t.Fatalf("the product object or a subject: %s", b)
	}
	for _, bad := range []string{"", "Docs", "a/b", strings.Repeat("a", 33)} {
		if _, err := a.SiteEraseEvent(audit.SiteErasure{Site: bad}); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}
