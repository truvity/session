package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/truvity/audit/emitter"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
)

// The catalogue as a writer reads it (audit's AuditCatalogue): the one item, with the release, the policy, the names of the
// actions and the schemas.
type catalogueDoc map[string]struct {
	Release string   `json:"release"`
	Policy  int      `json:"policy"`
	Actions []string `json:"actions"`
	Schemas []struct {
		Name string `json:"name"`
		JSON string `json:"json"`
	} `json:"schemas"`
}

// actionRE is audit's rule for an action name: two or more words joined by dots, a hyphen only inside a word.
var actionRE = regexp.MustCompile(`^[a-z][a-z0-9_]*(-[a-z0-9_]+)*(\.[a-z][a-z0-9_]*(-[a-z0-9_]+)*)+$`)

func TestTheCommittedCatalogueIsTheTables(t *testing.T) {
	want, err := audit.Catalogue(audit.CatalogueRelease)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(audit.CatalogueFile)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is not what the table makes: run `just catalogue` and commit it", audit.CatalogueFile)
	}
	again, err := audit.Catalogue(audit.CatalogueRelease)
	if err != nil || !bytes.Equal(again, want) {
		t.Fatal("the catalogue is not the same bytes twice")
	}
}

func TestTheCatalogueRefusesAReleaseThatIsNotAVersion(t *testing.T) {
	for _, r := range []string{"", "v0.1.0", "0.1", "latest"} {
		if _, err := audit.Catalogue(r); err == nil {
			t.Errorf("%q: made a catalogue", r)
		}
	}
	b, err := audit.Catalogue("1.2.3-rc.1")
	if err != nil {
		t.Fatal(err)
	}
	var doc catalogueDoc
	if err := json.Unmarshal(b, &doc); err != nil || doc["default"].Release != "1.2.3-rc.1" {
		t.Fatalf("release: %v %v", err, doc)
	}
}

// The catalogue is what audit's loader accepts: the members audit names and no other, the release a semantic version, the policy
// at least 1, each action once and a dotted name with the product first, and the schemas the shared definitions and one document
// for each action and nothing else.
func TestTheCatalogueHasTheShapeOfAuditsAuditCatalogue(t *testing.T) {
	b, err := audit.Catalogue(audit.CatalogueRelease)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	item := raw[audit.CatalogueItem]
	if len(raw) != 1 || len(item) != 4 {
		t.Fatalf("items %d, members %d", len(raw), len(item))
	}
	for _, m := range []string{"release", "policy", "actions", "schemas"} {
		if _, ok := item[m]; !ok {
			t.Errorf("no member %q (and no table, no action_meters)", m)
		}
	}
	var doc catalogueDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	it := doc[audit.CatalogueItem]
	if it.Policy < 1 {
		t.Errorf("policy %d", it.Policy)
	}
	if got := strings.Join(it.Actions, " "); got != "session.back-channel-logout session.bearer session.denied session.logout session.refresh "+
		"session.sign-in session.signing-key session.site-erase session.token-exchange" {
		t.Errorf("actions: %s", got)
	}
	names := map[string]bool{}
	for _, s := range it.Schemas {
		if names[s.Name] || !strings.HasPrefix(strings.TrimLeft(s.JSON, " \t\r\n"), "{") || !json.Valid([]byte(s.JSON)) {
			t.Errorf("schema %q: listed twice or not a JSON object", s.Name)
		}
		names[s.Name] = true
	}
	if !names[audit.DefsFile] || len(names) != len(it.Actions)+1 {
		t.Errorf("schemas: %d, want the definitions and %d actions", len(names), len(it.Actions))
	}
	for _, a := range it.Actions {
		if !actionRE.MatchString(a) || !strings.HasPrefix(a, audit.Product+".") {
			t.Errorf("action %q is not a dotted name of the product", a)
		}
		if !names[a+".schema.json"] {
			t.Errorf("action %q has no schema", a)
		}
	}
}

// A writer that knows only the catalogue's bytes can check every record session makes: the table it builds from the catalogue's
// schemas accepts each action, and each record validates against the schema of its action. The catalogue holds no rows, so the
// rows are the code's.
func TestEveryRecordValidatesAgainstTheCatalogueAlone(t *testing.T) {
	b, err := audit.Catalogue(audit.CatalogueRelease)
	if err != nil {
		t.Fatal(err)
	}
	var doc catalogueDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if len(doc) != 1 {
		t.Fatalf("items: %d", len(doc))
	}
	it, ok := doc[audit.CatalogueItem]
	if !ok {
		t.Fatal("no item default")
	}
	if it.Policy != emitter.PolicyVersion {
		t.Fatalf("policy %d", it.Policy)
	}
	files := map[string]string{}
	for _, s := range it.Schemas {
		files[s.Name] = s.JSON
	}
	if err := emitter.CheckPolicy(files); err != nil {
		t.Fatal(err)
	}
	code, err := audit.Table()
	if err != nil {
		t.Fatal(err)
	}
	var rows []emitter.Row
	for _, name := range it.Actions {
		r, ok := code.Row(name)
		if !ok {
			t.Fatalf("the catalogue names %q, which is no row of the table", name)
		}
		rows = append(rows, r)
	}
	table, err := emitter.NewTable(rows, files)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(table.Names(), " "), strings.Join(code.Names(), " "); got != want {
		t.Fatalf("actions: %s, the table's: %s", got, want)
	}

	a := newAuditor(t, &syncBuffer{}, nil)
	for _, e := range []core.Event{
		{Kind: core.EventSignIn, Subject: subject, Issuer: issuer},
		{Kind: core.EventSignInFailed, Issuer: issuer, Reason: "state"},
		{Kind: core.EventLogout, Subject: subject, Issuer: issuer},
		{Kind: core.EventBackChannelLogout, Issuer: issuer, Reason: "signature"},
		{Kind: core.EventDenied, Subject: subject, Issuer: issuer, Route: "/api/", Reason: "forbidden", PolicyDigest: digest},
		{Kind: core.EventExchange, Subject: subject, Issuer: issuer, Audience: "https://billing.example.com"},
		{Kind: core.EventRefreshFailed, Subject: subject, Issuer: issuer, Reason: "invalid_grant"},
		{Kind: core.EventBearer, Issuer: issuer, Route: "/api/", Reason: "signature"},
		{Kind: core.EventBearer, Subject: subject, Issuer: issuer, Route: "/api/", Client: "robot-1", JTI: "tok-1", Reason: "expired"},
		{Kind: core.EventBearer, Subject: subject, Issuer: issuer, Route: "/api/", Client: "robot-1", JTI: "tok-1"},
	} {
		e.Site = "docs"
		rec, err := a.Record(context.Background(), e)
		if err != nil {
			t.Fatalf("%s: %v", e.Kind, err)
		}
		if err := table.Validate(rec); err != nil {
			t.Errorf("%s: the catalogue refuses the record: %v", e.Kind, err)
		}
	}
	rec, err := a.SiteEraseRecord(context.Background(), audit.SiteErasure{Site: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	if err := table.Validate(rec); err != nil {
		t.Errorf("site-erase: the catalogue refuses the record: %v", err)
	}
	for _, k := range []audit.KeyChange{
		{Site: "docs", Purpose: "identity-header", Kid: "arn:aws:kms:eu-west-1:000000000000:key/k#ab", Change: "joined", State: "active",
			Reason: "shortcut", Operation: "reconcile"},
		{Site: "docs", Purpose: "client-assertion", Kid: "kid-1", Change: "revoked", State: "revoked", Operation: "revoke"},
	} {
		rec, err := a.KeyRecord(context.Background(), k)
		if err != nil {
			t.Fatalf("%s: %v", k.Change, err)
		}
		if err := table.Validate(rec); err != nil {
			t.Errorf("%s: the catalogue refuses the record: %v", k.Change, err)
		}
	}
}
