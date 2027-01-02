package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/docsexample"
)

// The identity header of docs/examples.md: a person's request to a route of mode identity-header, and the claims that the check
// hands to the signer. The signer of these tests writes the claims as JSON in place of a signed token.
func TestDocsExample(t *testing.T) {
	const issuer = "https://issuer.example.com/realms/corp"
	e := newEnv(t, "storetest", withExchange(&fakeIssuer{}, &fakeSigner{}), func(o *core.Options) {
		o.Rules = core.Rules{Site: "docs", Host: "docs.example.com", Issuers: []core.SiteIssuer{{ID: "corp", Identifier: issuer}},
			Routes: []core.Route{{Name: "reports", Prefix: "/reports/", Mode: core.ModeIdentityHeader, Audience: "reports"}}}
		o.Issuers = map[string]core.Issuer{issuer: &fakeIssuer{}}
	})
	e.clock.t = time.Date(2027, 1, 2, 9, 30, 0, 0, time.UTC)
	id, err := e.core.Create(context.Background(), &core.Record{Subject: "3f1c9a6e-made-up", Issuer: issuer, SID: "sid-1",
		Claims:  core.Claims{Name: "Alex Example", Email: "alex@example.com", Groups: []string{"staff"}},
		IDToken: "id-token", AccessToken: "access-token"}, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	d := e.core.Check(context.Background(), core.Request{Method: http.MethodGet, Host: "docs.example.com", Path: "/reports/q3",
		Header: http.Header{"Cookie": {e.cookie(id)}}})
	if d.Outcome != core.Allow {
		t.Fatalf("outcome %v status %d reason %q", d.Outcome, d.Status, d.Reason)
	}
	var claims bytes.Buffer
	if err := json.Indent(&claims, []byte(d.Set[core.IdentityHeader]), "", "  "); err != nil {
		t.Fatal(err)
	}
	docsexample.Check(t, "identity", claims.String())
}
