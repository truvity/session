package core_test

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// The opt-in `bearer.audit: accepted` of an issuer (decision 0040, the decision of 2026-12-08): a record of each accepted bearer of
// that issuer, and nothing for an issuer that did not ask.

// auditCorp turns the opt-in on for the issuer "corp" and leaves the issuer "sluis" as it is.
func auditCorp(r *core.Rules) { r.Issuers[0].BearerAudit = core.BearerAuditAccepted }

// A site without the setting behaves as before: no audit write for an accepted bearer, on any route, of any issuer, and the answer
// is the same as the answer of a site that has the setting.
func TestWithoutTheSettingAnAcceptedBearerWritesNoRecord(t *testing.T) {
	off, on := newBearerKit(t), newBearerKitWith(t, auditCorp)
	ctx := context.Background()
	// token is the case's token, signed by the key of the kit that checks it: each kit has its own.
	cases := map[string]func(k *bearerKit) (string, string){
		"corp, route both": func(k *bearerKit) (string, string) { return "/api/x", k.good(t) },
		"sluis, route both": func(k *bearerKit) (string, string) {
			c := k.claims()
			c["iss"] = jwtIssuer
			return "/api/x", mint(t, k.key, core.BearerTypJWT, c)
		},
		"corp, route robots": func(k *bearerKit) (string, string) {
			c := k.claims()
			c["aud"] = []string{"robots"}
			c["exp"] = k.clock.Now().Add(4 * time.Minute).Unix()
			return "/robots/x", mint(t, k.key, core.BearerTypATJWT, c)
		},
	}
	for name, token := range cases {
		path, tok := token(off)
		d := off.core.Check(ctx, req(http.MethodGet, path, "Authorization", bearerHeader(tok)))
		if d.Outcome != core.Allow || d.Reason != "bearer" {
			t.Fatalf("%s: got %+v", name, d)
		}
		path, tok = token(on)
		if got := on.core.Check(ctx, req(http.MethodGet, path, "Authorization", bearerHeader(tok))); !reflect.DeepEqual(sameAnswer(d), sameAnswer(got)) {
			t.Errorf("%s: the setting changed the answer\n%+v\n%+v", name, sameAnswer(d), sameAnswer(got))
		}
	}
	if evs := off.audit.Events(); len(evs) != 0 {
		t.Fatalf("an accepted bearer wrote %+v with no setting", evs)
	}
	if n := off.core.Metrics().Checks("allow/bearer"); n != 3 {
		t.Fatalf("allow/bearer counted %d", n)
	}
	if off.core.Metrics().AuditDropped() != 0 {
		t.Fatal("an audit write was tried")
	}
}

// sameAnswer is a decision without the identity header's value, which carries a fresh jti and iat for each signing.
func sameAnswer(d core.Decision) core.Decision {
	set := map[string]string{}
	for k, v := range d.Set {
		set[k] = v
	}
	if _, ok := set[core.IdentityHeader]; ok {
		set[core.IdentityHeader] = "signed"
	}
	d.Set = set
	return d
}

// With the setting, each accepted bearer of that issuer is one record: the members of a refusal's, no reason, no token. Another
// issuer of the same site, with no setting, writes none.
func TestAnAcceptedBearerOfAnOptedInIssuerIsOneRecordEach(t *testing.T) {
	k := newBearerKitWith(t, auditCorp)
	ctx := context.Background()
	tok := k.good(t)
	for range 3 {
		if d := k.core.Check(ctx, req(http.MethodGet, "/api/x", "Authorization", bearerHeader(tok))); d.Outcome != core.Allow {
			t.Fatalf("got %+v", d)
		}
	}
	evs := k.audit.Events()
	if len(evs) != 3 {
		t.Fatalf("events %+v, want one for each request: no sampling", evs)
	}
	for _, e := range evs {
		if e.Kind != core.EventBearer || e.Reason != "" || e.Subject != "alice" || e.Issuer != corpIssuer || e.Route != "both" ||
			e.Client != "robot-1" || e.JTI != "tok-1" || e.Site != "docs" || e.Audience != "" || e.PolicyDigest != "" {
			t.Fatalf("event %+v", e)
		}
		if strings.Contains(e.Subject+e.Issuer+e.Route+e.Client+e.JTI, "eyJ") {
			t.Fatalf("the event carries the token: %+v", e)
		}
	}
	// The metric still counts each one.
	if n := k.core.Metrics().Checks("allow/bearer"); n != 3 {
		t.Fatalf("allow/bearer counted %d", n)
	}
	// The issuer with no setting: its accepted bearer writes nothing.
	c := k.claims()
	c["iss"] = jwtIssuer
	if d := k.core.Check(ctx, req(http.MethodGet, "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypJWT, c)))); d.Outcome != core.Allow {
		t.Fatalf("got %+v", d)
	}
	if got := len(k.audit.Events()); got != 3 {
		t.Fatalf("the issuer with no setting wrote a record: %d events", got)
	}
}

// A refused bearer keeps its record, with the setting or without: one event, status failure, the closed reason.
func TestARefusedBearerIsTheSameWithTheSetting(t *testing.T) {
	k := newBearerKitWith(t, auditCorp)
	c := k.claims()
	c["aud"] = []string{"somewhere-else"}
	e := k.refused(t, req(http.MethodGet, "/api/x", "Authorization", bearerHeader(mint(t, k.key, core.BearerTypATJWT, c))), "audience")
	if e.Subject != "alice" || e.Client != "robot-1" || e.JTI != "tok-1" {
		t.Fatalf("event %+v", e)
	}
	k.refused(t, req(http.MethodGet, "/api/x", "Authorization", bearerHeader(mint(t, k.other, core.BearerTypATJWT, k.claims()))), "signature")
}

// A token that the policy denies is a denial, the record of `denied`, and no accepted bearer: no record of success.
func TestAPolicyDeniedBearerIsNotRecordedAsAccepted(t *testing.T) {
	pol := &recordingPolicy{}
	k := newBearerKitWith(t, auditCorp)
	rules := bearerRules()
	auditCorp(&rules)
	c, err := core.New(core.Options{Rules: rules, Items: k.items, Seal: k.seal, Policy: pol, Identity: &fakeSigner{}, Audit: k.audit,
		Now: k.clock.Now, Bearer: map[string]core.BearerVerifier{corpIssuer: k.verifier}})
	if err != nil {
		t.Fatal(err)
	}
	if d := c.Check(context.Background(), req(http.MethodGet, "/api/x", "Authorization", bearerHeader(k.good(t)))); d.Status != 403 {
		t.Fatalf("got %+v", d)
	}
	if evs := k.audit.Events(); len(evs) != 1 || evs[0].Kind != core.EventDenied {
		t.Fatalf("events %+v", evs)
	}
	pol.allow = true
	if d := c.Check(context.Background(), req(http.MethodGet, "/api/x", "Authorization", bearerHeader(k.good(t)))); d.Outcome != core.Allow {
		t.Fatalf("got %+v", d)
	}
	if evs := k.audit.Events(); len(evs) != 2 || evs[1].Kind != core.EventBearer || evs[1].Reason != "" {
		t.Fatalf("events %+v", evs)
	}
}

// The record does not decide the request: when the Auditor refuses it the bearer is still let in, and the drop is counted, as
// for every other event the check emits.
func TestARecordThatCannotBeWrittenDoesNotChangeTheAnswer(t *testing.T) {
	k := newBearerKitWith(t, auditCorp)
	k.audit.fail = true
	d := k.core.Check(context.Background(), req(http.MethodGet, "/api/x", "Authorization", bearerHeader(k.good(t))))
	if d.Outcome != core.Allow || d.Reason != "bearer" {
		t.Fatalf("got %+v", d)
	}
	if k.core.Metrics().AuditDropped() != 1 {
		t.Fatalf("dropped %d", k.core.Metrics().AuditDropped())
	}
}
