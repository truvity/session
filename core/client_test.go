package core_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/truvity/session/core"
)

// Which client is calling (decision 0058): the identity header names it for a bearer, and a route may list the clients it takes.

const agentDoc = "https://clients.example.test/agent.json"

// identityOf is the identity header of an allow answer, as the fake signer of these tests writes it: the claims in JSON.
func identityOf(t *testing.T, d core.Decision) map[string]any {
	t.Helper()
	if d.Outcome != core.Allow {
		t.Fatalf("not allowed: %+v", d)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(d.Set[core.IdentityHeader]), &m); err != nil {
		t.Fatalf("identity header %q: %v", d.Set[core.IdentityHeader], err)
	}
	return m
}

func (k *bearerKit) call(t *testing.T, claims map[string]any, h ...string) core.Decision {
	t.Helper()
	tok := mint(t, k.key, core.BearerTypATJWT, claims)
	return k.core.Check(context.Background(), req("GET", "/api/x", append([]string{"Authorization", bearerHeader(tok)}, h...)...))
}

func (k *bearerKit) with(set map[string]any) map[string]any {
	c := k.claims()
	delete(c, "client_id")
	for name, v := range set {
		c[name] = v
	}
	return c
}

func TestTheIdentityHeaderNamesTheClientOfABearer(t *testing.T) {
	k := newBearerKit(t)
	long := "https://clients.example.test/" + strings.Repeat("a", 300)
	for name, c := range map[string]struct {
		claims map[string]any
		want   any // nil is no claim
	}{
		"client_id":                {map[string]any{"client_id": agentDoc}, agentDoc},
		"a long document URL":      {map[string]any{"client_id": long, "azp": long}, long},
		"azp without client_id":    {map[string]any{"azp": "cli"}, "cli"},
		"client_id before azp":     {map[string]any{"client_id": "one", "azp": "two"}, "one"},
		"neither":                  {nil, nil},
		"client_id not a string":   {map[string]any{"client_id": 7, "azp": "cli"}, nil},
		"client_id empty":          {map[string]any{"client_id": "", "azp": "cli"}, nil},
		"client_id over the bound": {map[string]any{"client_id": strings.Repeat("a", core.MaxClientID+1), "azp": "cli"}, nil},
	} {
		c.claims = k.with(c.claims)
		c.claims["jti"] = name // each case its own token, so no header is reused
		got := identityOf(t, k.call(t, c.claims))
		if got[core.ClientIDClaim] != c.want {
			t.Errorf("%s: client_id %v, want %v", name, got[core.ClientIDClaim], c.want)
		}
	}
}

// A browser's identity header never has the claim, and a caller cannot put a header of its own past the check.
func TestABrowserHasNoClientAndACallerCannotSpoofOne(t *testing.T) {
	k := newBearerKit(t)
	id := k.signIn(t, "alice", "sid-1", "staff")
	d := k.core.Check(context.Background(), req("GET", "/api/x", "Cookie", k.core.CookieName()+"="+id,
		"X-Session-Identity", `{"client_id":"`+agentDoc+`"}`))
	if got := identityOf(t, d); got[core.ClientIDClaim] != nil {
		t.Fatalf("a browser's header names a client: %v", got)
	}
	d = k.call(t, k.with(map[string]any{"client_id": "cli"}), "X-Session-Identity", `{"client_id":"`+agentDoc+`"}`)
	if got := identityOf(t, d); got[core.ClientIDClaim] != "cli" {
		t.Fatalf("the caller's header passed: %v", got)
	}
}

func listed(r *core.Rules) { r.Routes[0].Bearer.Clients = []string{agentDoc, "robot-cli"} }

func TestARouteTakesOnlyItsListedClients(t *testing.T) {
	k := newBearerKitWith(t, listed)
	for name, c := range map[string]struct {
		claims map[string]any
		ok     bool
	}{
		"the document":                 {map[string]any{"client_id": agentDoc}, true},
		"a plain id":                   {map[string]any{"client_id": "robot-cli"}, true},
		"azp alone":                    {map[string]any{"azp": "robot-cli"}, true},
		"both the same":                {map[string]any{"client_id": "robot-cli", "azp": "robot-cli"}, true},
		"another client":               {map[string]any{"client_id": "robot-1"}, false},
		"no client":                    {nil, false},
		"a prefix of one":              {map[string]any{"client_id": "robot-cl"}, false},
		"another case":                 {map[string]any{"client_id": "Robot-CLI"}, false},
		"a slash more":                 {map[string]any{"client_id": agentDoc + "/"}, false},
		"listed azp, other client_id":  {map[string]any{"client_id": "robot-1", "azp": "robot-cli"}, false},
		"listed client_id, other azp":  {map[string]any{"client_id": "robot-cli", "azp": "robot-1"}, false},
		"client_id a list, listed azp": {map[string]any{"client_id": []string{"robot-cli"}, "azp": "robot-cli"}, false},
		"client_id null, listed azp":   {map[string]any{"client_id": nil, "azp": "robot-cli"}, false},
		"client_id empty, listed azp":  {map[string]any{"client_id": "", "azp": "robot-cli"}, false},
	} {
		claims := k.with(c.claims)
		claims["jti"] = name
		before := len(k.audit.Events())
		d := k.call(t, claims)
		events := k.audit.Events()[before:]
		if c.ok {
			if d.Outcome != core.Allow || len(events) != 0 {
				t.Errorf("%s: %+v %+v", name, d, events)
			}
			continue
		}
		// A 403 with one word: no challenge, no header of the upstream's, nothing of the token or the list.
		if d.Outcome != core.Deny || d.Status != 403 || string(d.Body) != `{"error":"client_not_allowed","status":403,"title":"Forbidden","type":"about:blank"}` || d.Reason != "client_not_allowed" ||
			len(d.Headers) != 0 || len(d.Set) != 0 {
			t.Errorf("%s: %+v %s", name, d, d.Body)
		}
		if len(events) != 1 || events[0].Kind != core.EventBearer || events[0].Reason != "client" || events[0].Subject != "alice" {
			t.Errorf("%s: audit %+v", name, events)
		}
	}
	// A token that is not good is a 401 whatever client it names: the list is read after every other check.
	claims := k.with(map[string]any{"client_id": "robot-1", "aud": "elsewhere"})
	if d := k.call(t, claims); d.Status != 401 {
		t.Fatalf("a bad token: %+v", d)
	}
	// The browser path of the route for both is not the list's business.
	d := k.core.Check(context.Background(), req("GET", "/api/x", "Cookie", k.cookie(k.signIn(t, "alice", "sid-2", "staff"))))
	if d.Outcome != core.Allow {
		t.Fatalf("a browser: %+v", d)
	}
}

func TestAClientListIsChecked(t *testing.T) {
	k := newBearerKit(t)
	many := make([]string, core.MaxBearerClients+1)
	for i := range many {
		many[i] = strings.Repeat("a", i+1)
	}
	for name, list := range map[string][]string{
		"empty list": {}, "empty id": {""}, "a space": {"a b"}, "a wildcard": {"https://clients.example.test/*"},
		"twice": {"a", "a"}, "too long": {strings.Repeat("a", core.MaxClientID+1)}, "too many": many,
	} {
		r := bearerRules()
		r.Routes[0].Bearer.Clients = list
		if _, err := core.New(core.Options{Rules: r, Items: k.items, Seal: k.seal, Identity: &fakeSigner{}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, list := range [][]string{nil, {agentDoc, "robot-cli"}} {
		r := bearerRules()
		r.Routes[0].Bearer.Clients = list
		if _, err := core.New(core.Options{Rules: r, Items: k.items, Seal: k.seal, Identity: &fakeSigner{}}); err != nil {
			t.Errorf("%q: %v", list, err)
		}
	}
	r := bearerRules()
	r.Routes[2].Bearer.Clients = []string{"a"}
	if _, err := core.New(core.Options{Rules: r, Items: k.items, Seal: k.seal, Identity: &fakeSigner{}}); err == nil {
		t.Error("clients on a browser route: accepted")
	}
}
