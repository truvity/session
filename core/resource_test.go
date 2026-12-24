package core_test

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/truvity/session/core"
)

// Protected resource metadata for an audience that is a URL of this site with a path (decision 0058, RFC 9728 section 3.1).

const (
	siteURL = "https://docs.example.test"
	wellKn  = "/.well-known/oauth-protected-resource"
)

// A document is made only for an https URL of this site's own host, as the site file writes it, with a plain path: never for
// another site's resource, and never for anything a proxy could read two ways.
func TestMetadataPath(t *testing.T) {
	r := core.Rules{Host: "docs.example.test"}
	for audience, want := range map[string]string{
		siteURL + "/mcp":        wellKn + "/mcp",
		siteURL + "/mcp/":       wellKn + "/mcp/", // another resource: a slash that does not follow the host stays
		siteURL + "/a/b-c_d.e~": wellKn + "/a/b-c_d.e~",

		siteURL:                                           "",
		siteURL + "/":                                     "",
		"billing":                                         "",
		"/mcp":                                            "",
		"http://docs.example.test/mcp":                    "",
		"HTTPS://docs.example.test/mcp":                   "",
		"https://DOCS.example.test/mcp":                   "",
		"https://docs.example.test:443/mcp":               "",
		"https://docs.example.test:8443/x":                "",
		"https://other.example.test/mcp":                  "",
		"https://docs.example.test.evil.test/mcp":         "",
		"https://docs.example.test@evil.test/mcp":         "",
		"https://evil.test/https://docs.example.test/mcp": "",
		siteURL + "/mcp?x=1":                              "",
		siteURL + "/mcp#x":                                "",
		siteURL + "/mcp%2Fx":                              "",
		siteURL + "/%6dcp":                                "",
		siteURL + "/a/../mcp":                             "",
		siteURL + "//mcp":                                 "",
		siteURL + "/a//b":                                 "",
		siteURL + `/a\b`:                                  "",
		siteURL + `/a"b`:                                  "",
		siteURL + "/a{x}":                                 "",
		siteURL + "/_session/mcp":                         "",
	} {
		if got := r.MetadataPath(audience); got != want {
			t.Errorf("%q: %q, want %q", audience, got, want)
		}
	}
	if got := (core.Rules{}).MetadataPath("https:///mcp"); got != "" {
		t.Errorf("rules without a host: %q", got)
	}
}

func pathRules() core.Rules {
	r := bearerRules()
	r.Routes = []core.Route{
		{Name: "mcp", Prefix: "/mcp", Mode: core.ModeIdentityHeader, Callers: core.CallersBearer,
			Bearer: core.BearerRoute{Audiences: []string{"legacy-client", siteURL + "/mcp", siteURL + "/mcp/admin"}, Scopes: []string{"openid", "tools"}}},
		{Name: "mcp2", Prefix: "/other", Mode: core.ModeSession, Callers: core.CallersBoth,
			Bearer: core.BearerRoute{Audience: siteURL + "/mcp", Scopes: []string{"tools", "extra"}}},
		{Name: "slash", Prefix: "/s/", Mode: core.ModeSession, Callers: core.CallersBearer,
			Bearer: core.BearerRoute{Audience: siteURL + "/s/"}},
		{Name: "elsewhere", Prefix: "/e/", Mode: core.ModeSession, Callers: core.CallersBearer,
			Bearer: core.BearerRoute{Audience: "https://other.example.test/mcp"}},
		{Name: "plain", Prefix: "/api/", Mode: core.ModeSession, Callers: core.CallersBearer, Bearer: core.BearerRoute{Audience: apiAud}},
		{Prefix: "/", Mode: core.ModeSession},
	}
	return r
}

type prmDoc struct {
	Resource string   `json:"resource"`
	Servers  []string `json:"authorization_servers"`
	Methods  []string `json:"bearer_methods_supported"`
	Scopes   []string `json:"scopes_supported"`
}

func TestTheMetadataOfAResourceWithAPath(t *testing.T) {
	k := newBearerKitWith(t, func(r *core.Rules) { *r = pathRules() })
	docs := k.core.PathResources()
	got := slices.Sorted(maps.Keys(docs))
	want := []string{wellKn + "/mcp", wellKn + "/mcp/admin", wellKn + "/s/"}
	if !slices.Equal(got, want) {
		t.Fatalf("paths %v, want %v", got, want)
	}
	var doc prmDoc
	if err := json.Unmarshal(docs[wellKn+"/mcp"], &doc); err != nil {
		t.Fatal(err)
	}
	// Two routes accept it: one document, with the scopes of both.
	if doc.Resource != siteURL+"/mcp" || !slices.Equal(doc.Servers, []string{corpIssuer, jwtIssuer}) ||
		!slices.Equal(doc.Methods, []string{"header"}) || !slices.Equal(doc.Scopes, []string{"openid", "tools", "extra"}) {
		t.Fatalf("%+v", doc)
	}
	// No document names a resource of another site, and the origin's document stays the origin's.
	for p, d := range docs {
		var x prmDoc
		if json.Unmarshal(d, &x) != nil || !strings.HasPrefix(x.Resource, siteURL+"/") || wellKn+strings.TrimPrefix(x.Resource, siteURL) != p {
			t.Errorf("%s: %s", p, d)
		}
	}
	origin, ok := k.core.ProtectedResource()
	want0 := `{"resource":"` + siteURL + `","authorization_servers":["` + corpIssuer + `","` + jwtIssuer + `"],"bearer_methods_supported":["header"]}`
	if !ok || string(origin) != want0 {
		t.Fatalf("the origin's document: %s", origin)
	}

	// Each route's challenge names the metadata of its own first path audience, or the origin's.
	for path, want := range map[string]string{
		"/mcp":   `Bearer resource_metadata="` + siteURL + wellKn + `/mcp", scope="openid tools"`,
		"/other": `Bearer resource_metadata="` + siteURL + wellKn + `/mcp", scope="tools extra"`,
		"/s/x":   `Bearer resource_metadata="` + siteURL + wellKn + `/s/"`,
		"/e/x":   challenge,
		"/api/x": challenge,
	} {
		d := k.core.Check(context.Background(), req("GET", path))
		if h := d.Headers["www-authenticate"]; d.Status != 401 || len(h) != 1 || h[0] != want {
			t.Errorf("%s: %d %v, want %s", path, d.Status, d.Headers, want)
		}
		d = k.core.Check(context.Background(), req("GET", path, "Authorization", "Bearer junk"))
		if h := d.Headers["www-authenticate"]; d.Status != 401 || len(h) != 1 || h[0] != want+`, error="invalid_token"` {
			t.Errorf("%s with a bad token: %d %v", path, d.Status, d.Headers)
		}
	}
}

// A token is accepted for exactly the audiences of the route: the audience of another path of the same site is another resource.
func TestATokenForAnotherPathIsRefused(t *testing.T) {
	k := newBearerKitWith(t, func(r *core.Rules) { *r = pathRules() })
	token := func(aud string) string {
		c := k.claims()
		c["aud"] = []string{aud}
		return mint(t, k.key, core.BearerTypATJWT, c)
	}
	d := k.core.Check(context.Background(), req("GET", "/mcp", "Authorization", bearerHeader(token(siteURL+"/mcp"))))
	if d.Outcome != core.Allow {
		t.Fatalf("its own audience: %+v", d)
	}
	for _, aud := range []string{siteURL, siteURL + "/", siteURL + "/mcp/", siteURL + "/s/", siteURL + "/mc", "https://other.example.test/mcp"} {
		before := len(k.audit.Events())
		d := k.core.Check(context.Background(), req("GET", "/other", "Authorization", bearerHeader(token(aud))))
		events := k.audit.Events()[before:]
		if d.Status != 401 || d.Reason != "invalid_token" || len(events) != 1 || events[0].Reason != "audience" {
			t.Errorf("%s: %+v %+v", aud, d, events)
		}
	}
}

func TestScopesAreChecked(t *testing.T) {
	k := newBearerKit(t)
	many := make([]string, core.MaxBearerScopes+1)
	for i := range many {
		many[i] = "s"
	}
	for name, scopes := range map[string][]string{
		"empty": {""}, "a space": {"a b"}, "a quote": {`a"b`}, "a backslash": {`a\b`}, "not ASCII": {"é"},
		"too long": {strings.Repeat("a", 65)}, "too many": many, "a new line": {"a\nb"},
	} {
		r := bearerRules()
		r.Routes[0].Bearer.Scopes = scopes
		if _, err := core.New(core.Options{Rules: r, Items: k.items, Seal: k.seal, Identity: &fakeSigner{}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r := bearerRules()
	r.Routes[2].Bearer.Scopes = []string{"openid"}
	if _, err := core.New(core.Options{Rules: r, Items: k.items, Seal: k.seal, Identity: &fakeSigner{}}); err == nil {
		t.Error("scopes on a browser route: accepted")
	}
}
