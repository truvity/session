package site_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/site"
)

const good = `
site: docs
host: docs.example.test
issuers:
  - id: corp
    label: Example Corp
    issuer: https://issuer.example.test/realms/docs
    client:
      id: session-docs
      auth: private_key_jwt
    scopes: [openid, profile, email]
session:
  idle: 20m
  max: 4h
policy:
  document: policy-bundle
routes:
  - match: { prefix: /assets/ }
    mode: public
  - name: api
    match: { prefix: /api/ }
    mode: session
    unauthenticated: "401"
  - match: { prefix: / }
    mode: session
`

func TestAGoodSiteFile(t *testing.T) {
	f, err := site.Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	r, err := f.Rules()
	if err != nil {
		t.Fatal(err)
	}
	if r.Site != "docs" || r.Idle != 20*time.Minute || r.Max != 4*time.Hour || len(r.Routes) != 3 ||
		r.Routes[1].Unauthenticated != core.Unauthenticated401 || r.Routes[1].Name != "api" || f.Policy.Document != "policy-bundle" ||
		len(r.Issuers) != 1 || r.Issuers[0] != (core.SiteIssuer{ID: "corp", Identifier: "https://issuer.example.test/realms/docs"}) || f.Remember() != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestBadSiteFiles(t *testing.T) {
	cases := map[string]string{
		"unknown key":            strings.Replace(good, "session:", "extra: 1\nsession:", 1),
		"duplicate key":          strings.Replace(good, "site: docs", "site: docs\nsite: other", 1),
		"two documents":          good + "\n---\nsite: other\n",
		"plain issuer":           strings.Replace(good, "https://issuer", "http://issuer", 1),
		"client secret":          strings.Replace(good, "private_key_jwt", "client_secret_basic", 1),
		"no openid":              strings.Replace(good, "[openid, profile, email]", "[profile]", 1),
		"no issuers":             good[:strings.Index(good, "issuers:")] + good[strings.Index(good, "session:"):],
		"the old issuer key":     strings.Replace(good, "issuers:", "issuer: https://issuer.example.test/realms/docs\nissuers:", 1),
		"the old scopes key":     strings.Replace(good, "issuers:", "scopes: [openid]\nissuers:", 1),
		"no issuer id":           strings.Replace(good, "id: corp", "id: \"\"", 1),
		"a bad issuer id":        strings.Replace(good, "id: corp", "id: Corp_1", 1),
		"no label":               strings.Replace(good, "label: Example Corp", "label: \" \"", 1),
		"an id twice":            strings.Replace(good, "session:", second("corp", "https://other.example.test")+"session:", 1),
		"an issuer twice":        strings.Replace(good, "session:", second("partner", "https://issuer.example.test/realms/docs")+"session:", 1),
		"a bad remember":         strings.Replace(good, "session:", "signin:\n  remember_choice: forever\nsession:", 1),
		"bad duration":           strings.Replace(good, "idle: 20m", "idle: soon", 1),
		"idle above max":         strings.Replace(good, "idle: 20m", "idle: 5h", 1),
		"exchange, no audience":  strings.Replace(good, "mode: public", "mode: exchange", 1),
		"session with audience":  strings.Replace(good, "mode: public", "mode: session\n    audience: https://api.example.test", 1),
		"error page is the site": strings.Replace(good, "routes:", "error_page: site\nroutes:", 1),
		"bad site name":          strings.Replace(good, "site: docs", "site: Docs_1", 1),
		"own prefix":             strings.Replace(good, "prefix: /assets/", "prefix: /_session/x", 1),
		"empty document":         strings.Replace(good, "document: policy-bundle", "document: \"\"", 1),
		"no document":            strings.Replace(good, "policy:\n  document: policy-bundle\n", "policy: {}\n", 1),
		"error page is policy":   strings.Replace(good, "routes:", "error_page: policy-bundle\nroutes:", 1),
	}
	for name, text := range cases {
		if _, err := site.Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// second is a second entry of issuers.
func second(id, issuer string) string {
	return "  - id: " + id + "\n    label: Example Partner\n    issuer: " + issuer +
		"\n    client:\n      id: session-docs\n      auth: private_key_jwt\n    scopes: [openid]\n"
}

func TestSeveralIssuersAndTheRememberedChoice(t *testing.T) {
	text := strings.Replace(good, "session:", second("partner", "https://partner.example.test/realms/staff")+
		"signin:\n  remember_choice: 720h\nsession:", 1)
	f, err := site.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	r, err := f.Rules()
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Issuers) != 2 || f.Issuers[1].ID != "partner" || f.Issuers[1].Label != "Example Partner" || f.Remember() != 720*time.Hour ||
		len(r.Issuers) != 2 || r.Issuers[1] != (core.SiteIssuer{ID: "partner", Identifier: "https://partner.example.test/realms/staff"}) {
		t.Fatalf("%+v %+v", f.Issuers, r.Issuers)
	}
}

func TestALoopbackIssuerOnPlainHTTPIsAccepted(t *testing.T) {
	if _, err := site.Parse([]byte(strings.Replace(good, "https://issuer.example.test", "http://127.0.0.1:8080", 1))); err != nil {
		t.Fatal(err)
	}
}

// client.par (decision 0033): required by default, unavailable for an issuer without PAR, nothing else.
func TestClientPAR(t *testing.T) {
	for value, without := range map[string]bool{"": false, "required": false, "unavailable": true} {
		text := good
		if value != "" {
			text = strings.Replace(good, "      auth: private_key_jwt\n", "      auth: private_key_jwt\n      par: "+value+"\n", 1)
		}
		f, err := site.Parse([]byte(text))
		if err != nil {
			t.Fatalf("par %q: %v", value, err)
		}
		if got := f.Issuers[0].Client.WithoutPAR(); got != without {
			t.Errorf("par %q: WithoutPAR = %v, want %v", value, got, without)
		}
	}
	bad := strings.Replace(good, "      auth: private_key_jwt\n", "      auth: private_key_jwt\n      par: optional\n", 1)
	if _, err := site.Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "client.par") {
		t.Errorf("par optional: %v, want refused", err)
	}
}

// bearerFile is the good file with one route that takes both kinds of caller (decision 0040), and the issuer's access-token typ.
func bearerFile(route string) string {
	return strings.Replace(good, "routes:\n", "routes:\n"+route, 1)
}

const bothRoute = `  - name: robots
    match: { prefix: /robots/ }
    mode: identity-header
    callers: both
    bearer:
      audience: https://api.example.test/
      max_ttl: 5m
`

func TestBearerCallers(t *testing.T) {
	f, err := site.Parse([]byte(strings.Replace(bearerFile(bothRoute), "    scopes: [openid, profile, email]\n",
		"    scopes: [openid, profile, email]\n    bearer:\n      typ: JWT\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := f.Rules()
	if err != nil {
		t.Fatal(err)
	}
	got := r.Routes[0]
	if got.Callers != core.CallersBoth || got.Bearer.Audience != "https://api.example.test/" || got.Bearer.MaxTTL != 5*time.Minute ||
		r.Issuers[0].BearerTyp != core.BearerTypJWT {
		t.Fatalf("%+v %+v", got, r.Issuers)
	}
	// A route that does not ask has the default: browser, so a file without the keys changes nothing.
	if r.Routes[1].Callers != "" || !r.Routes[1].Bearer.IsZero() {
		t.Fatalf("%+v", r.Routes[1])
	}
	// The defaults: callers bearer with no cap is the cap of 15 minutes; an issuer with no setting is at+jwt.
	f, err = site.Parse([]byte(bearerFile("  - match: { prefix: /robots/ }\n    mode: session\n    callers: bearer\n    bearer: { audience: robots }\n")))
	if err != nil {
		t.Fatal(err)
	}
	r, _ = f.Rules()
	if r.Routes[0].Callers != core.CallersBearer || r.Routes[0].Bearer.MaxTTL != 0 || r.Issuers[0].BearerTyp != "" {
		t.Fatalf("%+v", r)
	}
}

// The site file is refused at start when a route's bearer audience is the client id of any of the site's issuers: that is the
// audience of an ID token, and the rule that keeps an ID token from passing as an access token (decision 0040).
func TestARouteAudienceThatIsASignInClientIsRefused(t *testing.T) {
	withClient := func(route string) string {
		return bearerFile(strings.Replace(route, "https://api.example.test/", "session-docs", 1))
	}
	_, err := site.Parse([]byte(withClient(bothRoute)))
	if err == nil || !strings.Contains(err.Error(), "bearer.audience") || !strings.Contains(err.Error(), "session-docs") {
		t.Fatalf("an audience that is the sign-in client: %v", err)
	}
	// Any of the site's issuers: the second issuer's client is another one.
	two := strings.Replace(good, "session:", second("partner", "https://partner.example.test/realms/staff")+"session:", 1)
	two = strings.Replace(two, "session-docs\n      auth: private_key_jwt\n    scopes: [openid]\n", "session-partner\n      auth: private_key_jwt\n    scopes: [openid]\n", 1)
	if _, err := site.Parse([]byte(strings.Replace(two, "routes:\n", "routes:\n"+strings.Replace(bothRoute, "https://api.example.test/", "session-partner", 1), 1))); err == nil {
		t.Fatal("an audience that is the client of the second issuer")
	}
	if _, err := site.Parse([]byte(strings.Replace(two, "routes:\n", "routes:\n"+bothRoute, 1))); err != nil {
		t.Fatalf("a resource URL for an audience: %v", err)
	}
}

func TestBadBearerSettingsAreRefused(t *testing.T) {
	cases := map[string]string{
		"callers unknown":              bearerFile(strings.Replace(bothRoute, "callers: both", "callers: robot", 1)),
		"no audience":                  bearerFile(strings.Replace(bothRoute, "      audience: https://api.example.test/\n", "", 1)),
		"cap over 15m":                 bearerFile(strings.Replace(bothRoute, "max_ttl: 5m", "max_ttl: 16m", 1)),
		"cap not a duration":           bearerFile(strings.Replace(bothRoute, "max_ttl: 5m", "max_ttl: soon", 1)),
		"cap of zero":                  bearerFile(strings.Replace(bothRoute, "max_ttl: 5m", "max_ttl: 0s", 1)),
		"an unknown key of bearer":     bearerFile(strings.Replace(bothRoute, "max_ttl: 5m", "max_ttl: 5m\n      jti: true", 1)),
		"bearer settings, no callers":  bearerFile(strings.Replace(bothRoute, "    callers: both\n", "", 1)),
		"bearer settings on browser":   bearerFile(strings.Replace(bothRoute, "callers: both", "callers: browser", 1)),
		"callers on a public route":    bearerFile(strings.Replace(bothRoute, "mode: identity-header", "mode: public", 1)),
		"callers on an exchange route": bearerFile(strings.Replace(bothRoute, "mode: identity-header", "mode: exchange\n    audience: billing", 1)),
		"bearer only and redirect":     bearerFile(strings.Replace(bothRoute, "callers: both", "callers: bearer\n    unauthenticated: redirect", 1)),
		"an audience on http":          bearerFile(strings.Replace(bothRoute, "https://api", "http://api", 1)),
		"a bad typ":                    strings.Replace(good, "    scopes: [openid, profile, email]\n", "    scopes: [openid, profile, email]\n    bearer:\n      typ: jwt\n", 1),
		"an unknown key of typ":        strings.Replace(good, "    scopes: [openid, profile, email]\n", "    scopes: [openid, profile, email]\n    bearer:\n      alg: ES256\n", 1),
	}
	for name, text := range cases {
		if _, err := site.Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// bearer.scopes and bearer.clients (decision 0058). A clients key that is there is a list that restricts: empty or with no value
// it is refused, never read as "any client".
func TestBearerScopesAndClients(t *testing.T) {
	with := func(extra string) string {
		return bearerFile(strings.Replace(bothRoute, "max_ttl: 5m", "max_ttl: 5m"+extra, 1))
	}
	f, err := site.Parse([]byte(with("\n      scopes: [openid, tools]\n      clients:\n        - https://clients.example.test/agent.json\n        - robot-cli")))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := f.Rules()
	var found bool
	for _, rt := range r.Routes {
		if rt.Callers != "" {
			found = true
			if !slices.Equal(rt.Bearer.Scopes, []string{"openid", "tools"}) ||
				!slices.Equal(rt.Bearer.Clients, []string{"https://clients.example.test/agent.json", "robot-cli"}) {
				t.Fatalf("%+v", rt.Bearer)
			}
		}
	}
	if !found {
		t.Fatal("no bearer route")
	}
	for name, extra := range map[string]string{
		"an empty list": "\n      clients: []", "no value": "\n      clients:", "null": "\n      clients: null",
		"a string": "\n      clients: robot-cli", "a map": "\n      clients: { a: b }", "a bad scope": "\n      scopes: [\"a b\"]",
	} {
		if _, err := site.Parse([]byte(with(extra))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A file with none of the new keys is what it was: no caller mode, no bearer settings, no setting on the issuer.
func TestAFileWithoutBearerKeysIsUnchanged(t *testing.T) {
	f, err := site.Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := f.Rules()
	for _, rt := range r.Routes {
		if rt.Callers != "" || !rt.Bearer.IsZero() {
			t.Fatalf("%+v", rt)
		}
	}
	if r.HasBearerRoutes() {
		t.Fatal("a route takes a bearer")
	}
}

// Decision 0062: persistent_cookie is off unless the site file sets it.
func TestAPersistentCookieSetting(t *testing.T) {
	for _, want := range []bool{false, true} {
		b := good
		if want {
			b = strings.Replace(good, "  max: 4h\n", "  max: 4h\n  persistent_cookie: true\n", 1)
		}
		f, err := site.Parse([]byte(b))
		if err != nil {
			t.Fatal(err)
		}
		r, err := f.Rules()
		if err != nil {
			t.Fatal(err)
		}
		if r.PersistentCookie != want {
			t.Fatalf("persistent cookie %v, want %v", r.PersistentCookie, want)
		}
	}
}
