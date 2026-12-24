package egcompat_test

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/truvity/session/internal/egcompat"
	"github.com/truvity/session/internal/site"
)

var update = flag.Bool("update", false, "rewrite the golden files from what the generator makes")

func read(t *testing.T, path string) *egcompat.Input {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // G304: a test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var in egcompat.Input
	if err := egcompat.Read(&in, f); err != nil {
		t.Fatal(err)
	}
	return &in
}

// The golden cases are realistic Envoy Gateway policies: oidc alone, oidc with jwt, oidc with a jwt provider of another issuer, jwt alone, and one that has every field of
// level 2. Each output is compared with the file under testdata/<case>/golden; `go test ./internal/egcompat -update` rewrites them.
var cases = []struct {
	name string
	opts egcompat.Options
}{
	{"oidc-only", egcompat.Options{}},
	{"oidc-jwt", egcompat.Options{}},
	{"oidc-foreign-jwt", egcompat.Options{}},
	{"jwt-only", egcompat.Options{}},
	{"level2", egcompat.Options{ClientID: "shop-session"}},
	{"oidc-id-token-headers", egcompat.Options{ClientID: "console-session", NoPAR: true}},
}

// The site of a policy on one rule of a route, at an issuer with no PAR, with a client of session's own beside the policy's.
func TestOnePolicyOnOneRule(t *testing.T) {
	in := read(t, filepath.Join("testdata", "oidc-id-token-headers", "input.yaml"))
	res, err := egcompat.Generate(in, egcompat.Options{ClientID: "console-session", NoPAR: true})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range res.Files {
		files[f.Name] = string(f.Data)
	}
	f, err := site.Parse([]byte(files[egcompat.FileSite]))
	if err != nil {
		t.Fatal(err)
	}
	if f.Host != "console.example.com" {
		t.Errorf("host %q: the HTTPRoute of another namespace was read", f.Host)
	}
	if c := f.Issuers[0].Client; c.ID != "console-session" || c.PAR != "unavailable" {
		t.Errorf("client %+v", c)
	}
	var got []string
	for _, r := range f.Routes {
		got = append(got, r.Match.Exact+r.Match.Prefix)
		if r.CSRF != "" {
			t.Errorf("the generator wrote csrf: %s", r.CSRF)
		}
	}
	slices.Sort(got)
	if want := []string{"/ui", "/ui/", "/v1/items/"}; !slices.Equal(got, want) {
		t.Errorf("routes %v, want %v", got, want)
	}
	report := files[egcompat.FileReport]
	for want, n := range map[string]int{"x-email": 1, "[a-z]+/status": 1, "^/v1/items/[^/]+/view$": 1} {
		if c := strings.Count(report, want); c != n {
			t.Errorf("%q is in the report %d times, want %d:\n%s", want, c, n, report)
		}
	}
}

// A regular expression becomes the prefix that every path of it has, never a narrower one, or no route at all.
func TestRegularExpressionPaths(t *testing.T) {
	for expr, want := range map[string]string{
		"/orders/[0-9]+":  "/orders/",
		"^/v1/a/.*$":      "/v1/a/",
		"/v1/ab?":         "/v1/",
		"/v1/ab|/v1/ac/d": "/v1/",
		"/ui/?":           "/",
		"/a/b|c/d":        "",
		"(?i)/Admin/.*":   "",
		".*":              "",
		"(":               "",
		"/_session/.*":    "",
	} {
		t.Run(expr, func(t *testing.T) {
			manifest := fmt.Sprintf(`apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: a }
spec:
  hostnames: [a.example.com]
  rules:
  - matches:
    - path: { type: Exact, value: /known }
    - path: { type: RegularExpression, value: %q }
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata: { name: a }
spec:
  targetRefs: [{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: a }]
  oidc:
    provider: { issuer: "https://issuer.example.com" }
    clientID: a
    clientSecret: { name: a }
`, expr)
			var in egcompat.Input
			if err := egcompat.Read(&in, strings.NewReader(manifest)); err != nil {
				t.Fatal(err)
			}
			res, err := egcompat.Generate(&in, egcompat.Options{})
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, f := range res.Files {
				if f.Name != egcompat.FileSite {
					continue
				}
				s, err := site.Parse(f.Data)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range s.Routes {
					got += r.Match.Prefix
				}
			}
			if got != want {
				t.Errorf("prefix %q, want %q", got, want)
			}
		})
	}
}

func TestGolden(t *testing.T) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := egcompat.Generate(read(t, filepath.Join("testdata", c.name, "input.yaml")), c.opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Files) != 5 {
				t.Fatalf("%d files", len(res.Files))
			}
			dir := filepath.Join("testdata", c.name, "golden")
			for _, f := range res.Files {
				path := filepath.Join(dir, f.Name)
				if *update {
					if err := os.MkdirAll(dir, 0o750); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, f.Data, 0o600); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(path) //nolint:gosec // G304: a test file
				if err != nil {
					t.Fatalf("%s: %v (run with -update to make it)", path, err)
				}
				if string(want) != string(f.Data) {
					t.Errorf("%s differs from what the generator makes (run with -update to see the change):\n%s", path, f.Data)
				}
			}
		})
	}
}

// The site file of every case passes the check of `session check` (site.Parse), and the other manifests are YAML of the kinds they claim.
func TestTheOutputIsWellFormed(t *testing.T) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := egcompat.Generate(read(t, filepath.Join("testdata", c.name, "input.yaml")), c.opts)
			if err != nil {
				t.Fatal(err)
			}
			files := map[string][]byte{}
			for _, f := range res.Files {
				files[f.Name] = f.Data
			}
			if _, err := site.Parse(files[egcompat.FileSite]); err != nil {
				t.Fatalf("session check: %v", err)
			}
			var pol map[string]any
			if err := yaml.Unmarshal(files[egcompat.FileExtAuth], &pol); err != nil || pol["kind"] != "SecurityPolicy" {
				t.Fatalf("extAuth policy: %v %v", pol["kind"], err)
			}
			spec := pol["spec"].(map[string]any)
			if _, ok := spec["oidc"]; ok {
				t.Fatal("oidc stays in the new policy")
			}
			if _, ok := spec["jwt"]; ok {
				t.Fatal("jwt stays in the new policy")
			}
			ext := spec["extAuth"].(map[string]any)
			if ext["failOpen"] != false || ext["grpc"] == nil {
				t.Fatalf("extAuth: %v", ext)
			}
			headers := fmt.Sprint(ext["headersToExtAuth"])
			for _, h := range []string{"cookie", "x-requested-with", "sec-fetch-mode", "origin"} {
				if !strings.Contains(headers, h) {
					t.Errorf("headersToExtAuth has no %s: %s", h, headers)
				}
			}
			var rt map[string]any
			if err := yaml.Unmarshal(files[egcompat.FileRoutes], &rt); err != nil || rt["kind"] != "HTTPRoute" {
				t.Fatalf("session route: %v %v", rt["kind"], err)
			}
			if !strings.Contains(string(files[egcompat.FileRoutes]), "value: /_session/") {
				t.Fatalf("no /_session/ in the route:\n%s", files[egcompat.FileRoutes])
			}
			f, _ := site.Parse(files[egcompat.FileSite])
			bearer := false
			for _, r := range f.Routes {
				bearer = bearer || (r.Callers != "" && r.Callers != "browser")
			}
			if has := strings.Contains(string(files[egcompat.FileRoutes]), "oauth-protected-resource"); has != bearer {
				t.Fatalf("the metadata route is %v and a route takes a bearer is %v", has, bearer)
			}
			if has := strings.Contains(headers, "authorization"); has != bearer {
				t.Fatalf("authorization in headersToExtAuth is %v and a route takes a bearer is %v", has, bearer)
			}
			reg := string(files[egcompat.FileRegistration])
			if f.HasLoginIssuer() {
				for _, want := range []string{"/_session/callback", "/_session/jwks", "private_key_jwt", "post-logout redirect URI"} {
					if !strings.Contains(reg, want) {
						t.Errorf("registration text has no %q:\n%s", want, reg)
					}
				}
			} else {
				// A site of verify-only issuers alone has no client: nothing to register, and no key set to publish.
				for _, bad := range []string{"/_session/callback", "/_session/jwks", "private_key_jwt", "signing-slot", "client id"} {
					if strings.Contains(reg, bad) {
						t.Errorf("registration text of a site with no login issuer has %q:\n%s", bad, reg)
					}
				}
			}
			if strings.Contains(string(files[egcompat.FileSite]), "secret") {
				t.Errorf("a secret in the site file:\n%s", files[egcompat.FileSite])
			}
		})
	}
}

// paths lists every key path of a manifest below the root, a list of maps as name[i].
func paths(prefix string, v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			*out = append(*out, p)
			paths(p, c, out)
		}
	case []any:
		for i, c := range x {
			if _, ok := c.(map[string]any); ok {
				paths(fmt.Sprintf("%s[%d]", prefix, i), c, out)
			}
		}
	}
}

// Every field of the policy's spec has a line in the report, itself or an ancestor or a descendant of it: nothing is dropped without a word.
func TestEveryFieldHasALineInTheReport(t *testing.T) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := read(t, filepath.Join("testdata", c.name, "input.yaml"))
			res, err := egcompat.Generate(in, c.opts)
			if err != nil {
				t.Fatal(err)
			}
			var all []string
			paths("", in.Policies[0].Body["spec"], &all)
			for _, p := range all {
				covered := slices.ContainsFunc(res.Report.Lines, func(l egcompat.Line) bool {
					f := l.Field
					return f == p || strings.HasPrefix(p, f+".") || strings.HasPrefix(p, f+"[") || strings.HasPrefix(f, p+".") || strings.HasPrefix(f, p+"[") ||
						strings.HasPrefix(f, p+" ")
				})
				if !covered {
					t.Errorf("no line of the report for the field %s", p)
				}
			}
		})
	}
}

// What each refused field of level 2 is, with its explanation, in the report of the case that has them all.
func TestLevel2FieldsAreRefusedAndTheRestIsStillWritten(t *testing.T) {
	res, err := egcompat.Generate(read(t, "testdata/level2/input.yaml"), egcompat.Options{ClientID: "shop-session"})
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]string{}
	for _, l := range res.Report.Lines {
		if l.Outcome == egcompat.Refused {
			refused[l.Field] = l.Why
			if l.Why == "" || l.Record == "" {
				t.Errorf("%s is refused without a reason or a record", l.Field)
			}
		}
	}
	for _, f := range []string{"oidc.cookieDomain", "oidc.forwardAccessToken", "oidc.clientSecret", "oidc.cookieNames", "oidc.disableTokenEncryption", "oidc.cookieConfig.sameSite"} {
		if refused[f] == "" {
			t.Errorf("%s is not refused", f)
		}
	}
	// Nothing of a refused field leaks into the output.
	for _, f := range res.Files {
		if f.Name == egcompat.FileReport {
			continue
		}
		for _, bad := range []string{"cookieDomain", "forwardAccessToken", "clientSecret", "cookieNames", "shop-at"} {
			if strings.Contains(string(f.Data), bad) {
				t.Errorf("%s mentions %s:\n%s", f.Name, bad, f.Data)
			}
		}
	}
	// The unknown field is named, and nothing is guessed from it.
	found := false
	for _, l := range res.Report.Lines {
		found = found || (l.Field == "oidc.newFieldOfALaterVersion" && l.Outcome == egcompat.NotCarried)
	}
	if !found {
		t.Error("the field of a later version is not reported")
	}
}

func generate(t *testing.T, manifests string, o egcompat.Options) (*egcompat.Result, error) {
	t.Helper()
	var in egcompat.Input
	if err := egcompat.Read(&in, strings.NewReader(manifests)); err != nil {
		t.Fatal(err)
	}
	return egcompat.Generate(&in, o)
}

func file(res *egcompat.Result, name string) string {
	for _, f := range res.Files {
		if f.Name == name {
			return string(f.Data)
		}
	}
	return ""
}

// An audience that is a URL of the site's own host with a path has a metadata document below the well-known path (decision 0058):
// the HTTPRoute of session's paths routes everything under it, and stays exact without one.
func TestTheRouteOfTheMetadataOfAPath(t *testing.T) {
	for audience, want := range map[string]string{"api": "type: Exact", `"https://app.example.com/mcp"`: "type: PathPrefix\n            value: /.well-known/oauth-protected-resource"} {
		jwtBody := `  jwt:
    providers:
    - { name: corp, issuer: "https://issuer.example.com", audiences: [` + audience + `], remoteJWKS: { uri: "https://issuer.example.com/jwks" } }
`
		res, err := generate(t, policyHead+jwtBody+routeDoc, egcompat.Options{})
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, f := range res.Files {
			found = found || strings.Contains(string(f.Data), want)
		}
		if !found {
			t.Errorf("%s: no file has %q", audience, want)
		}
	}
}

const policyHead = `apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: app
spec:
  targetRefs:
  - { group: gateway.networking.k8s.io, kind: HTTPRoute, name: app }
`

const oidcBody = `  oidc:
    provider: { issuer: "https://issuer.example.com" }
    clientID: app
    clientSecret: { name: s }
`

const routeDoc = `---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: app }
spec:
  parentRefs: [{ name: gw }]
  hostnames: [app.example.com]
  rules: [{ matches: [{ path: { type: PathPrefix, value: / } }] }]
`

func TestTheMappingOfCallers(t *testing.T) {
	jwtBody := `  jwt:
    providers:
    - { name: corp, issuer: "https://issuer.example.com", audiences: [api], remoteJWKS: { uri: "https://issuer.example.com/jwks" } }
`
	for _, c := range []struct {
		name, spec, callers string
	}{
		{"oidc alone", oidcBody, ""},
		{"jwt alone", jwtBody, "callers: bearer"},
		{"oidc and jwt without passThroughAuthHeader", oidcBody + jwtBody, ""},
		{"oidc and jwt with passThroughAuthHeader", strings.Replace(oidcBody, "clientID: app", "clientID: app\n    passThroughAuthHeader: true", 1) + jwtBody, "callers: both"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := generate(t, policyHead+c.spec+routeDoc, egcompat.Options{})
			if err != nil {
				t.Fatal(err)
			}
			got := file(res, egcompat.FileSite)
			if c.callers == "" && strings.Contains(got, "callers:") {
				t.Fatalf("callers on a browser route:\n%s", got)
			}
			if c.callers != "" && !strings.Contains(got, c.callers) {
				t.Fatalf("no %q:\n%s", c.callers, got)
			}
			if _, err := site.Parse([]byte(got)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestADenyRedirectMatcherIsCarriedAndItsHeaderReachesTheCheck(t *testing.T) {
	res, err := generate(t, policyHead+oidcBody+`    denyRedirect:
      headers:
      - { name: X-Custom-Header, type: RegularExpression, value: "ajax-.*" }
      - { name: Sec-Purpose, type: Suffix, value: prefetch }
`+routeDoc, egcompat.Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := file(res, egcompat.FileSite)
	for _, want := range []string{"{ name: x-custom-header, regex: ajax-.* }", "{ name: sec-purpose, suffix: prefetch }", "unauthenticated: redirect"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if ext := file(res, egcompat.FileExtAuth); !strings.Contains(ext, "- x-custom-header") || !strings.Contains(ext, "- sec-purpose") {
		t.Errorf("the headers of the matchers do not reach the check:\n%s", ext)
	}
}

func TestWhatTheInputDoesNotSayIsAsked(t *testing.T) {
	// No HTTPRoute, no host.
	if _, err := generate(t, policyHead+oidcBody, egcompat.Options{}); err == nil || !strings.Contains(err.Error(), "--host") {
		t.Fatalf("a missing host: %v", err)
	}
	res, err := generate(t, policyHead+oidcBody, egcompat.Options{Host: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got := file(res, egcompat.FileSite); !strings.Contains(got, "match: { prefix: / }") {
		t.Fatalf("no catch-all route:\n%s", got)
	}
	// A client id in a Secret.
	res, err = generate(t, strings.Replace(policyHead+oidcBody, "clientID: app", "clientIDRef: { name: id }", 1)+routeDoc, egcompat.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := file(res, egcompat.FileSite); !strings.Contains(got, "id: session-app") {
		t.Fatalf("the client id:\n%s", got)
	}
	// Neither oidc nor jwt.
	if _, err := generate(t, policyHead+routeDoc, egcompat.Options{}); err == nil {
		t.Fatal("a policy with nothing to replace")
	}
	// Two policies.
	two := policyHead + oidcBody + "---\n" + strings.Replace(policyHead, "name: app", "name: other", 1) + oidcBody + routeDoc
	if _, err := generate(t, two, egcompat.Options{}); err == nil || !strings.Contains(err.Error(), "--name") {
		t.Fatalf("several policies: %v", err)
	}
	if res, err := generate(t, two, egcompat.Options{PolicyName: "other"}); err != nil || res.Policy != "other" {
		t.Fatalf("named: %v", err)
	}
}

func TestAPrefixOfTheGatewayAPIIsByPathElement(t *testing.T) {
	res, err := generate(t, policyHead+oidcBody+strings.Replace(routeDoc, "value: /", "value: /app/", 1), egcompat.Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := file(res, egcompat.FileSite)
	// /app is /app and /app/..., and never /apple.
	if !strings.Contains(got, "match: { exact: /app }") || !strings.Contains(got, "match: { prefix: /app/ }") || strings.Contains(got, "prefix: /app }") {
		t.Fatalf("routes:\n%s", got)
	}
}

func TestAnAudienceThatIsASignInClientIsNotCarried(t *testing.T) {
	res, err := generate(t, policyHead+strings.Replace(oidcBody, "clientSecret: { name: s }", "clientSecret: { name: s }\n    passThroughAuthHeader: true", 1)+`  jwt:
    providers:
    - { name: corp, issuer: "https://issuer.example.com", audiences: [app], remoteJWKS: { uri: "https://issuer.example.com/jwks" } }
`+routeDoc, egcompat.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// "app" is the site's own client id, so the route falls to the site's origin and says so.
	got := file(res, egcompat.FileSite)
	if strings.Contains(got, "audience: app") || !strings.Contains(got, "audience: https://app.example.com/") {
		t.Fatalf("audience:\n%s", got)
	}
}

func TestAPolicyOnTheGatewayLetsTheMetadataThrough(t *testing.T) {
	res, err := generate(t, `apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata: { name: api }
spec:
  targetRefs: [{ group: gateway.networking.k8s.io, kind: Gateway, name: gw }]
  jwt:
    providers:
    - { name: corp, issuer: "https://issuer.example.com", audiences: [api], remoteJWKS: { uri: "https://issuer.example.com/jwks" } }
`+strings.Replace(routeDoc, "name: app", "name: api", 1), egcompat.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := file(res, egcompat.FileSite); !strings.Contains(got, "exact: /.well-known/oauth-protected-resource") || !strings.Contains(got, "mode: public") {
		t.Fatalf("no public route for the metadata:\n%s", got)
	}
}

// A site file as the check reads it: the entries of issuers, by id.
func parseSite(t *testing.T, res *egcompat.Result) *site.File {
	t.Helper()
	f, err := site.Parse([]byte(file(res, egcompat.FileSite)))
	if err != nil {
		t.Fatalf("the generated site file does not pass the site file's check: %v\n%s", err, file(res, egcompat.FileSite))
	}
	return f
}

// A jwt provider whose issuer the oidc filter does not name signs nobody in: it is a verify-only entry (login: false) with an id, an
// issuer and bearer settings, and the provider that names the oidc issuer stays the one login entry. The output goes through the real
// parser of the site file, which refuses a client, scopes, a label, resources or endpoints on a verify-only entry.
func TestAForeignJWTProviderIsAVerifyOnlyIssuer(t *testing.T) {
	res, err := egcompat.Generate(read(t, "testdata/oidc-foreign-jwt/input.yaml"), egcompat.Options{})
	if err != nil {
		t.Fatal(err)
	}
	f := parseSite(t, res)
	if len(f.Issuers) != 2 {
		t.Fatalf("%d issuers: %+v", len(f.Issuers), f.Issuers)
	}
	login, robots := f.Issuers[0], f.Issuers[1]
	if !login.CanLogin() || login.ID != "login" || login.Client.ID != "portal-envoy" || login.Label == "" || len(login.Scopes) == 0 {
		t.Errorf("the oidc issuer, which the corp provider shares, is the one login entry: %+v", login)
	}
	if robots.CanLogin() || robots.Login == nil || robots.ID != "robots" || robots.Issuer != "https://robots.example.net/realms/robots" {
		t.Errorf("the foreign provider is a verify-only entry: %+v", robots)
	}
	if robots.Client != (site.Client{}) || robots.Label != "" || len(robots.Scopes) != 0 || len(robots.Resources) != 0 || robots.Endpoints != (site.Endpoints{}) {
		t.Errorf("a verify-only entry has nothing of a sign-in: %+v", robots)
	}
	if !f.HasLoginIssuer() {
		t.Error("the site has the oidc issuer to sign people in at")
	}
	// The registration text asks for one client, at the login issuer; and the rules keep the verify-only flag.
	reg := file(res, egcompat.FileRegistration)
	if strings.Count(reg, "client id ") != 1 || !strings.Contains(reg, "portal-envoy") || !strings.Contains(reg, "verify-only: no client") {
		t.Errorf("registration:\n%s", reg)
	}
	r, err := f.Rules()
	if err != nil {
		t.Fatal(err)
	}
	if r.Issuers[0].VerifyOnly || !r.Issuers[1].VerifyOnly {
		t.Errorf("rules: %+v", r.Issuers)
	}
}

// A policy with a jwt filter and no oidc has no login issuer at all, so every issuer is verify-only. That is a valid site, as its routes
// take a bearer only; the text it prints has nothing of a client, a redirect or a key set, and a --client-id has nothing to name.
func TestAJWTOnlyPolicyIsAllVerifyOnly(t *testing.T) {
	res, err := generate(t, `apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata: { name: api }
spec:
  targetRefs: [{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: api }]
  jwt:
    providers:
    - { name: corp, issuer: "https://issuer.example.com", audiences: [api], remoteJWKS: { uri: "https://issuer.example.com/jwks" } }
`+strings.Replace(routeDoc, "name: app", "name: api", 1), egcompat.Options{ClientID: "ignored"})
	if err != nil {
		t.Fatal(err)
	}
	f := parseSite(t, res)
	if f.HasLoginIssuer() || len(f.Issuers) != 1 || f.Issuers[0].CanLogin() {
		t.Fatalf("issuers: %+v", f.Issuers)
	}
	for _, r := range f.Routes {
		if r.Callers != "bearer" {
			t.Errorf("a route a browser could call on a site nobody signs in at: %+v", r)
		}
	}
	got := file(res, egcompat.FileSite)
	for _, bad := range []string{"client:", "scopes:", "label:", "ignored", "signin:"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q in the site file of verify-only issuers:\n%s", bad, got)
		}
	}
	// What the generator prints names no client to register, no key set, and no flag for the client-assertion keys.
	for _, name := range []string{egcompat.FileRegistration, egcompat.FileReport} {
		text := file(res, name)
		for _, bad := range []string{"--signing-slot", "signing-slot", "/_session/callback", "post-logout redirect URI", "private_key_jwt (no client secret"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s has %q:\n%s", name, bad, text)
			}
		}
		if strings.Contains(text, "Register the client again") || strings.Contains(text, "The client is registered again") {
			t.Errorf("%s asks to register a client:\n%s", name, text)
		}
	}
	if !strings.Contains(file(res, egcompat.FileReport), "--client-id") {
		t.Error("the report does not say that --client-id is not used")
	}
}
