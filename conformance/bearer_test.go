package conformance_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/kctest"
)

// Bearer callers beside browsers (decision 0040) through every host: a robot with no browser reaches a route for bearer callers
// and a route for both, with a token its issuer made, and an MCP client's way in, from the 401 to the retry, works as RFC 9728 and
// the MCP authorization flow describe it. The issuer is the test Keycloak; the hosts run their examples as they are.

// TestBearer runs the scenarios through each host in turn. It needs no browser: a bearer caller has none.
func TestBearer(t *testing.T) {
	kc := kctest.Need(t)
	for _, h := range hosts {
		t.Run(h.name, func(t *testing.T) {
			st := newStand(t, kc, standConfig{bearer: true})
			h.start(t, st)
			runBearer(t, st)
		})
	}
}

// TestBearerVerifyOnlyIssuer runs the scenarios of a site with a verify-only issuer (decision 0040, login: false): a second realm of
// robots that the site has no client at, beside the realm people sign in at. It runs through one host, Envoy over gRPC: what the
// adapters carry is the check's decision, which the host-by-host suite of bearer callers already holds; the verify-only issuer is
// the site's setting and the sign-in handler's.
func TestBearerVerifyOnlyIssuer(t *testing.T) {
	kc := kctest.Need(t)
	st := newStand(t, kc, standConfig{bearer: true, verifyOnly: true})
	hosts[0].start(t, st)
	vo := st.issuers[len(st.issuers)-1]
	if !vo.verifyOnly || len(st.issuers) != 2 {
		t.Fatalf("the stand's issuers: %+v", st.issuers)
	}
	bearer := func(token string) []string { return []string{"Authorization", "Bearer " + token} }
	get := func(path string, h ...string) answer {
		t.Helper()
		a, err := raw(st.proxy, http.MethodGet, path, st.host, h...)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	t.Run("a bearer of the verify-only issuer is accepted on a route for both, and its identity header names the issuer", func(t *testing.T) {
		for _, path := range []string{"/api/either/x", "/api/robots/x"} {
			a := get(path, bearer(st.robotToken(t, vo.issuer, robotClient))...)
			if a.status != http.StatusOK {
				t.Fatalf("%s: %d %v %s", path, a.status, a.header, a.body)
			}
			aud := map[string]string{"/api/either/x": "either-app", "/api/robots/x": "robots-app"}[path]
			st.identityOfIdp(t, decodeSeen(t, a.body), aud, vo.id)
		}
		// The login issuer's own robots work as before, and a stranger of the verify-only issuer is refused as any is.
		if a := get("/api/either/x", bearer(st.robotToken(t, st.issuer, robotClient))...); a.status != http.StatusOK {
			t.Fatalf("a robot of the login issuer: %d", a.status)
		}
		if a := get("/api/either/x", bearer(st.robotToken(t, vo.issuer, strangerClient))...); a.status != http.StatusUnauthorized {
			t.Fatalf("a robot of another audience: %d", a.status)
		}
	})

	t.Run("the metadata lists it, as it lists every issuer of the site", func(t *testing.T) {
		var meta struct {
			AuthorizationServers []string `json:"authorization_servers"`
		}
		a := get(core.PathProtectedResource)
		if a.status != http.StatusOK || json.Unmarshal([]byte(a.body), &meta) != nil ||
			len(meta.AuthorizationServers) != 2 || meta.AuthorizationServers[0] != st.issuer || meta.AuthorizationServers[1] != vo.issuer {
			t.Fatalf("%d %s", a.status, a.body)
		}
	})

	t.Run("it is not on the sign-in, and the sign-in of the site's one login issuer is not made to wait for a choice", func(t *testing.T) {
		a := get(core.PathSignIn + "?return_to=%2Fapp")
		if a.status != http.StatusFound || a.header.Get("Location") != core.PathLogin+"?issuer="+st.issuers[0].id+"&return_to=%2Fapp" {
			t.Fatalf("the sign-in: %d %v", a.status, a.header)
		}
		for _, p := range []string{core.PathSignIn, core.PathLogin} {
			if a := get(p + "?issuer=" + vo.id); a.status != http.StatusBadRequest {
				t.Errorf("%s?issuer=%s: %d", p, vo.id, a.status)
			}
		}
	})
}

var resourceMetadata = regexp.MustCompile(`^Bearer resource_metadata="([^"]+)"(, error="invalid_token")?$`)

// robotToken gets an access token for a robot of the stand with the client credentials grant, at the issuer's token endpoint as
// the issuer's own discovery document gives it.
func (st *stand) robotToken(t *testing.T, issuer, client string) string {
	t.Helper()
	disco := getJSON(t, issuer+"/.well-known/openid-configuration")
	endpoint, _ := disco["token_endpoint"].(string)
	if endpoint != kctest.TokenURL(issuer) {
		t.Fatalf("the token endpoint of the discovery document: %q", endpoint)
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {client}, "client_secret": {st.robotSecret}}
	res, err := http.PostForm(endpoint, form) //nolint:gosec // G107: the token endpoint of the test Keycloak, from its discovery document
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if res.StatusCode != http.StatusOK || json.Unmarshal(b, &tok) != nil || tok.AccessToken == "" || !strings.EqualFold(tok.TokenType, "Bearer") {
		t.Fatalf("the token of %s: %d (the body is not shown: it may hold the token)", client, res.StatusCode)
	}
	return tok.AccessToken
}

func getJSON(t *testing.T, u string) map[string]any {
	t.Helper()
	res, err := http.Get(u) //nolint:gosec,noctx // G107: the test Keycloak or the stand, an address the test made
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var m map[string]any
	if err := json.NewDecoder(res.Body).Decode(&m); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %v", u, res.StatusCode, err)
	}
	return m
}

func runBearer(t *testing.T, st *stand) {
	prm := st.origin + core.PathProtectedResource
	bearer := func(token string) []string { return []string{"Authorization", "Bearer " + token} }
	get := func(path string, h ...string) answer {
		t.Helper()
		a, err := raw(st.proxy, http.MethodGet, path, st.host, h...)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	t.Run("MCP client: the 401, the metadata it names, a token from the issuer, the retry", func(t *testing.T) {
		// 1. A request without credentials to a route for callers without a browser: a 401 with the challenge, never a redirect.
		a := get("/api/robots/x")
		if a.status != http.StatusUnauthorized || a.body != `{"error":"login_required","status":401,"title":"Unauthorized","type":"about:blank"}` || a.header.Get("Content-Type") != core.ProblemType ||
			a.header.Get("Location") != "" {
			t.Fatalf("the 401: %d %v %s", a.status, a.header, a.body)
		}
		m := resourceMetadata.FindStringSubmatch(a.header.Get("WWW-Authenticate"))
		if m == nil || m[2] != "" {
			t.Fatalf("the challenge: %q", a.header.Values("WWW-Authenticate"))
		}
		// 2. The metadata document the challenge names. The test front stands for the TLS the proxy's listener or the load
		// balancer ends in a deployment, so the document is fetched from the proxy's plain port, with the host of the address.
		u, err := url.Parse(m[1])
		if err != nil || m[1] != prm || u.Host != st.host {
			t.Fatalf("resource_metadata %q, want %q", m[1], prm)
		}
		doc := get(u.RequestURI())
		var meta struct {
			Resource             string   `json:"resource"`
			AuthorizationServers []string `json:"authorization_servers"`
			BearerMethods        []string `json:"bearer_methods_supported"`
		}
		if doc.status != http.StatusOK || json.Unmarshal([]byte(doc.body), &meta) != nil || doc.header.Get("Content-Type") != "application/json" {
			t.Fatalf("the metadata: %d %v %s", doc.status, doc.header, doc.body)
		}
		if meta.Resource != st.origin || len(meta.AuthorizationServers) != len(st.issuers) || meta.AuthorizationServers[0] != st.issuer ||
			len(meta.BearerMethods) != 1 || meta.BearerMethods[0] != "header" {
			t.Fatalf("the metadata names %+v, want the resource %s and the issuer %s", meta, st.origin, st.issuer)
		}
		// 3. A token from the issuer the document names: its discovery document, its token endpoint.
		token := st.robotToken(t, meta.AuthorizationServers[0], robotClient)
		// 4. The retry with the bearer.
		a = get("/api/robots/x?q=1", bearer(token)...)
		if a.status != http.StatusOK {
			t.Fatalf("the retry: %d %v %s", a.status, a.header, a.body)
		}
		got := decodeSeen(t, a.body)
		if got.Path != "/api/robots/x?q=1" {
			t.Fatalf("the site got %+v", got)
		}
		if v, ok := got.Headers["Authorization"]; ok {
			t.Fatalf("the site got Authorization (%d values): the caller's token is never forwarded", len(v))
		}
		st.identityOf(t, got, "robots-app")
	})

	t.Run("a route for both: a bearer works, and without credentials a fetch gets the 401 and a navigation the sign-in", func(t *testing.T) {
		token := st.robotToken(t, st.issuer, robotClient)
		a := get("/api/either/x", bearer(token)...)
		if a.status != http.StatusOK {
			t.Fatalf("a bearer: %d %s", a.status, a.body)
		}
		st.identityOf(t, decodeSeen(t, a.body), "either-app")
		a = get("/api/either/x", "Accept", "application/json")
		if a.status != http.StatusUnauthorized || a.header.Get("WWW-Authenticate") != `Bearer resource_metadata="`+prm+`"` ||
			!strings.Contains(a.body, `"login_required"`) || !strings.Contains(a.body, `"login_url"`) {
			t.Fatalf("a fetch without credentials: %d %v %s", a.status, a.header, a.body)
		}
		a = get("/api/either/x", "Sec-Fetch-Mode", "navigate", "Accept", "text/html")
		if a.status != http.StatusFound || a.header.Get("Location") != "/_session/login?return_to=%2Fapi%2Feither%2Fx" ||
			a.header.Get("WWW-Authenticate") != "" {
			t.Fatalf("a navigation: %d %v", a.status, a.header)
		}
	})

	t.Run("a bad bearer is a 401 with the challenge and one word, never a fall back, on both kinds of route", func(t *testing.T) {
		stranger := st.robotToken(t, st.issuer, strangerClient) // a token of the issuer for another audience
		plain := st.robotToken(t, st.issuer, plainJWTClient)    // the right audience, and the typ JWT where the issuer's setting is at+jwt
		for name, token := range map[string]string{"another audience": stranger, "another typ": plain, "not a token": "forged", "not a JWS": "a.b.c"} {
			for _, path := range []string{"/api/robots/x", "/api/either/x"} {
				a := get(path, bearer(token)...)
				if a.status != http.StatusUnauthorized || a.body != `{"error":"invalid_token","status":401,"title":"Unauthorized","type":"about:blank"}` || a.header.Get("Content-Type") != core.ProblemType ||
					a.header.Get("WWW-Authenticate") != `Bearer resource_metadata="`+prm+`", error="invalid_token"` {
					t.Errorf("%s at %s: %d %v %s", name, path, a.status, a.header, a.body)
				}
			}
		}
		// Two Authorization headers are one credential too many: session's 401 with the challenge, or the proxy's own refusal (nginx
		// answers a request with two of them 400 itself); never an allow.
		good := st.robotToken(t, st.issuer, robotClient)
		a := get("/api/robots/x", "Authorization", "Bearer "+good, "Authorization", "Bearer "+good)
		challenged := a.status == http.StatusUnauthorized && a.header.Get("WWW-Authenticate") != ""
		if !challenged && a.status != http.StatusBadRequest {
			t.Errorf("two headers: %d %v", a.status, a.header)
		}
	})

	t.Run("a bearer on a route for browsers only is ignored: the route answers as before, with no challenge", func(t *testing.T) {
		good := st.robotToken(t, st.issuer, robotClient)
		a := get("/app/x", append(bearer(good), "Accept", "application/json")...)
		if a.status != http.StatusUnauthorized || a.body != loginRequiredBody || a.header.Get("WWW-Authenticate") != "" {
			t.Fatalf("a browser route: %d %v %s", a.status, a.header, a.body)
		}
	})

	t.Run("the metadata path needs no credentials and serves no CORS headers", func(t *testing.T) {
		a := get(core.PathProtectedResource, "Origin", "https://page.example.test")
		if a.status != http.StatusOK {
			t.Fatalf("%d", a.status)
		}
		for k := range a.header {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Errorf("a CORS header on the metadata: %s", k)
			}
		}
	})

	t.Run("the audit: a refusal is a record of the bearer action, without the token", func(t *testing.T) {
		good := st.robotToken(t, st.issuer, robotClient)
		stranger := st.robotToken(t, st.issuer, strangerClient)
		get("/api/robots/x", bearer(stranger)...)
		deadline := time.Now().Add(15 * time.Second)
		for !strings.Contains(st.audit.text(), `"`+audit.ActionBearer+`"`) {
			if time.Now().After(deadline) {
				t.Fatalf("no record of the action %s", audit.ActionBearer)
			}
			time.Sleep(100 * time.Millisecond)
		}
		for _, secret := range []string{good, stranger, st.robotSecret} {
			if strings.Contains(st.audit.text(), secret) {
				t.Fatal("a record holds a token or the client secret")
			}
		}
		checkRecords(t, st.audit.text(), nil, []string{audit.ActionBearer})
	})
}

// identityOf checks the identity header the site got from a bearer: signed by the site's key (/_session/jwks), the origin as the
// issuer, the audience of the route, the robot as the subject with its group, and the site's id of the issuer in idp.
func (st *stand) identityOf(t *testing.T, got seen, audience string) {
	t.Helper()
	st.identityOfIdp(t, got, audience, st.issuers[0].id)
}

// identityOfIdp is identityOf for a bearer of the issuer whose id in the site file is idp.
func (st *stand) identityOfIdp(t *testing.T, got seen, audience, idp string) {
	t.Helper()
	id := got.Headers[http.CanonicalHeaderKey(core.IdentityHeader)]
	if len(id) != 1 {
		t.Fatalf("the site got %d identity headers", len(id))
	}
	a, err := raw(st.proxy, http.MethodGet, core.PathJWKS, st.host)
	var set jose.JSONWebKeySet
	if err != nil || a.status != http.StatusOK || json.Unmarshal([]byte(a.body), &set) != nil {
		t.Fatalf("jwks: %v %d", err, a.status)
	}
	sig, err := jose.ParseSignedCompact(id[0], []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	keys := set.Key(sig.Signatures[0].Protected.KeyID)
	if len(keys) != 1 || sig.Signatures[0].Protected.ExtraHeaders["typ"] != core.IdentityType {
		t.Fatalf("identity header: kid %q", sig.Signatures[0].Protected.KeyID)
	}
	payload, err := sig.Verify(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Iss, Aud, Idp, Sub string
		Groups             []string
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Iss != st.origin || claims.Aud != audience || claims.Idp != idp ||
		claims.Sub == "" || len(claims.Groups) != 1 || claims.Groups[0] != "robots" {
		t.Fatalf("identity claims: %s", payload)
	}
}
