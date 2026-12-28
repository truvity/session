package conformance_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/kctest"
)

// An AI agent calls a site (decision 0058), through every host: an MCP client that identifies itself with a Client ID Metadata
// Document walks from the 401 to an accepted call, and a robot does the same with its workload's token exchanged. The issuer of
// agents is a test double (mcpIssuer), a verify-only issuer of the site beside the Keycloak that signs people in; the check, the
// metadata and the hosts are the real ones.

// agents is what a stand of agents has: the issuer, and the metadata documents of a client the route lists and of one it does not.
type agents struct {
	issuer          *mcpIssuer
	listed, unknown string
	redirect        string
}

func newAgents(t *testing.T) *agents {
	t.Helper()
	a := &agents{redirect: "http://127.0.0.1:1/callback"}
	mux := http.NewServeMux()
	docs := httptest.NewTLSServer(mux)
	t.Cleanup(docs.Close)
	a.listed, a.unknown = docs.URL+"/agent.json", docs.URL+"/other.json"
	for _, id := range []string{a.listed, a.unknown} {
		u, err := url.Parse(id)
		if err != nil {
			t.Fatal(err)
		}
		mux.HandleFunc("GET "+u.Path, func(w http.ResponseWriter, _ *http.Request) {
			respond(w, http.StatusOK, map[string]any{"client_id": id, "client_name": "A test agent", "redirect_uris": []string{a.redirect},
				"token_endpoint_auth_method": "none"})
		})
	}
	a.issuer = newMCPIssuer(t, docs.Client())
	return a
}

// mcpRobots is the audience a robot's exchange names. An issuer such as sluis exchanges a token only for a client it declares,
// never for a resource URL, so a route that robots call lists that client beside its own URL.
const mcpRobots = "mcp-robots"

// routes are the MCP endpoint of the stand: callers without a browser, its resource the endpoint's own URL.
func (a *agents) routes(origin string) []core.Route {
	return []core.Route{{Name: "mcp", Prefix: "/mcp", Mode: core.ModeIdentityHeader, Audience: "mcp-app", Callers: core.CallersBearer,
		Bearer: core.BearerRoute{Audiences: []string{origin + "/mcp", mcpRobots}, Scopes: []string{"openid"},
			Clients: []string{a.listed, mcpExchange}}}}
}

func TestAgents(t *testing.T) {
	kc := kctest.Need(t)
	for _, h := range hosts {
		t.Run(h.name, func(t *testing.T) {
			a := newAgents(t)
			st := newStand(t, kc, standConfig{agents: a})
			h.start(t, st)
			runAgents(t, st, a)
		})
	}
}

// post sends a form to the issuer and returns the access token, or the status and the error word.
func (a *agents) post(t *testing.T, endpoint string, form url.Values) (string, int, string) {
	t.Helper()
	res, err := http.PostForm(endpoint, form) //nolint:gosec // G107: the test issuer's token endpoint, from its metadata
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.AccessToken, res.StatusCode, out.Error
}

// signIn is the authorization code grant with PKCE and resource, for a client the issuer knows from its document only.
func (a *agents) signIn(t *testing.T, meta map[string]any, client, resource string) string {
	t.Helper()
	verifier := core.NewID() + core.NewID()
	sum := sha256.Sum256([]byte(verifier))
	state := core.NewID()
	authorize, _ := meta["authorization_endpoint"].(string)
	res, err := noRedirect.Get(authorize + "?" + url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {a.redirect},
		"state": {state}, "scope": {"openid"}, "resource": {resource}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	to, err := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || err != nil || to.Query().Get("state") != state || to.Query().Get("code") == "" {
		t.Fatalf("authorize: %d %s %s", res.StatusCode, res.Header.Get("Location"), b)
	}
	endpoint, _ := meta["token_endpoint"].(string)
	token, status, word := a.post(t, endpoint, url.Values{"grant_type": {"authorization_code"}, "code": {to.Query().Get("code")},
		"client_id": {client}, "redirect_uri": {a.redirect}, "code_verifier": {verifier}, "resource": {resource}})
	if token == "" {
		t.Fatalf("token: %d %s", status, word)
	}
	return token
}

func runAgents(t *testing.T, st *stand, a *agents) {
	resource := st.origin + "/mcp"
	call := func(method, path string, h ...string) answer {
		t.Helper()
		out, err := raw(st.proxy, method, path, st.host, h...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	bearer := func(token string) []string { return []string{"Authorization", "Bearer " + token} }

	// 1. The agent calls the endpoint with nothing: a 401 that names the metadata of this very resource.
	first := call(http.MethodPost, "/mcp")
	want := `Bearer resource_metadata="` + st.origin + core.PathProtectedResource + `/mcp", scope="openid"`
	if first.status != http.StatusUnauthorized || first.header.Get("WWW-Authenticate") != want {
		t.Fatalf("the 401: %d %q, want %q", first.status, first.header.Get("WWW-Authenticate"), want)
	}
	// 2. The metadata, through the proxy and without a credential.
	at, err := url.Parse(strings.Split(first.header.Get("WWW-Authenticate"), `"`)[1])
	if err != nil || at.Host != st.host {
		t.Fatalf("resource_metadata: %v %v", at, err)
	}
	doc := call(http.MethodGet, at.RequestURI())
	var prm struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported"`
	}
	if doc.status != http.StatusOK || json.Unmarshal([]byte(doc.body), &prm) != nil || prm.Resource != resource || len(prm.Scopes) != 1 {
		t.Fatalf("the metadata: %d %s", doc.status, doc.body)
	}
	var issuer string
	for _, s := range prm.Servers {
		if s == a.issuer.url {
			issuer = s
		}
	}
	if issuer == "" {
		t.Fatalf("the metadata does not name the issuer of agents: %s", doc.body)
	}
	// 3. The issuer's metadata offers documents as client ids.
	meta := getJSON(t, issuer+"/.well-known/oauth-authorization-server")
	if meta["client_id_metadata_document_supported"] != true {
		t.Fatalf("the issuer's metadata: %v", meta)
	}
	a.issuer.declare(prm.Resource, st.origin, mcpRobots)
	// 4. Sign in as a client nobody registered, for the resource the metadata named, and call.
	token := a.signIn(t, meta, a.listed, prm.Resource)
	accepted := call(http.MethodPost, "/mcp", bearer(token)...)
	if accepted.status != http.StatusOK {
		t.Fatalf("the call: %d %v %s", accepted.status, accepted.header, accepted.body)
	}
	got := decodeSeen(t, accepted.body)
	if v, ok := got.Headers["Authorization"]; ok {
		t.Fatalf("the site got Authorization (%d values)", len(v))
	}
	st.agentIdentity(t, got, mcpPerson, a.listed)

	// A robot: its workload's own token exchanged for one of the route's robot audience.
	endpoint, _ := meta["token_endpoint"].(string)
	robot, status, word := a.post(t, endpoint, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id": {mcpExchange}, "subject_token": {mcpWorkload},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"}, "audience": {mcpRobots}})
	if robot == "" {
		t.Fatalf("the exchange: %d %s", status, word)
	}
	accepted = call(http.MethodPost, "/mcp", bearer(robot)...)
	if accepted.status != http.StatusOK {
		t.Fatalf("the robot's call: %d %s", accepted.status, accepted.body)
	}
	st.agentIdentity(t, decodeSeen(t, accepted.body), mcpRobot, mcpExchange)

	// A client the route does not list: its token is good, and it is refused with one word.
	other := a.signIn(t, meta, a.unknown, resource)
	if r := call(http.MethodPost, "/mcp", bearer(other)...); r.status != http.StatusForbidden || r.body != `{"error":"client_not_allowed","status":403,"title":"Forbidden","type":"about:blank"}` {
		t.Fatalf("a client that is not listed: %d %s", r.status, r.body)
	}
	// A token for the site's origin is for another resource than the endpoint's.
	wide := a.signIn(t, meta, a.listed, st.origin)
	if r := call(http.MethodPost, "/mcp", bearer(wide)...); r.status != http.StatusUnauthorized || r.body != `{"error":"invalid_token","status":401,"title":"Unauthorized","type":"about:blank"}` {
		t.Fatalf("a token of another audience: %d %s", r.status, r.body)
	}
}

// agentIdentity checks the identity header the site got: signed by the site's key, with the subject and the calling client.
func (st *stand) agentIdentity(t *testing.T, got seen, sub, client string) {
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
	if len(keys) != 1 {
		t.Fatalf("identity header: kid %q", sig.Signatures[0].Protected.KeyID)
	}
	payload, err := sig.Verify(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Sub      string `json:"sub"`
		Idp      string `json:"idp"`
		Aud      string `json:"aud"`
		ClientID string `json:"client_id"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Sub != sub || claims.ClientID != client || claims.Idp != "agents" || claims.Aud != "mcp-app" {
		t.Fatalf("identity claims: %s", payload)
	}
}
