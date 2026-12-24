package conformance_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
)

// mcpIssuer is a test authorization server for agents (decision 0058), in the shape of what an MCP client needs: metadata that
// offers Client ID Metadata Documents, the authorization code grant with PKCE and `resource` (RFC 8707) for a client it has never
// seen, and the token exchange of a workload's own token. Its access tokens look like sluis v1's: typ JWT, client_id, aud the
// resource. It is a double and no more: the people "consent" at once, and the workload's proof is a string.
type mcpIssuer struct {
	url string
	key *ecdsa.PrivateKey
	// documents fetches a client's metadata document, trusting the test's document server.
	documents *http.Client

	mu        sync.Mutex
	resources []string // the declared resources: a token is only ever minted for one of them
	codes     map[string]mcpCode
}

type mcpCode struct{ client, redirect, challenge, resource string }

const (
	mcpPerson   = "alice@example.test"
	mcpRobot    = "east:k8s:agents:bot"
	mcpExchange = "robot-exchange" // the public client a workload presents its own token with
	mcpWorkload = "the-workloads-own-token"
)

func newMCPIssuer(t *testing.T, documents *http.Client) *mcpIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	is := &mcpIssuer{key: key, documents: documents, codes: map[string]mcpCode{}}
	mux := http.NewServeMux()
	for _, p := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		mux.HandleFunc("GET "+p, is.metadata)
	}
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "a1", Algorithm: "ES256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /authorize", is.authorize)
	mux.HandleFunc("POST /token", is.token)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	is.url = srv.URL
	return is
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, code string) {
	respond(w, http.StatusBadRequest, map[string]string{"error": code})
}

func (is *mcpIssuer) declare(resources ...string) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.resources = append(is.resources, resources...)
}

func (is *mcpIssuer) declared(resource string) bool {
	is.mu.Lock()
	defer is.mu.Unlock()
	return slices.Contains(is.resources, resource)
}

func (is *mcpIssuer) metadata(w http.ResponseWriter, _ *http.Request) {
	respond(w, http.StatusOK, map[string]any{
		"issuer": is.url, "authorization_endpoint": is.url + "/authorize", "token_endpoint": is.url + "/token", "jwks_uri": is.url + "/keys",
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"grant_types_supported":                 []string{"authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"},
		"code_challenge_methods_supported":      []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
		"client_id_metadata_document_supported": true,
	})
}

// authorize takes a client_id that is the URL of its own metadata document, reads it, and sends a code to one of its redirect URIs.
func (is *mcpIssuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	client := q.Get("client_id")
	if u, err := url.Parse(client); err != nil || u.Scheme != "https" {
		oauthError(w, "invalid_client")
		return
	}
	res, err := is.documents.Get(client) //nolint:gosec // G704: a test double that reads the document of the test's own client
	if err != nil {
		oauthError(w, "invalid_client")
		return
	}
	defer func() { _ = res.Body.Close() }()
	var doc struct {
		ClientID     string   `json:"client_id"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&doc) != nil || doc.ClientID != client ||
		!slices.Contains(doc.RedirectURIs, q.Get("redirect_uri")) {
		oauthError(w, "invalid_client")
		return
	}
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		oauthError(w, "invalid_request")
		return
	}
	if !is.declared(q.Get("resource")) {
		oauthError(w, "invalid_target")
		return
	}
	code := core.NewID()
	is.mu.Lock()
	is.codes[code] = mcpCode{client: client, redirect: q.Get("redirect_uri"), challenge: q.Get("code_challenge"), resource: q.Get("resource")}
	is.mu.Unlock()
	to := q.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {is.url}}.Encode()
	http.Redirect(w, r, to, http.StatusFound) //nolint:gosec // G710: a test double; the redirect URI is one the client's document lists
}

func (is *mcpIssuer) token(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil {
		oauthError(w, "invalid_request")
		return
	}
	f := r.PostForm
	switch f.Get("grant_type") {
	case "authorization_code":
		is.mu.Lock()
		c, ok := is.codes[f.Get("code")]
		delete(is.codes, f.Get("code"))
		is.mu.Unlock()
		sum := sha256.Sum256([]byte(f.Get("code_verifier")))
		if !ok || f.Get("client_id") != c.client || f.Get("redirect_uri") != c.redirect || f.Get("resource") != c.resource ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
			oauthError(w, "invalid_grant")
			return
		}
		is.answer(w, mcpPerson, c.resource, c.client)
	case "urn:ietf:params:oauth:grant-type:token-exchange":
		if f.Get("subject_token") != mcpWorkload || f.Get("client_id") != mcpExchange {
			oauthError(w, "invalid_grant")
			return
		}
		if !is.declared(f.Get("audience")) {
			oauthError(w, "invalid_target")
			return
		}
		is.answer(w, mcpRobot, f.Get("audience"), mcpExchange)
	default:
		oauthError(w, "unsupported_grant_type")
	}
}

func (is *mcpIssuer) answer(w http.ResponseWriter, sub, resource, client string) {
	now := time.Now()
	payload, err := json.Marshal(map[string]any{"iss": is.url, "sub": sub, "aud": []string{resource}, "client_id": client,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": core.NewID(), "groups": []string{"agents"}})
	if err != nil {
		oauthError(w, "server_error")
		return
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: is.key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(core.BearerTypJWT)).WithHeader("kid", "a1"))
	if err != nil {
		oauthError(w, "server_error")
		return
	}
	obj, err := s.Sign(payload)
	if err != nil {
		oauthError(w, "server_error")
		return
	}
	raw, err := obj.CompactSerialize()
	if err != nil {
		oauthError(w, "server_error")
		return
	}
	respond(w, http.StatusOK, map[string]any{"access_token": raw, "token_type": "Bearer", "expires_in": 300})
}
