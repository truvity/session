package signin_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// The small settings of decision 0041 that the sign-in serves: resource indicators (RFC 8707) on the authorization request and on the
// redeeming of the code, endpoint overrides, and the post-logout redirect. The issuer is a double that serves a discovery document,
// an authorization and a token endpoint at addresses of its own, and signs an ID token.
type egIssuer struct {
	srv    *httptest.Server
	key    *ecdsa.PrivateKey
	mu     sync.Mutex
	hits   []string     // the paths asked, in order
	pars   []url.Values // the pushed authorization requests
	tokens []url.Values // the code redeemed
	nonce  string       // the nonce the ID token carries
	noPAR  bool
}

func newEGIssuer(t *testing.T, noPAR bool) *egIssuer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &egIssuer{key: k, noPAR: noPAR}
	mux := http.NewServeMux()
	note := func(r *http.Request) {
		f.mu.Lock()
		f.hits = append(f.hits, r.URL.Path)
		f.mu.Unlock()
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		d := map[string]any{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/discovered/auth", "token_endpoint": f.srv.URL + "/discovered/token",
			"jwks_uri": f.srv.URL + "/jwks", "pushed_authorization_request_endpoint": f.srv.URL + "/par",
			"end_session_endpoint": f.srv.URL + "/discovered/logout", "id_token_signing_alg_values_supported": []string{"ES256"}}
		if f.noPAR {
			delete(d, "pushed_authorization_request_endpoint")
		}
		_ = json.NewEncoder(w).Encode(d)
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /par", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.pars = append(f.pars, r.PostForm)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"request_uri":"urn:example:par:1","expires_in":60}`))
	})
	token := func(w http.ResponseWriter, r *http.Request) {
		note(r)
		_ = r.ParseForm()
		f.mu.Lock()
		f.tokens = append(f.tokens, r.PostForm)
		nonce := f.nonce
		f.mu.Unlock()
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		if err != nil {
			t.Error(err)
			return
		}
		now := time.Now()
		payload, _ := json.Marshal(map[string]any{"iss": f.srv.URL, "sub": "alice", "aud": "session-docs", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": nonce})
		obj, _ := s.Sign(payload)
		idt, _ := obj.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-1", "id_token": idt, "expires_in": 300})
	}
	mux.HandleFunc("POST /discovered/token", token)
	mux.HandleFunc("POST /override/token", token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *egIssuer) parsOf() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.pars...)
}

func (f *egIssuer) tokensOf() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.tokens...)
}

// egSite is the sign-in handler of docs.example.test with the one issuer and the settings the test gives.
func egSite(t *testing.T, f *egIssuer, set func(*signin.Issuer), postLogout string) (*core.Core, *signin.Handler) {
	t.Helper()
	keys := newTestSigners(t)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	c, err := core.New(core.Options{Items: items, Seal: keys.sealer, Rules: core.Rules{Site: "docs", Host: "docs.example.test",
		Routes: []core.Route{{Prefix: "/", Mode: core.ModeSession}}}})
	if err != nil {
		t.Fatal(err)
	}
	is := signin.Issuer{ID: "corp", Label: "Example Corp", URL: f.srv.URL, ClientID: "session-docs", Scopes: []string{"openid"}, WithoutPAR: f.noPAR}
	if set != nil {
		set(&is)
	}
	identity := keys.identity
	h, err := signin.New(context.Background(), signin.Options{Core: c, Issuers: []signin.Issuer{is}, Signer: keys.client, Identity: &identity,
		PostLogoutRedirect: postLogout})
	if err != nil {
		t.Fatal(err)
	}
	return c, h
}

func login(t *testing.T, h *signin.Handler) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.Login(w, httptest.NewRequest(http.MethodGet, "https://docs.example.test"+core.PathLogin+"?return_to=/app", nil))
	if w.Code != http.StatusFound {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	return w
}

var resources = []string{"https://api.example.test/", "https://other.example.test/v1"}

// RFC 8707: with PAR the resources go in the pushed request, one resource parameter each, and the browser's URL carries only
// client_id and request_uri; without PAR they are on the URL.
func TestResourceIndicatorsGoOnTheAuthorizationRequest(t *testing.T) {
	f := newEGIssuer(t, false)
	_, h := egSite(t, f, func(is *signin.Issuer) { is.Resources = resources }, "")
	w := login(t, h)
	pars := f.parsOf()
	if len(pars) != 1 || strings.Join(pars[0]["resource"], " ") != strings.Join(resources, " ") {
		t.Fatalf("pushed request %v", pars)
	}
	to, _ := url.Parse(w.Header().Get("Location"))
	if to.Query().Has("resource") || to.Query().Get("request_uri") == "" {
		t.Fatalf("the browser's URL carries %v", to.Query())
	}

	g := newEGIssuer(t, true)
	_, h = egSite(t, g, func(is *signin.Issuer) { is.Resources = resources }, "")
	to, _ = url.Parse(login(t, h).Header().Get("Location"))
	if got := to.Query()["resource"]; strings.Join(got, " ") != strings.Join(resources, " ") {
		t.Fatalf("URL %v", to.Query())
	}

	// Without the setting no resource is sent, as before.
	plain := newEGIssuer(t, false)
	_, h = egSite(t, plain, nil, "")
	login(t, h)
	if p := plain.parsOf(); len(p) != 1 || p[0].Has("resource") {
		t.Fatalf("pushed request %v", p)
	}
}

// The code is redeemed at the overridden token endpoint, with the resources, and the authorization request goes to the overridden
// authorization endpoint. The discovery's addresses are not used.
func TestEndpointOverridesAndTheResourcesOfTheCodeRequest(t *testing.T) {
	f := newEGIssuer(t, true)
	_, h := egSite(t, f, func(is *signin.Issuer) {
		is.Resources = resources
		is.Endpoints = signin.Endpoints{Authorization: f.srv.URL + "/override/auth", Token: f.srv.URL + "/override/token"}
	}, "")
	w := login(t, h)
	to, _ := url.Parse(w.Header().Get("Location"))
	if to.Path != "/override/auth" {
		t.Fatalf("authorization request went to %s", to.Path)
	}
	f.mu.Lock()
	f.nonce = to.Query().Get("nonce")
	f.mu.Unlock()
	binding := strings.SplitN(strings.SplitN(strings.Join(w.Header().Values("Set-Cookie"), "\n"), ";", 2)[0], "\n", 2)[0]
	r := httptest.NewRequest(http.MethodGet, "https://docs.example.test"+core.PathCallback+"?code=c1&state="+url.QueryEscape(to.Query().Get("state")), nil)
	r.Header.Set("Cookie", binding)
	cw := httptest.NewRecorder()
	h.Callback(cw, r)
	if cw.Code != http.StatusFound {
		t.Fatalf("callback: %d %s", cw.Code, cw.Body.String())
	}
	toks := f.tokensOf()
	if len(toks) != 1 || strings.Join(toks[0]["resource"], " ") != strings.Join(resources, " ") || toks[0].Get("grant_type") != "authorization_code" {
		t.Fatalf("token requests %v", toks)
	}
	for _, p := range f.hits {
		if strings.HasPrefix(p, "/discovered/") {
			t.Fatalf("the discovery's endpoint %s was used", p)
		}
	}
}

// The end-session endpoint is overridden, and the post-logout redirect is a path, an https URL, none, or the site's root.
func TestThePostLogoutRedirectAndTheEndSessionOverride(t *testing.T) {
	for _, tc := range []struct {
		name, setting, want string // want: post_logout_redirect_uri, "-" for none
	}{
		{"the root", "", "https://docs.example.test/"},
		{"a path", "/loggedout", "https://docs.example.test/loggedout"},
		{"an https URL", "https://app.example.com/bye", "https://app.example.com/bye"},
		{"none", core.PostLogoutNone, "-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEGIssuer(t, false)
			_, h := egSite(t, f, func(is *signin.Issuer) { is.Endpoints.EndSession = f.srv.URL + "/override/logout" }, tc.setting)
			r := httptest.NewRequest(http.MethodPost, "https://docs.example.test"+core.PathLogout, nil)
			r.Header.Set("Accept", "application/json")
			r.Header.Set(core.CSRFHeader, core.CSRFValue)
			r.Header.Set("Origin", "https://docs.example.test")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			w := httptest.NewRecorder()
			h.Logout(w, r)
			var out struct {
				LogoutURL string `json:"logout_url"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			u, err := url.Parse(out.LogoutURL)
			if err != nil || u.Path != "/override/logout" || u.Query().Get("client_id") != "session-docs" {
				t.Fatalf("logout url %q", out.LogoutURL)
			}
			got := "-"
			if u.Query().Has("post_logout_redirect_uri") {
				got = u.Query().Get("post_logout_redirect_uri")
			}
			if got != tc.want {
				t.Fatalf("post_logout_redirect_uri %q, want %q", got, tc.want)
			}
		})
	}
}
