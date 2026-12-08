package signin_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Bearer callers (decision 0040): the issuer's key set for access tokens, behind the check, over a fake issuer whose key set the test
// changes and counts.

const apiAud = "https://api.example.test/"

// stepClock is the clock of the site and of the key set.
type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *stepClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// keyIssuer is an issuer with discovery and a key set that the test controls. The sign-in at it is without PAR: no test here signs in.
type keyIssuer struct {
	srv     *httptest.Server
	mu      sync.Mutex
	keys    []jose.JSONWebKey
	status  int
	control string // the Cache-Control of the key set
	fetches atomic.Int64
}

func newKeyIssuer(t *testing.T) *keyIssuer {
	t.Helper()
	f := &keyIssuer{status: http.StatusOK}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/auth",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"ES256"}})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		f.fetches.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.control != "" {
			w.Header().Set("Cache-Control", f.control)
		}
		w.WriteHeader(f.status)
		if f.status == http.StatusOK {
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: f.keys})
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *keyIssuer) publish(keys ...jose.JSONWebKey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = keys
}

func (f *keyIssuer) set(status int, control string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.control = status, control
}

// signer is a key of the issuer: its private key, and the public JWK the issuer publishes.
type signer struct {
	kid  string
	priv *ecdsa.PrivateKey
}

func newSigner(t *testing.T, kid string) signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{kid: kid, priv: k}
}

func (s signer) jwk() jose.JSONWebKey {
	return jose.JSONWebKey{Key: &s.priv.PublicKey, KeyID: s.kid, Algorithm: "ES256", Use: "sig"}
}

func (s signer) mint(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()
	sg, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: s.priv},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", s.kid))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	obj, err := sg.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type bearerSite struct {
	handler *signin.Handler
	core    *core.Core
	issuer  *keyIssuer
	clock   *stepClock
}

func newBearerSite(t *testing.T, f *keyIssuer, typ string) *bearerSite {
	t.Helper()
	clk := &stepClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	keys := newTestSigners(t)
	mem := storetest.New(clk.Now)
	items, stop := mem.Client()
	t.Cleanup(stop)
	c, err := core.New(core.Options{Items: items, Seal: keys.sealer, Identity: keys.identity, Now: clk.Now, Rules: core.Rules{
		Site: "docs", Host: "docs.example.test",
		Issuers: []core.SiteIssuer{{ID: "corp", Identifier: f.srv.URL, BearerTyp: typ}},
		Routes: []core.Route{
			{Name: "api", Prefix: "/api/", Mode: core.ModeIdentityHeader, Callers: core.CallersBearer, Bearer: core.BearerRoute{Audience: apiAud}},
			{Prefix: "/", Mode: core.ModeSession},
		}}})
	if err != nil {
		t.Fatal(err)
	}
	identity := keys.identity
	h, err := signin.New(context.Background(), signin.Options{Core: c, Signer: keys.client, Identity: &identity, Now: clk.Now,
		Issuers: []signin.Issuer{{ID: "corp", Label: "Example Corp", URL: f.srv.URL, ClientID: "session-docs", Scopes: []string{"openid"}, WithoutPAR: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return &bearerSite{handler: h, core: c, issuer: f, clock: clk}
}

func (s *bearerSite) claims() map[string]any {
	now := s.clock.Now()
	return map[string]any{"iss": s.issuer.srv.URL, "sub": "alice", "aud": apiAud, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"groups": []string{"staff"}}
}

func (s *bearerSite) check(token string) core.Decision {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+token)
	return s.core.Check(context.Background(), core.Request{Method: "GET", Host: "docs.example.test", Path: "/api/x", Header: h})
}

func (s *bearerSite) allowed(t *testing.T, token string) {
	t.Helper()
	if d := s.check(token); d.Outcome != core.Allow || d.Subject != "alice" {
		t.Fatalf("got %+v", d)
	}
}

func (s *bearerSite) refused(t *testing.T, token string) {
	t.Helper()
	if d := s.check(token); d.Outcome != core.Deny || d.Status != 401 || d.Reason != "invalid_token" {
		t.Fatalf("got %+v", d)
	}
}

// The whole way, through discovery: the key set the issuer's discovery names verifies the token, and the identity header comes out.
func TestABearerIsVerifiedAgainstTheIssuersDiscoveredKeys(t *testing.T) {
	f := newKeyIssuer(t)
	k1 := newSigner(t, "k1")
	f.publish(k1.jwk())
	s := newBearerSite(t, f, "")
	if f.fetches.Load() != 0 {
		t.Fatal("the keys were fetched before a token needed them")
	}
	d := s.check(k1.mint(t, core.BearerTypATJWT, s.claims()))
	if d.Outcome != core.Allow || d.Set[core.IdentityHeader] == "" || d.Reason != "bearer" {
		t.Fatalf("got %+v", d)
	}
	s.allowed(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
	if f.fetches.Load() != 1 {
		t.Fatalf("%d fetches for tokens of one key", f.fetches.Load())
	}
	// The typ is the issuer's setting.
	s.refused(t, k1.mint(t, "JWT", s.claims()))
	// A key that is not the issuer's.
	s.refused(t, newSigner(t, "k1").mint(t, core.BearerTypATJWT, s.claims()))
}

func TestAnIssuerWhoseAccessTokensAreJWTNeedsTheSetting(t *testing.T) {
	f := newKeyIssuer(t)
	k1 := newSigner(t, "k1")
	f.publish(k1.jwk())
	s := newBearerSite(t, f, core.BearerTypJWT)
	s.allowed(t, k1.mint(t, core.BearerTypJWT, s.claims()))
	s.refused(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
}

// Only asymmetric algorithms: never none, never an HMAC, not even one keyed with the issuer's public key.
func TestOnlyAsymmetricAlgorithmsVerify(t *testing.T) {
	f := newKeyIssuer(t)
	k1 := newSigner(t, "k1")
	f.publish(k1.jwk())
	s := newBearerSite(t, f, "")
	b64 := func(v any) string {
		j, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(j)
	}
	claims := b64(s.claims())
	for name, head := range map[string]map[string]any{
		"none":  {"alg": "none", "typ": core.BearerTypATJWT, "kid": "k1"},
		"HS256": {"alg": "HS256", "typ": core.BearerTypATJWT, "kid": "k1"},
	} {
		unsigned := b64(head) + "." + claims
		sig := ""
		if name == "HS256" {
			pub, _ := json.Marshal(k1.jwk())
			m := hmac.New(sha256.New, pub)
			m.Write([]byte(unsigned))
			sig = base64.RawURLEncoding.EncodeToString(m.Sum(nil))
		} else {
			sig = base64.RawURLEncoding.EncodeToString([]byte("x"))
		}
		if d := s.check(unsigned + "." + sig); d.Status != 401 {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// An empty signature of alg none is not a JWS with three non-empty parts.
	if d := s.check(b64(map[string]any{"alg": "none", "typ": core.BearerTypATJWT}) + "." + claims + "."); d.Status != 401 {
		t.Errorf("none, no signature: %+v", d)
	}
}

// An unknown kid makes one fetch, and no more until the floor has passed: tokens with random kids cannot make the check hammer the
// issuer. A key the issuer then publishes is trusted after the floor.
func TestUnknownKeysFetchOncePerFloor(t *testing.T) {
	f := newKeyIssuer(t)
	k1, k2 := newSigner(t, "k1"), newSigner(t, "k2")
	f.publish(k1.jwk())
	s := newBearerSite(t, f, "")
	s.allowed(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
	if f.fetches.Load() != 1 {
		t.Fatalf("fetches %d", f.fetches.Load())
	}
	// The issuer rotates. A token of the new key within the floor is refused without a fetch.
	f.publish(k1.jwk(), k2.jwk())
	for range 20 {
		s.refused(t, newSigner(t, "random").mint(t, core.BearerTypATJWT, s.claims()))
	}
	s.refused(t, k2.mint(t, core.BearerTypATJWT, s.claims()))
	if f.fetches.Load() != 1 {
		t.Fatalf("%d fetches inside the floor", f.fetches.Load())
	}
	s.clock.Add(signin.BearerKeysFloor + time.Second)
	s.allowed(t, k2.mint(t, core.BearerTypATJWT, s.claims()))
	if f.fetches.Load() != 2 {
		t.Fatalf("%d fetches after the floor", f.fetches.Load())
	}
	// Random kids after that make one fetch for the window, not one each.
	s.clock.Add(signin.BearerKeysFloor + time.Second)
	for range 20 {
		s.refused(t, newSigner(t, "random").mint(t, core.BearerTypATJWT, s.claims()))
	}
	if f.fetches.Load() != 3 {
		t.Fatalf("%d fetches for 20 unknown kids", f.fetches.Load())
	}
}

// A key the issuer removes is trusted for the issuer's Cache-Control and no longer, never for the life of the process.
func TestARemovedKeyIsTrustedOnlyUntilTheCacheEnds(t *testing.T) {
	f := newKeyIssuer(t)
	k1, k2 := newSigner(t, "k1"), newSigner(t, "k2")
	f.publish(k1.jwk(), k2.jwk())
	f.set(http.StatusOK, "public, max-age=300")
	s := newBearerSite(t, f, "")
	s.allowed(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
	f.publish(k2.jwk()) // k1 is removed
	s.clock.Add(4 * time.Minute)
	s.allowed(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
	s.clock.Add(2 * time.Minute) // past max-age
	s.refused(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
	s.allowed(t, k2.mint(t, core.BearerTypATJWT, s.claims()))
}

// The issuer's keys cannot be fetched: a 503 and not a 401, until the cache ends the keys already held still verify, and an outage
// is not fetched at again inside the floor.
func TestAnIssuerWhoseKeysCannotBeFetchedIsA503(t *testing.T) {
	f := newKeyIssuer(t)
	k1 := newSigner(t, "k1")
	f.publish(k1.jwk())
	f.set(http.StatusInternalServerError, "")
	s := newBearerSite(t, f, "")
	for range 5 {
		if d := s.check(k1.mint(t, core.BearerTypATJWT, s.claims())); d.Outcome != core.Unavailable || d.Status != 503 {
			t.Fatalf("got %+v", d)
		}
	}
	if f.fetches.Load() != 1 {
		t.Fatalf("%d fetches of a key set that is down, inside the floor", f.fetches.Load())
	}
	// It comes back.
	f.set(http.StatusOK, "max-age=120")
	s.clock.Add(signin.BearerKeysFloor + time.Second)
	s.allowed(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
	// It goes down again: the keys held verify until their cache ends, and then the answer is 503.
	f.set(http.StatusInternalServerError, "")
	s.clock.Add(time.Minute)
	s.allowed(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
	s.clock.Add(2 * time.Minute)
	if d := s.check(k1.mint(t, core.BearerTypATJWT, s.claims())); d.Outcome != core.Unavailable {
		t.Fatalf("got %+v", d)
	}
	// A body that is no key set is an outage too.
	f.set(http.StatusOK, "")
	f.publish()
	s.clock.Add(signin.BearerKeysFloor + time.Second)
	if d := s.check(k1.mint(t, core.BearerTypATJWT, s.claims())); d.Outcome != core.Unavailable {
		t.Fatalf("got %+v", d)
	}
}

// A key set may hold keys that are not public, or of another use or algorithm: they never verify a token.
func TestKeysThatAreNotForVerifyingAreSkipped(t *testing.T) {
	f := newKeyIssuer(t)
	k1 := newSigner(t, "k1")
	enc := k1.jwk()
	enc.Use = "enc"
	wrongAlg := k1.jwk()
	wrongAlg.Algorithm = "ES384"
	f.publish(enc, wrongAlg, jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "k1", Algorithm: "HS256"})
	s := newBearerSite(t, f, "")
	s.refused(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
	f.publish(k1.jwk())
	s.clock.Add(signin.BearerKeysFloor + time.Second)
	s.allowed(t, k1.mint(t, core.BearerTypATJWT, s.claims()))
}

// A site with no route that takes a bearer needs no jwks_uri and makes no key set; one with such a route refuses an issuer without it.
func TestAnIssuerWithoutJWKSIsRefusedForABearerRoute(t *testing.T) {
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/auth", "token_endpoint": base + "/token"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base = srv.URL
	keys := newTestSigners(t)
	mem := storetest.New(nil)
	items, stop := mem.Client()
	defer stop()
	identity := keys.identity
	for name, routes := range map[string][]core.Route{
		"no bearer route": {{Prefix: "/", Mode: core.ModeSession}},
		"a bearer route":  {{Prefix: "/", Mode: core.ModeSession, Callers: core.CallersBearer, Bearer: core.BearerRoute{Audience: apiAud}}},
	} {
		c, err := core.New(core.Options{Items: items, Seal: keys.sealer, Rules: core.Rules{Site: "docs", Host: "docs.example.test",
			Issuers: []core.SiteIssuer{{ID: "corp", Identifier: base}}, Routes: routes}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = signin.New(context.Background(), signin.Options{Core: c, Signer: keys.client, Identity: &identity,
			Issuers: []signin.Issuer{{ID: "corp", Label: "Corp", URL: base, ClientID: "session-docs", Scopes: []string{"openid"}, WithoutPAR: true}}})
		if (err != nil) != strings.HasPrefix(name, "a bearer") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The protected resource metadata (RFC 9728, decision 0040): the site's origin and its issuers, served at the well-known path by a
// site with a route that takes a bearer, and by no other.
func TestTheProtectedResourceMetadata(t *testing.T) {
	f := newKeyIssuer(t)
	s := newBearerSite(t, f, core.BearerTypATJWT)
	mux := http.NewServeMux()
	s.handler.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := http.Get(srv.URL + core.PathProtectedResource)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("%d %v", res.StatusCode, res.Header)
	}
	want := `{"resource":"https://docs.example.test","authorization_servers":["` + f.srv.URL + `"],"bearer_methods_supported":["header"]}`
	if string(body) != want {
		t.Fatalf("the document\n got %s\nwant %s", body, want)
	}
	// The challenge of a 401 names this very address.
	d := s.check("forged")
	if got := d.Headers["www-authenticate"]; len(got) != 1 || !strings.Contains(got[0], `resource_metadata="https://docs.example.test`+core.PathProtectedResource+`"`) {
		t.Fatalf("the challenge %v", got)
	}
	// Only GET (and so HEAD): another method is refused.
	res, err = http.Post(srv.URL+core.PathProtectedResource, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", res.StatusCode)
	}
}

func TestASiteWithNoBearerRouteServesNoMetadata(t *testing.T) {
	f := newKeyIssuer(t)
	keys := newTestSigners(t)
	mem := storetest.New(nil)
	items, stop := mem.Client()
	defer stop()
	c, err := core.New(core.Options{Items: items, Seal: keys.sealer, Rules: core.Rules{Site: "docs", Host: "docs.example.test",
		Issuers: []core.SiteIssuer{{ID: "corp", Identifier: f.srv.URL}}, Routes: []core.Route{{Prefix: "/", Mode: core.ModeSession}}}})
	if err != nil {
		t.Fatal(err)
	}
	identity := keys.identity
	h, err := signin.New(context.Background(), signin.Options{Core: c, Signer: keys.client, Identity: &identity,
		Issuers: []signin.Issuer{{ID: "corp", Label: "Corp", URL: f.srv.URL, ClientID: "session-docs", Scopes: []string{"openid"}, WithoutPAR: true}}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, core.PathProtectedResource, nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("a site with no bearer route: %d %s", w.Code, w.Body)
	}
}
