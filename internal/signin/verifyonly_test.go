package signin_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Verify-only issuers (decision 0040, login: false), the sign-in handler's part: an issuer that only vouches for bearer tokens is
// read from discovery for its key set, is on no sign-in page, is named by no ?issuer=, and needs no client assertion.

// verifyOnlySite is a site of the login issuers given (corp, partner, ...) and one verify-only issuer, robots: the route /api/ takes
// both kinds of caller on a site with a login issuer, and bearer callers only on a site with none.
type verifyOnlySite struct {
	core    *core.Core
	handler *signin.Handler
	robots  *keyIssuer
	login   []*fakeIssuer
	tokens  *sealer.Block
}

func newVerifyOnlySite(t *testing.T, robots *keyIssuer, login ...*fakeIssuer) *verifyOnlySite {
	t.Helper()
	hasLogin := len(login) > 0
	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: signin.KeySlots("docs"), StateDir: keyDir, AliasPrefix: "session", Installation: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	blocks, err := sealertest.Tokens(t, keys, signin.TokenPurposesFor("docs", nil, hasLogin))
	if err != nil {
		t.Fatal(err)
	}
	signer, identity, err := signin.Signers(blocks.Tokens)
	if err != nil {
		t.Fatal(err)
	}
	if !hasLogin {
		signer = signin.Signer{} // what the host does: no ring, no signer for the client assertion
	}
	var urls []core.SiteIssuer
	var issuers []signin.Issuer
	for i, f := range login {
		urls = append(urls, core.SiteIssuer{ID: issuerIDs[i], Identifier: f.srv.URL})
		issuers = append(issuers, signin.Issuer{ID: issuerIDs[i], Label: []string{"Example Corp", "Example Partner"}[i], URL: f.srv.URL,
			ClientID: "session-" + issuerIDs[i], Scopes: []string{"openid"}})
	}
	urls = append(urls, core.SiteIssuer{ID: "robots", Identifier: robots.srv.URL, VerifyOnly: true})
	issuers = append(issuers, signin.Issuer{ID: "robots", URL: robots.srv.URL, VerifyOnly: true})
	callers := core.CallersBoth
	routes := []core.Route{{Name: "api", Prefix: "/api/", Mode: core.ModeIdentityHeader, Callers: callers, Bearer: core.BearerRoute{Audience: apiAud}}}
	if hasLogin {
		routes = append(routes, core.Route{Prefix: "/", Mode: core.ModeSession})
	} else {
		routes[0].Callers = core.CallersBearer
	}
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	c, err := core.New(core.Options{Items: items, Seal: blocks.Sealer, Identity: identity, Rules: core.Rules{Site: "docs",
		Host: "docs.example.test", Issuers: urls, Routes: routes}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := signin.New(context.Background(), signin.Options{Core: c, Issuers: issuers, Signer: signer, Identity: &identity})
	if err != nil {
		t.Fatal(err)
	}
	return &verifyOnlySite{core: c, handler: h, robots: robots, login: login, tokens: blocks}
}

func (s *verifyOnlySite) get(path string, cookies ...string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	s.handler.Register(mux)
	r := httptest.NewRequest(http.MethodGet, "https://docs.example.test"+path, nil)
	for _, c := range cookies {
		r.Header.Add("Cookie", c)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

// token is an access token of the robots issuer for the route /api/, signed by k.
func (s *verifyOnlySite) token(t *testing.T, k signer) string {
	t.Helper()
	now := time.Now()
	return k.mint(t, core.BearerTypATJWT, map[string]any{"iss": s.robots.srv.URL, "sub": "robot-1", "aud": apiAud,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "groups": []string{"robots"}})
}

func (s *verifyOnlySite) call(token string) core.Decision {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+token)
	return s.core.Check(context.Background(), core.Request{Method: "GET", Host: "docs.example.test", Path: "/api/x", Header: h})
}

// idp reads the idp claim of the identity header of a decision, whose signature the core made and this test does not check.
func idp(t *testing.T, d core.Decision) string {
	t.Helper()
	parts := strings.Split(d.Set[core.IdentityHeader], ".")
	if len(parts) != 3 {
		t.Fatalf("identity header %q", d.Set[core.IdentityHeader])
	}
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct{ Idp string }
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c.Idp
}

func TestABearerOfAVerifyOnlyIssuerIsAccepted(t *testing.T) {
	robots := newKeyIssuer(t)
	k := newSigner(t, "k1")
	robots.publish(k.jwk())
	s := newVerifyOnlySite(t, robots, twoFakes(t)...)
	d := s.call(s.token(t, k))
	if d.Outcome != core.Allow || d.Subject != "robot-1" || d.Reason != "bearer" || idp(t, d) != "robots" {
		t.Fatalf("got %+v", d)
	}
	// A key that is not the issuer's, and a token of a login issuer's name that the keys of robots made.
	if d := s.call(s.token(t, newSigner(t, "k1"))); d.Status != 401 {
		t.Fatalf("a key that is not the issuer's: %+v", d)
	}
	// The site never asked a login issuer for anything: no PAR, no client assertion.
	for i, f := range s.login {
		if len(f.pars) != 0 {
			t.Errorf("the login issuer %d got %d PAR requests", i, len(f.pars))
		}
	}
	// The protected resource metadata names every issuer, the verify-only one too.
	doc, ok := s.core.ProtectedResource()
	if !ok || !strings.Contains(string(doc), robots.srv.URL) {
		t.Fatalf("%s %v", doc, ok)
	}
}

func TestTheSignInPageOmitsAVerifyOnlyIssuer(t *testing.T) {
	robots := newKeyIssuer(t)
	s := newVerifyOnlySite(t, robots, twoFakes(t)...)
	w := s.get(core.PathSignIn + "?return_to=%2Fapp")
	body := w.Body.String()
	if w.Code != http.StatusOK || strings.Count(body, "Sign in with") != 2 ||
		!strings.Contains(body, "Example Corp") || !strings.Contains(body, "Example Partner") {
		t.Fatalf("%d\n%s", w.Code, body)
	}
	if strings.Contains(body, "robots") || strings.Contains(body, robots.srv.URL) {
		t.Fatalf("the page names the verify-only issuer:\n%s", body)
	}
	// ?issuer= never names it, on the page or at the login, and a remembered choice that names it is no choice.
	for _, p := range []string{core.PathSignIn + "?issuer=robots", core.PathLogin + "?issuer=robots"} {
		if w := s.get(p); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := s.get(core.PathLogin+"?return_to=%2Fx", s.core.ChoiceCookieName()+"=robots"); w.Code != http.StatusFound ||
		w.Header().Get("Location") != core.PathSignIn+"?return_to=%2Fx" {
		t.Errorf("a remembered verify-only issuer: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// With one login issuer and a verify-only one the site still has "its only issuer" for the sign-in: the page is skipped.
func TestAVerifyOnlyIssuerDoesNotCountAmongTheIssuersOfTheSignIn(t *testing.T) {
	s := newVerifyOnlySite(t, newKeyIssuer(t), newFakeIssuer(t, true, http.StatusOK))
	w := s.get(core.PathSignIn + "?return_to=%2Fapp")
	if w.Code != http.StatusFound || w.Header().Get("Location") != core.PathLogin+"?issuer=corp&return_to=%2Fapp" {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Location"))
	}
}

// A site whose issuers are all verify-only has no sign-in and no client assertion: its key set is the identity header's alone, and
// the sign-in paths answer 404. (Its client-assertion keys are still provisioned, unused: see the next test.)
func TestASiteOfVerifyOnlyIssuersAloneHasNoSignInAndNoClientAssertion(t *testing.T) {
	robots := newKeyIssuer(t)
	k := newSigner(t, "k1")
	robots.publish(k.jwk())
	s := newVerifyOnlySite(t, robots)
	if d := s.call(s.token(t, k)); d.Outcome != core.Allow || idp(t, d) != "robots" {
		t.Fatalf("got %+v", d)
	}
	for _, p := range []string{core.PathSignIn, core.PathLogin, core.PathSignIn + "?issuer=robots", core.PathLogin + "?issuer=robots"} {
		if w := s.get(p); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	// The key set holds the identity header's key and no other.
	w := s.get(core.PathJWKS)
	var set struct{ Keys []struct{ Kid string } }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &set) != nil || len(set.Keys) != 1 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// The token block has the one ring, and no slot of the client assertion.
	res, err := s.tokens.Tokens.Ring(context.Background(), connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	var purposes []string
	for _, r := range res.Msg.GetRings() {
		purposes = append(purposes, r.GetPurpose())
	}
	if !slices.Equal(purposes, []string{signin.PurposeIdentityHeader}) {
		t.Fatalf("rings %v", purposes)
	}
}

// The key slots are the installation's (decision 0039, D4): a verify-only site still has client-assertion keys provisioned but
// unused. What a verify-only site drops is the ring and the client assertion itself: the token block has the identity header's
// ring alone, and no client assertion is made.
func TestAVerifyOnlySiteKeepsItsClientAssertionKeySlotsButHasNoRingForThem(t *testing.T) {
	names := func(slots []atoomx.KeySlot) string {
		var n []string
		for _, k := range slots {
			n = append(n, k.Declaration.Name)
		}
		return strings.Join(n, " ")
	}
	if got := names(signin.KeySlots("docs")); got != "client-assertion-docs-a client-assertion-docs-b identity-header-docs-a identity-header-docs-b" {
		t.Fatalf("the slots of a site: %s", got)
	}
	if got := signin.RingPurposesFor(true); !slices.Equal(got, signin.RingPurposes) {
		t.Fatalf("rings of a login site %v", got)
	}
	if got := signin.RingPurposesFor(false); !slices.Equal(got, []string{signin.PurposeIdentityHeader}) {
		t.Fatalf("rings %v", got)
	}
	ps := signin.TokenPurposesFor("docs", signin.CurrentSlots{signin.PurposeIdentityHeader: signin.SlotB}, false)
	if len(ps) != 1 || ps[0].Name != signin.PurposeIdentityHeader || ps[0].Ring.Current != "identity-header-docs-b" {
		t.Fatalf("%+v", ps)
	}
	// The drivers bind every slot of the installation, the client assertion's too, and the token block uses none of them: the software
	// driver, which makes a key when a ring asks for it, makes none for the client assertion.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: signin.KeySlots("docs"), StateDir: dir, AliasPrefix: "session", Installation: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	blocks, err := sealertest.Tokens(t, keys, signin.TokenPurposesFor("docs", nil, false))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var made []string
	for _, e := range entries {
		made = append(made, e.Name())
	}
	if got := keys.Driver("client-assertion-docs-a"); got != atoomx.DriverSoftware {
		t.Fatalf("the client assertion's slot is bound as on every site: driver %q", got)
	}
	if strings.Contains(strings.Join(made, " "), "client-assertion") {
		t.Fatalf("no ring asks for a client assertion's key: %v", made)
	}
	res, err := blocks.Tokens.Ring(context.Background(), connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Msg.GetRings() {
		if r.GetPurpose() != signin.PurposeIdentityHeader {
			t.Fatalf("a ring of %s on a verify-only site", r.GetPurpose())
		}
	}
}

func TestAVerifyOnlyIssuerWithoutKeysOrALoginIssuerWithoutASignerIsRefused(t *testing.T) {
	// A discovery document without jwks_uri: a verify-only issuer is there for its keys.
	mux := http.NewServeMux()
	var u string
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": u, "authorization_endpoint": u + "/auth", "token_endpoint": u + "/token",
			"id_token_signing_alg_values_supported": []string{"ES256"}})
	})
	nokeys := httptest.NewServer(mux)
	t.Cleanup(nokeys.Close)
	u = nokeys.URL
	keys := newTestSigners(t)
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	c, err := core.New(core.Options{Items: items, Seal: keys.sealer, Rules: core.Rules{Site: "docs", Host: "docs.example.test",
		Issuers: []core.SiteIssuer{{ID: "robots", Identifier: u, VerifyOnly: true}},
		Routes:  []core.Route{{Prefix: "/", Mode: core.ModeSession, Callers: core.CallersBearer, Bearer: core.BearerRoute{Audience: apiAud}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signin.New(context.Background(), signin.Options{Core: c, Signer: keys.client,
		Issuers: []signin.Issuer{{ID: "robots", URL: u, VerifyOnly: true}}}); err == nil || !strings.Contains(err.Error(), "jwks_uri") {
		t.Fatalf("a verify-only issuer with no keys: %v", err)
	}
	// A login issuer needs the client assertion's signer.
	f := newFakeIssuer(t, true, http.StatusOK)
	c2, err := core.New(core.Options{Items: items, Seal: keys.sealer, Rules: core.Rules{Site: "docs", Host: "docs.example.test",
		Issuers: []core.SiteIssuer{{ID: "corp", Identifier: f.srv.URL}}, Routes: []core.Route{{Prefix: "/", Mode: core.ModeSession}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signin.New(context.Background(), signin.Options{Core: c2,
		Issuers: []signin.Issuer{{ID: "corp", Label: "Corp", URL: f.srv.URL, ClientID: "session-docs", Scopes: []string{"openid"}}}}); err == nil {
		t.Fatal("a login issuer with no signer")
	}
}
