package signin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0039: two sites of one installation, each with its own issuer, its own keys and its own store keys, over one table and
// one key directory.
type twoSites struct {
	mem   *storetest.Store
	sites map[string]*issuersSite
}

func newTwoSites(t *testing.T) *twoSites {
	t.Helper()
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: signin.KeySlots("docs", "wiki"), StateDir: keyDir, AliasPrefix: "session", Installation: "vendor"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	out := &twoSites{mem: mem, sites: map[string]*issuersSite{}}
	for _, name := range []string{"docs", "wiki"} {
		fake := newFakeIssuer(t, true, http.StatusOK)
		blocks, err := sealertest.Tokens(t, keys, signin.TokenPurposes(name, nil))
		if err != nil {
			t.Fatal(err)
		}
		signer, identity, err := signin.Signers(blocks.Tokens)
		if err != nil {
			t.Fatal(err)
		}
		ev := &events{}
		c, err := core.New(core.Options{Items: items, Seal: blocks.Sealer, Audit: ev, Rules: core.Rules{Site: name, Host: name + ".example.test",
			Issuers: []core.SiteIssuer{{ID: "corp", Identifier: fake.srv.URL}},
			Routes:  []core.Route{{Prefix: "/", Mode: core.ModeSession}}}})
		if err != nil {
			t.Fatal(err)
		}
		h, err := signin.New(context.Background(), signin.Options{Core: c, Signer: signer, Identity: &identity,
			Issuers: []signin.Issuer{{ID: "corp", Label: "Corp", URL: fake.srv.URL, ClientID: "session-" + name, Scopes: []string{"openid"}}}})
		if err != nil {
			t.Fatal(err)
		}
		out.sites[name] = &issuersSite{core: c, handler: h, fakes: []*fakeIssuer{fake}, audit: ev}
	}
	return out
}

// at sends a GET to the site's own handler under its own host.
func (s *issuersSite) at(host, path string, cookies ...string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	s.handler.Register(mux)
	r := httptest.NewRequest(http.MethodGet, "https://"+host+path, nil)
	for _, c := range cookies {
		r.Header.Add("Cookie", c)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestEachSiteSignsInAtItsOwnIssuerAsItsOwnClient(t *testing.T) {
	ts := newTwoSites(t)
	for name, s := range ts.sites {
		w := s.at(name+".example.test", core.PathLogin+"?return_to=%2F")
		loc := w.Header().Get("Location")
		if w.Code != http.StatusFound || !strings.HasPrefix(loc, s.fakes[0].srv.URL+"/auth?") || !strings.Contains(loc, "client_id=session-"+name) {
			t.Fatalf("%s: %d %s", name, w.Code, loc)
		}
		if redirect := s.core.Rules().Host; redirect != name+".example.test" {
			t.Fatalf("%s host %q", name, redirect)
		}
	}
	docs, wiki := ts.sites["docs"], ts.sites["wiki"]
	if len(docs.fakes[0].pars) != 1 || len(wiki.fakes[0].pars) != 1 {
		t.Fatalf("PARs: %d at docs, %d at wiki", len(docs.fakes[0].pars), len(wiki.fakes[0].pars))
	}
	if docs.fakes[0].srv.URL == wiki.fakes[0].srv.URL {
		t.Fatal("one issuer for both")
	}
	if got := wiki.fakes[0].pars[0].Get("redirect_uri"); got != "https://wiki.example.test"+core.PathCallback {
		t.Fatalf("the redirect URI of wiki: %q", got)
	}
}

// Each site publishes its own keys: the key sets are disjoint, so an app of one site that trusts its JWKS cannot be shown a token
// the other's key signed.
func TestEachSitePublishesItsOwnKeySet(t *testing.T) {
	ts := newTwoSites(t)
	kids := map[string]map[string]bool{}
	for name, s := range ts.sites {
		w := s.at(name+".example.test", core.PathJWKS)
		var set struct {
			Keys []struct {
				Kid string `json:"kid"`
			} `json:"keys"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &set) != nil || len(set.Keys) == 0 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
		}
		kids[name] = map[string]bool{}
		for _, k := range set.Keys {
			kids[name][k.Kid] = true
		}
	}
	for k := range kids["docs"] {
		if kids["wiki"][k] {
			t.Fatalf("the key %s is in both key sets", k)
		}
	}
}

// A session of one site is not a session of the other, a logout of one ends its own, and every item the two wrote is under its
// site's prefix.
func TestASessionBelongsToItsSite(t *testing.T) {
	ts := newTwoSites(t)
	docs, wiki := ts.sites["docs"], ts.sites["wiki"]
	ctx := context.Background()
	idDocs, err := docs.core.Create(ctx, &core.Record{Subject: "alice", Issuer: docs.fakes[0].srv.URL, SID: "sid", IDToken: "i", AccessToken: "a"}, docs.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wiki.core.Load(ctx, idDocs); err == nil {
		t.Fatal("wiki opened a session of docs")
	}
	// The whoami of each answers for the cookie of its own site only.
	if w := docs.at("docs.example.test", core.PathWhoami, docs.core.CookieName()+"="+idDocs); w.Code != http.StatusOK {
		t.Fatalf("whoami at docs: %d", w.Code)
	}
	if w := wiki.at("wiki.example.test", core.PathWhoami, docs.core.CookieName()+"="+idDocs); w.Code == http.StatusOK {
		t.Fatalf("whoami at wiki with docs' cookie: %d", w.Code)
	}
	for _, k := range ts.mem.Keys() {
		if !strings.HasPrefix(k, "docs/") && !strings.HasPrefix(k, "wiki/") {
			t.Errorf("a key outside both prefixes: %q", k)
		}
	}
	// A back-channel logout is read by the site it is posted to, with that site's client id as audience.
	form := url.Values{"logout_token": {"not-a-token"}}
	r := httptest.NewRequest(http.MethodPost, "https://wiki.example.test"+core.PathBackChannel, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	wiki.handler.BackChannel(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("a bad logout token: %d", w.Code)
	}
	if _, err := docs.core.Load(ctx, idDocs); err != nil {
		t.Fatalf("docs' session after a request at wiki: %v", err)
	}
}
