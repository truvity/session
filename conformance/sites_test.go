package conformance_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc"

	"github.com/truvity/atoom/key/awskms"

	"github.com/truvity/session/conformance/echo"
	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/envoy"
	"github.com/truvity/session/internal/exchange"
	"github.com/truvity/session/internal/kctest"
	"github.com/truvity/session/internal/nginx"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/sites"
	"github.com/truvity/session/internal/storetest"
)

// Several sites of one installation behind one proxy (decision 0039): one session service, one store, one set of listeners, and two
// hosts, docs and wiki, each with its own issuer, keys and routes. The proxy's examples are the ones every other scenario runs. Only
// wiki has routes for callers without a browser, so only wiki has protected resource metadata.

// TestSites runs the scenarios through each host in turn. It needs no browser.
func TestSites(t *testing.T) {
	kc := kctest.Need(t)
	for _, h := range hosts {
		t.Run(h.name, func(t *testing.T) {
			docs, wiki := newSitesStand(t, kc)
			h.start(t, docs)
			runSites(t, docs, wiki)
		})
	}
}

// newSitesStand makes the installation of two sites and returns a stand for each: both have the proxy, the listeners and the store
// of the installation, and each its own host, issuer, core and audit.
func newSitesStand(t *testing.T, kc *kctest.Keycloak) (docs, wiki *stand) {
	t.Helper()
	ctx := context.Background()
	proxyPort := freePort(t)
	proxy := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	target := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", proxyPort)}
	front := httptest.NewUnstartedServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Host = r.In.Host
	}})
	front.StartTLS()
	t.Cleanup(front.Close)
	frontPort := front.Listener.Addr().(*net.TCPAddr).Port

	// The issuer reads a site's keys and posts its back-channel logout at the site's own host, which the proxy routes by; the
	// forwarder is the test's stand-in for the public address a deployment declares, and it sets the host the issuer cannot.
	forwarder := func(host string) string {
		srv := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = host
		}})
		t.Cleanup(srv.Close)
		return srv.URL
	}

	mem := storetest.New(nil)
	items, stopItems := mem.Client()
	t.Cleanup(stopItems)
	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	slots := signin.KeySlots("docs", "wiki")
	choices, err := atoomx.ParseKeyChoices(nil, slots)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: slots, Choices: choices, StateDir: keyDir, Installation: "vendor",
		KMS: func() (awskms.API, error) { return nil, fmt.Errorf("the conformance suite runs without AWS") }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	wrapping := sealertest.Wrapping(t)
	secret := kctest.Password()

	var list []*sites.Site
	build := func(name string, routeList []core.Route, robots []kctest.Robot) *stand {
		st := &stand{kc: kc, mem: mem, robotSecret: secret, proxy: proxy, keys: keys, wrapping: wrapping, ringItems: items}
		st.host = fmt.Sprintf("%s.example.test:%d", name, frontPort)
		st.origin = "https://" + st.host
		person := kctest.Person{Username: "user-" + name, Password: kctest.Password(), Email: "user@" + name + ".example.test", Groups: []string{"staff"}}
		is := standIssuer{id: "corp", label: "Example Corp " + name, person: person}
		is.realm = "session-conformance-" + name + "-" + strings.ToLower(core.NewID()[:8])
		client := "session-" + name
		fwd := forwarder(st.host)
		is.issuer = kc.Realm(t, kctest.RealmSpec{Realm: is.realm, ClientID: client, RedirectURI: st.origin + core.PathCallback,
			PostLogoutURI: st.origin + "/", BackChannelURL: fwd + core.PathBackChannel, JWKSURL: fwd + core.PathJWKS,
			People: []kctest.Person{person}, Robots: robots})
		st.issuers = []standIssuer{is}
		st.realm, st.issuer, st.person = is.realm, is.issuer, person

		blocks, err := sealertest.TokensOn(t, sealertest.Options{Keys: keys, Purposes: signin.TokenPurposes(name, nil), Items: items, Wrapping: wrapping,
			Site: name})
		if err != nil {
			t.Fatal(err)
		}
		signer, identity, err := signin.Signers(blocks.Tokens)
		if err != nil {
			t.Fatal(err)
		}
		ex, err := exchange.New(ctx, exchange.Options{Issuer: is.issuer, ClientID: client, Asserter: signer})
		if err != nil {
			t.Fatal(err)
		}
		st.audit = &records{}
		tr, stopAudit := audit.NewLines(st.audit).Mount()
		t.Cleanup(stopAudit)
		auditor, err := audit.New(audit.Options{Transport: tr, Pseudonyms: blocks.Sealer, Release: "0.0.0-test", Scope: "development"})
		if err != nil {
			t.Fatal(err)
		}
		c, err := core.New(core.Options{Items: items, Seal: blocks.Sealer, Issuers: map[string]core.Issuer{is.issuer: ex}, Identity: identity, Audit: auditor,
			Rules: core.Rules{Site: name, Host: st.host, Routes: routeList, Issuers: []core.SiteIssuer{{ID: is.id, Identifier: is.issuer}},
				StoreTimeout: 500 * time.Millisecond}})
		if err != nil {
			t.Fatal(err)
		}
		st.core = c
		h, err := signin.New(ctx, signin.Options{Core: c, Signer: signer, Identity: &identity,
			Issuers: []signin.Issuer{{ID: is.id, Label: is.label, URL: is.issuer, ClientID: client, Scopes: []string{"openid", "profile", "email"}}}})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		h.Register(mux)
		list = append(list, &sites.Site{Name: name, Host: st.host, Core: c, Handler: mux})
		return st
	}
	docs = build("docs", routes, nil)
	wiki = build("wiki", append(append([]core.Route{}, bearerRoutes...), routes...), []kctest.Robot{
		{ClientID: robotClient, Secret: secret, Audience: robotsAudience, Groups: []string{"robots"}, RFC9068: true},
		{ClientID: strangerClient, Secret: secret, Audience: "someone-else", Groups: []string{"robots"}, RFC9068: true},
	})
	table, err := sites.New(list, sites.Options{})
	if err != nil {
		t.Fatal(err)
	}

	gl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	authv3.RegisterAuthorizationServer(gs, &envoy.GRPC{Core: table})
	go func() { _ = gs.Serve(gl) }()
	t.Cleanup(gs.Stop)
	docs.ports = map[string]int{
		"PROXY_PORT":          proxyPort,
		"SESSION_GRPC_PORT":   gl.Addr().(*net.TCPAddr).Port,
		"SESSION_HTTP_PORT":   serveOn(t, &envoy.HTTP{Core: table, Prefix: "/check"}),
		"SESSION_CHECK_PORT":  serveOn(t, &nginx.Handler{Core: table, Pages: table.ErrorPage}),
		"SESSION_SIGNIN_PORT": serveOn(t, table),
		"SITE_PORT":           serveOn(t, echo.Handler()),
	}
	wiki.ports = docs.ports
	return docs, wiki
}

func runSites(t *testing.T, docs, wiki *stand) {
	get := func(host, path string, h ...string) answer {
		t.Helper()
		a, err := raw(docs.proxy, http.MethodGet, path, host, h...)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	both := []*stand{docs, wiki}

	t.Run("each host answers its own site: a public route, a protected one", func(t *testing.T) {
		for _, st := range both {
			if a := get(st.host, "/assets/x"); a.status != http.StatusOK {
				t.Errorf("%s /assets/x: %d %s", st.host, a.status, a.body)
			}
			a := get(st.host, "/app/x")
			if a.status != http.StatusUnauthorized || a.body != loginRequiredBody {
				t.Errorf("%s /app/x: %d %s", st.host, a.status, a.body)
			}
		}
	})

	t.Run("a host no site has is a 404 no_site, on every path", func(t *testing.T) {
		port := strings.TrimPrefix(docs.host, "docs.example.test")
		for _, host := range []string{"stranger.example.test" + port, "docs.example.test", "wiki.example.test:8443", "sub.docs.example.test" + port,
			"docs.example.test.:" + strings.TrimPrefix(port, ":")} {
			for _, path := range []string{"/assets/x", "/app/x", core.PathLogin, core.PathJWKS, core.PathProtectedResource} {
				a := get(host, path)
				if a.status != http.StatusNotFound || (path != core.PathJWKS && !strings.Contains(a.body, "no_site") && !strings.Contains(a.body, "not found")) {
					t.Errorf("%s %s: %d %s", host, path, a.status, a.body)
				}
				if a.status == http.StatusOK {
					t.Errorf("%s %s was answered", host, path)
				}
			}
		}
	})

	t.Run("the sign-in of each site goes to its own issuer as its own client", func(t *testing.T) {
		for _, st := range both {
			a := get(st.host, core.PathLogin+"?return_to=%2F")
			loc := a.header.Get("Location")
			name := strings.SplitN(st.host, ".", 2)[0]
			if a.status != http.StatusFound || !strings.HasPrefix(loc, st.issuer+"/protocol/openid-connect/auth?") || !strings.Contains(loc, "client_id=session-"+name) {
				t.Errorf("%s: %d %s", st.host, a.status, loc)
			}
		}
	})

	t.Run("each site publishes its own key set", func(t *testing.T) {
		kids := map[string]map[string]bool{}
		for _, st := range both {
			var set jose.JSONWebKeySet
			a := get(st.host, core.PathJWKS)
			if a.status != http.StatusOK || json.Unmarshal([]byte(a.body), &set) != nil || len(set.Keys) == 0 {
				t.Fatalf("%s: %d %s", st.host, a.status, a.body)
			}
			kids[st.host] = map[string]bool{}
			for _, k := range set.Keys {
				kids[st.host][k.KeyID] = true
			}
		}
		for k := range kids[docs.host] {
			if kids[wiki.host][k] {
				t.Errorf("the key %s is in both key sets", k)
			}
		}
	})

	t.Run("the protected resource metadata is wiki's alone, and names wiki", func(t *testing.T) {
		if a := get(docs.host, core.PathProtectedResource); a.status != http.StatusNotFound {
			t.Errorf("docs serves metadata: %d %s", a.status, a.body)
		}
		a := get(wiki.host, core.PathProtectedResource)
		doc := fmt.Sprintf(`"resource":%q`, wiki.origin)
		if a.status != http.StatusOK || !strings.Contains(a.body, doc) || !strings.Contains(a.body, wiki.issuer) || strings.Contains(a.body, docs.issuer) {
			t.Fatalf("wiki's metadata: %d %s", a.status, a.body)
		}
	})

	t.Run("a bearer route of wiki: the challenge names wiki, a wiki token passes, and docs has no such route", func(t *testing.T) {
		a := get(wiki.host, "/api/robots/x")
		if a.status != http.StatusUnauthorized || a.header.Get("WWW-Authenticate") != `Bearer resource_metadata="`+wiki.origin+core.PathProtectedResource+`"` {
			t.Fatalf("the 401: %d %v %s", a.status, a.header, a.body)
		}
		token := wiki.robotToken(t, wiki.issuer, robotClient)
		a = get(wiki.host, "/api/robots/x", "Authorization", "Bearer "+token)
		if a.status != http.StatusOK {
			t.Fatalf("the bearer at wiki: %d %v %s", a.status, a.header, a.body)
		}
		wiki.identityOf(t, decodeSeen(t, a.body), "robots-app")
		// The wiki robot's token at docs, where the path is a route for browsers: the bearer is ignored, never an allow.
		a = get(docs.host, "/api/robots/x", "Authorization", "Bearer "+token, "Accept", "application/json")
		if a.status != http.StatusUnauthorized || a.header.Get("WWW-Authenticate") != "" {
			t.Fatalf("the token at docs: %d %v %s", a.status, a.header, a.body)
		}
		stranger := wiki.robotToken(t, wiki.issuer, strangerClient)
		a = get(wiki.host, "/api/robots/x", "Authorization", "Bearer "+stranger)
		if a.status != http.StatusUnauthorized || a.body != `{"error":"invalid_token"}` {
			t.Fatalf("another audience: %d %s", a.status, a.body)
		}
	})

	t.Run("the audit of each site is its own", func(t *testing.T) {
		deadline := time.Now().Add(15 * time.Second)
		for !strings.Contains(wiki.audit.text(), `"`+audit.ActionBearer+`"`) {
			if time.Now().After(deadline) {
				t.Fatalf("no record of the action %s at wiki", audit.ActionBearer)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if strings.Contains(docs.audit.text(), `"`+audit.ActionBearer+`"`) {
			t.Fatal("a record of a bearer at docs, which has no bearer route")
		}
	})

	t.Run("the installation's store keeps every site under its own prefix", func(t *testing.T) {
		for _, k := range docs.mem.Keys() {
			if !strings.HasPrefix(k, "docs/") && !strings.HasPrefix(k, "wiki/") {
				t.Errorf("a key outside both prefixes: %q", k)
			}
		}
	})
}
