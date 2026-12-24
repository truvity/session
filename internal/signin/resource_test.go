package signin_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// The documents of the audiences with a path are served at exactly their own paths (decision 0058), and nowhere else.
func TestTheMetadataOfAPathIsServed(t *testing.T) {
	f := newKeyIssuer(t)
	keys := newTestSigners(t)
	mem := storetest.New(nil)
	items, stop := mem.Client()
	defer stop()
	c, err := core.New(core.Options{Items: items, Seal: keys.sealer, Rules: core.Rules{Site: "docs", Host: "docs.example.test",
		Issuers: []core.SiteIssuer{{ID: "corp", Identifier: f.srv.URL}},
		Routes: []core.Route{
			{Name: "mcp", Prefix: "/mcp", Mode: core.ModeSession, Callers: core.CallersBearer, Bearer: core.BearerRoute{Audience: "https://docs.example.test/mcp"}},
			{Name: "slash", Prefix: "/s/", Mode: core.ModeSession, Callers: core.CallersBearer, Bearer: core.BearerRoute{Audience: "https://docs.example.test/s/"}},
			{Prefix: "/", Mode: core.ModeSession},
		}}})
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
	srv := httptest.NewServer(mux)
	defer srv.Close()
	get := func(method, path string) (int, string) {
		req, err := http.NewRequest(method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	docs := c.PathResources()
	for _, path := range []string{core.PathProtectedResource + "/mcp", core.PathProtectedResource + "/s/"} {
		status, body := get(http.MethodGet, path)
		if status != http.StatusOK || body != string(docs[path]) {
			t.Errorf("%s: %d %s", path, status, body)
		}
		if status, _ := get(http.MethodPost, path); status != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: %d", path, status)
		}
	}
	for _, path := range []string{"/mcp/", "/mcp/x", "/s", "/s/x", "/other", "/", "/%6dcp"} {
		if status, body := get(http.MethodGet, core.PathProtectedResource+path); status != http.StatusNotFound {
			t.Errorf("%s: %d %s", path, status, body)
		}
	}
	if status, _ := get(http.MethodGet, core.PathProtectedResource); status != http.StatusOK {
		t.Errorf("the origin's document: %d", status)
	}
}
