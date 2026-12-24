package oidf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/key/awskms"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/exchange"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

const clientID = "session-oidf"

// buffer is a writer the handlers of a stand may write to at once.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// stand is one site of session: its TLS front (the sign-in paths, and a page behind the check) and a plain listener for the
// issuer's back channel. Its keys exist before the issuer does, so that the suite can be given them.
type stand struct {
	host, origin, plain string
	blocksJWKS          json.RawMessage
	tokens              signin.Signer
	identity            signin.Signer
	sealer              *sealer.Sealer
	items               *storetest.Store
	handler             atomic.Pointer[http.ServeMux]
	core                atomic.Pointer[core.Core]
	log                 *buffer // session's operational log
	audit               *buffer // the audit records, one JSON line each
	mu                  sync.Mutex
	backChannel         []int // the status of each back-channel logout
	trust               *http.Transport
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(s int) { r.status = s; r.ResponseWriter.WriteHeader(s) }

func newStand(t *testing.T) *stand {
	t.Helper()
	st := &stand{log: &buffer{}, audit: &buffer{}, items: storetest.New(nil)}
	items, stop := st.items.Client()
	t.Cleanup(stop)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	choices, err := atoomx.ParseKeyChoices(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Choices: choices, StateDir: dir, Installation: "oidf",
		KMS: func() (awskms.API, error) { return nil, fmt.Errorf("no AWS here") }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	blocks, err := sealertest.TokensOn(t, sealertest.Options{Keys: keys, Purposes: sealertest.Purposes(sealertest.Site, true, false),
		Items: items, Wrapping: sealertest.Wrapping(t), Root: sealertest.NewRoot(t), Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	st.sealer = blocks.Sealer
	if st.tokens, st.identity, err = signin.Signers(blocks.Tokens); err != nil {
		t.Fatal(err)
	}
	res, err := st.tokens.Tokens.KeySet(t.Context(), connect.NewRequest(&tokenv1.KeySetRequest{Purposes: []string{st.tokens.Purpose}}))
	if err != nil {
		t.Fatal(err)
	}
	st.blocksJWKS = res.Msg.GetJwksJson()

	front := httptest.NewTLSServer(http.HandlerFunc(st.serve))
	t.Cleanup(front.Close)
	st.host = front.Listener.Addr().String()
	st.origin = "https://" + st.host
	st.trust = front.Client().Transport.(*http.Transport)
	plain := httptest.NewServer(http.HandlerFunc(st.serve))
	t.Cleanup(plain.Close)
	st.plain = plain.URL
	return st
}

// serve is the site: session's sign-in paths, and for every other path the check, then a page.
func (st *stand) serve(w http.ResponseWriter, r *http.Request) {
	c, mux := st.core.Load(), st.handler.Load()
	if c == nil || mux == nil {
		http.Error(w, "not yet", http.StatusServiceUnavailable)
		return
	}
	if strings.HasPrefix(r.URL.Path, core.Prefix) {
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		mux.ServeHTTP(rec, r)
		if r.URL.Path == core.PathBackChannel {
			st.mu.Lock()
			st.backChannel = append(st.backChannel, rec.status)
			st.mu.Unlock()
		}
		return
	}
	d := c.Check(r.Context(), core.Request{Method: r.Method, Host: r.Host, Path: r.URL.RequestURI(), Header: r.Header})
	for _, ck := range d.SetCookies {
		w.Header().Add("Set-Cookie", ck)
	}
	switch d.Outcome {
	case core.Allow:
		_, _ = io.WriteString(w, "the page\n")
	case core.Redirect:
		http.Redirect(w, r, d.Location, http.StatusFound)
	default:
		w.WriteHeader(d.Status)
		_, _ = w.Write(d.Body)
	}
}

// expiresSoon adds `expires_in: 1` to a token answer that has none. The suite's answers name no lifetime, and session refreshes
// only a token whose end it knows, so without this the refresh modules would never see a refresh.
type expiresSoon struct{ next http.RoundTripper }

func (e expiresSoon) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := e.next.RoundTrip(r)
	if err != nil || r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/token") || res.StatusCode != http.StatusOK {
		return res, err
	}
	defer func() { _ = res.Body.Close() }()
	var answer map[string]any
	if err := json.NewDecoder(res.Body).Decode(&answer); err != nil {
		return nil, err
	}
	if _, ok := answer["expires_in"]; !ok {
		answer["expires_in"] = 1
	}
	b, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	res.Body, res.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
	res.Header.Del("Content-Length")
	return res, nil
}

// noExchange is the site's real client at the issuer, except that the token exchange is answered here: the refresh is the real
// one.
type noExchange struct{ *exchange.Client }

func (noExchange) Exchange(context.Context, string, string) (core.Token, error) {
	return core.Token{AccessToken: "exchanged", ExpiresIn: time.Minute}, nil
}

// connect reads the issuer's discovery and makes the service in front of it, as `session serve` does: the discovery is read
// for the exchange client and again for the sign-in paths.
func (st *stand) connect(t *testing.T, issuer string, withoutPAR, shortTokens bool) error {
	t.Helper()
	ctx := context.Background()
	var transport http.RoundTripper = st.trust
	if shortTokens {
		transport = expiresSoon{st.trust}
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport}
	ex, err := exchange.New(ctx, exchange.Options{Issuer: issuer, ClientID: clientID, Asserter: st.tokens, HTTP: client})
	if err != nil {
		return err
	}
	tr, stopAudit := audit.NewLines(st.audit).Mount()
	t.Cleanup(stopAudit)
	auditor, err := audit.New(audit.Options{Transport: tr, Pseudonyms: st.sealer, Release: "0.0.0-test", Scope: "development"})
	if err != nil {
		return err
	}
	items, stop := st.items.Client()
	t.Cleanup(stop)
	c, err := core.New(core.Options{Items: items, Seal: st.sealer, Issuers: map[string]core.Issuer{issuer: noExchange{ex}},
		Identity: st.identity, Audit: auditor,
		Rules: core.Rules{Site: "docs", Host: st.host, Routes: []core.Route{
			// session refreshes a sign-in's tokens when a route needs the access token: an exchange route is where the refresh
			// modules ask. The suite has no token exchange, so the stand answers that itself (noExchange).
			{Prefix: "/api", Mode: core.ModeExchange, Audience: "api"},
			{Prefix: "/", Mode: core.ModeSession},
		},
			Issuers: []core.SiteIssuer{{ID: "oidf", Identifier: issuer}}, StoreTimeout: 10 * time.Second}})
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(st.log, nil))
	h, err := signin.New(ctx, signin.Options{Core: c, Signer: st.tokens, Identity: &st.identity, HTTP: client, Log: log,
		Issuers: []signin.Issuer{{ID: "oidf", Label: "the suite", URL: issuer, ClientID: clientID,
			Scopes: []string{"openid", "profile", "email"}, WithoutPAR: withoutPAR}}})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	h.Register(mux)
	st.core.Store(c)
	st.handler.Store(mux)
	return nil
}

// browser is one person's browser: a cookie jar that follows redirects.
type browser struct {
	st *stand
	c  *http.Client
}

func (st *stand) browser(t *testing.T) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &browser{st: st, c: &http.Client{Jar: jar, Transport: st.trust, Timeout: 30 * time.Second}}
}

// signedIn is where a browser landed: the status and the address of the last answer.
type landed struct {
	status int
	at     string
}

func (b *browser) do(req *http.Request) (landed, error) {
	res, err := b.c.Do(req)
	if err != nil {
		return landed{}, err
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return landed{status: res.StatusCode, at: res.Request.URL.String()}, nil
}

// get opens a path of the site as a navigation.
func (b *browser) get(t *testing.T, path string) landed {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, b.st.origin+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	l, err := b.do(req)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// call asks for a path as the site's own script does.
func (b *browser) call(t *testing.T, path string) landed {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, b.st.origin+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", b.st.origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	l, err := b.do(req)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// logout is the person's own logout, as the sign-out page's button makes it; the browser follows the redirect to the issuer.
func (b *browser) logout(t *testing.T) landed {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, b.st.origin+core.PathLogout, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", b.st.origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	l, err := b.do(req)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// session is the session of the browser's cookie.
func (b *browser) session(t *testing.T) (*core.Session, error) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, b.st.origin+"/", nil)
	for _, c := range b.c.Jar.Cookies(req.URL) {
		req.AddCookie(c)
	}
	id, _ := b.st.core.Load().SplitCookies(req.Header)
	if id == "" {
		return nil, errors.New("no session cookie")
	}
	return b.st.core.Load().Load(t.Context(), id)
}

func (st *stand) backChannelStatuses() []int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]int(nil), st.backChannel...)
}
