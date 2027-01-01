package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	"atoom.id/common/harden"

	tokenv1 "atoom.id/blocks/token/gen/atoom/token/v1alpha1"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/signin"
)

// The proof of `session serve` that runs wherever `go test` does (decision 0052): the real start (serveContext: the hardening
// steps, buildApp, the check of the generations, the listeners), on the in-process root of internal/kmstest, over real sockets. The
// binary on drivers of their own is `just test-socket-drivers`.

// logRecord is one record of a captured log, its attributes as strings.
type logRecord struct {
	level slog.Level
	msg   string
	attrs map[string]string
}

// logCapture is a slog handler that keeps what it is given.
type logCapture struct {
	mu   sync.Mutex
	recs []logRecord
}

func (l *logCapture) Enabled(context.Context, slog.Level) bool { return true }

func (l *logCapture) Handle(_ context.Context, r slog.Record) error {
	rec := logRecord{level: r.Level, msg: r.Message, attrs: map[string]string{}}
	r.Attrs(func(a slog.Attr) bool {
		rec.attrs[a.Key] = a.Value.String()
		return true
	})
	l.mu.Lock()
	l.recs = append(l.recs, rec)
	l.mu.Unlock()
	return nil
}

func (l *logCapture) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logCapture) WithGroup(string) slog.Handler      { return l }

// captureLog makes the default logger a logCapture until the test ends.
func captureLog(t *testing.T) *logCapture {
	t.Helper()
	l := &logCapture{}
	logTo(t, l)
	return l
}

// logTo makes h the log of the process until the test ends, also of a command that starts the telemetry.
func logTo(t testing.TB, h slog.Handler) {
	t.Helper()
	prev, prevHandler := slog.Default(), logHandler
	logHandler = h
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() {
		logHandler = prevHandler
		slog.SetDefault(prev)
	})
}

// unread is a log that nobody reads. It is not slog.DiscardHandler: that takes no record, and then none is sent to a collector either.
func unread() slog.Handler {
	return slog.NewJSONHandler(io.Discard, nil) //nolint:sloglint // see above
}

// records are the captured records with the message.
func (l *logCapture) records(msg string) []logRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []logRecord
	for _, r := range l.recs {
		if r.msg == msg {
			out = append(out, r)
		}
	}
	return out
}

// mintedKid is one pair of a run of `session mint`, as its line says.
type mintedKid struct{ purpose, kid, state string }

// mintedPairs reads the "minted" lines of the output of a run.
func mintedPairs(out string) []mintedKid {
	var pairs []mintedKid
	for _, l := range minted(out) {
		kv := map[string]string{}
		for _, f := range strings.Fields(l) {
			if k, v, ok := strings.Cut(f, "="); ok {
				kv[k] = v
			}
		}
		pairs = append(pairs, mintedKid{purpose: kv["purpose"], kid: kv["kid"], state: kv["state"]})
	}
	return pairs
}

// serveStand is a `session serve` that runs in this process, over the stand of a minter's: the flags, the store double and the KMS double
// are the minter's, with an audit switch and the listeners on free ports.
type serveStand struct {
	args                    []string
	listen, admin, checkHTP string
}

func newServeStand(t *testing.T, m *mintStand) *serveStand {
	t.Helper()
	s := &serveStand{listen: addr(freePort(t)), admin: addr(freePort(t)), checkHTP: addr(freePort(t))}
	s.args = append(slices.Clone(m.args), "--audit-stdout", "--listen", s.listen, "--admin", s.admin, "--check-http", s.checkHTP, "--check-grpc", "")
	return s
}

// hardenedByStub makes the hardening steps of the process no-ops for the test, and lets the real build run.
func hardenedByStub(t *testing.T) {
	t.Helper()
	_, _ = stubHarden(t, func() (harden.Report, error) {
		return harden.Report{Steps: []string{"dumpable: 0"}, MemoryPath: harden.MemoryMlocked}, nil
	})
	buildApp = build
}

// A service started on rings that the minter has not made does not start: it exits with an error that names each site and purpose and
// says to run `session mint`, makes no pair itself, and listens on nothing.
func TestServeRefusesToStartWithoutAnActiveGeneration(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{
		"docs": siteFile("docs", "docs.example.test", issuer, ""),
		"wiki": siteFile("wiki", "wiki.example.test", issuer, ""),
	})
	hardenedByStub(t)
	st := newServeStand(t, m)
	err := serveContext(t.Context(), st.args)
	if err == nil {
		t.Fatal("serve started on rings that have no generation")
	}
	for _, want := range []string{`site "docs", purpose "client-assertion"`, `site "docs", purpose "identity-header"`,
		`site "wiki", purpose "client-assertion"`, `site "wiki", purpose "identity-header"`, "session mint"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q:\n%v", want, err)
		}
	}
	for _, c := range m.kms.RootCalls() {
		if c.Op == kmstest.OpGenerateDataKeyPairWithoutPlaintext {
			t.Fatalf("serve made a pair: %+v", c)
		}
	}
	if r, err := http.Get("http://" + st.admin + "/healthz"); err == nil { //nolint:noctx // a probe
		_ = r.Body.Close()
		t.Fatalf("the service listens although it refused to start (healthz %d)", r.StatusCode)
	}
}

// get is the status of a GET at the address, for the host (empty is the address's own), 0 when nothing answers.
func get(address, path, host string) int {
	req, err := http.NewRequest(http.MethodGet, "http://"+address+path, nil) //nolint:noctx // a probe
	if err != nil {
		return 0
	}
	if host != "" {
		req.Host = host
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	_ = res.Body.Close()
	return res.StatusCode
}

// signingIssuer is an issuer that takes pushed authorization requests the way a real one does with private_key_jwt: it reads the
// client assertion of each, looks up its key in the key set that the site publishes (fetched over HTTP, at the address and under the
// host that the test names), and verifies the signature. What it verified, and why not, is what the test reads.
type signingIssuer struct {
	srv      *httptest.Server
	jwksAddr string
	host     string
	mu       sync.Mutex
	verified []string // the kids that signed a verified assertion
	failures []string
	pushed   url.Values // the parameters of the last pushed authorization request
	key      *ecdsa.PrivateKey
	// more are fields that the answer to the code has besides, and grants answers the other grants; nil refuses them.
	more   map[string]any
	grants func(form url.Values) (status int, answer map[string]any)
	// keys, when set before the key set is asked for, holds its answer until it is closed; asked is then told of each request.
	keys, asked chan struct{}
}

// authorize is the person's sign-in at the issuer, for the pushed request: the code and the state it sends the browser back with.
func (i *signingIssuer) authorize(t *testing.T, requestURI string) (code, state string) {
	t.Helper()
	i.mu.Lock()
	defer i.mu.Unlock()
	if requestURI != proofRequestURI || i.pushed == nil {
		t.Fatalf("no pushed request %q", requestURI)
	}
	return proofCode, i.pushed.Get("state")
}

// refused is why the issuer refused what it was sent.
func (i *signingIssuer) refused() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return slices.Clone(i.failures)
}

const (
	proofRequestURI = "urn:ietf:params:oauth:request_uri:proof"
	proofCode       = "code-of-the-proof"
)

// token redeems the code: the client assertion, the code and PKCE verifier are checked, and the ID token carries the nonce pushed.
func (i *signingIssuer) token(r *http.Request) (map[string]any, error) {
	if err := i.verify(r); err != nil {
		return nil, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if r.PostForm.Get("code") != proofCode || oauth2.S256ChallengeFromVerifier(r.PostForm.Get("code_verifier")) != i.pushed.Get("code_challenge") {
		return nil, errors.New("not the code or the verifier of the pushed request")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: i.key}, (&jose.SignerOptions{}).WithHeader("kid", "issuer-1"))
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(map[string]any{"iss": i.srv.URL, "aud": "session-docs", "sub": "person-1", "sid": "sid-1", "name": "Person",
		"email": "person-1@example.test", "nonce": i.pushed.Get("nonce"), "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
	if err != nil {
		return nil, err
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return nil, err
	}
	idToken, err := jws.CompactSerialize()
	if err != nil {
		return nil, err
	}
	answer := map[string]any{"token_type": "Bearer", "access_token": "access-token", "id_token": idToken, "expires_in": 3600}
	maps.Copy(answer, i.more)
	return answer, nil
}

// logoutToken is a back-channel logout token for the site, with the claims that name whose sessions end.
func (i *signingIssuer) logoutToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: i.key},
		(&jose.SignerOptions{}).WithType("logout+jwt").WithHeader("kid", "issuer-1"))
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]any{"iss": i.srv.URL, "aud": "session-docs", "jti": "logout-1", "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}}
	maps.Copy(all, claims)
	payload, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newSigningIssuer(t *testing.T, jwksAddr, host string) *signingIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	i := &signingIssuer{jwksAddr: jwksAddr, host: host, key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		if i.keys != nil {
			i.asked <- struct{}{}
			<-i.keys
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "issuer-1", Algorithm: "ES256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if i.grants != nil && r.ParseForm() == nil && r.PostForm.Get("grant_type") != "authorization_code" {
			status, answer := i.grants(r.PostForm)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		answer, err := i.token(r)
		if err != nil {
			i.mu.Lock()
			i.failures = append(i.failures, err.Error())
			i.mu.Unlock()
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	})
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": i.srv.URL, "authorization_endpoint": i.srv.URL + "/auth", "token_endpoint": i.srv.URL + "/token",
			"jwks_uri": i.srv.URL + "/jwks", "pushed_authorization_request_endpoint": i.srv.URL + "/par",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("POST /par", func(w http.ResponseWriter, r *http.Request) {
		if err := i.verify(r); err != nil {
			i.mu.Lock()
			i.failures = append(i.failures, err.Error())
			i.mu.Unlock()
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		i.mu.Lock()
		i.pushed = r.PostForm
		i.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"request_uri": proofRequestURI, "expires_in": 60})
	})
	i.srv = httptest.NewServer(mux)
	t.Cleanup(i.srv.Close)
	return i
}

func (i *signingIssuer) verify(r *http.Request) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	if r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		return errors.New("no client assertion")
	}
	jws, err := jose.ParseSignedCompact(r.PostForm.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return err
	}
	kid := jws.Signatures[0].Header.KeyID
	set, err := fetchJWKS(i.jwksAddr, i.host)
	if err != nil {
		return err
	}
	keys := set.Key(kid)
	if len(keys) == 0 {
		return fmt.Errorf("the key %s is not in the key set the site publishes", kid)
	}
	payload, err := jws.Verify(keys[0].Public())
	if err != nil {
		return err
	}
	var claims struct {
		Iss string   `json:"iss"`
		Sub string   `json:"sub"`
		Aud audience `json:"aud"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return err
	}
	if claims.Iss != "session-docs" || claims.Sub != "session-docs" || !slices.Contains(claims.Aud, i.srv.URL) {
		return fmt.Errorf("the claims are not the client's: %s", payload)
	}
	i.mu.Lock()
	i.verified = append(i.verified, kid)
	i.mu.Unlock()
	return nil
}

// audience is the aud claim, a string or a list of them.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// fetchJWKS is the key set /_session/jwks answers at the address, for the host.
func fetchJWKS(address, host string) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequest(http.MethodGet, "http://"+address+core.PathJWKS, nil) //nolint:noctx // a test's request
	if err != nil {
		return nil, err
	}
	req.Host = host
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks %d: %s", res.StatusCode, body)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, err
	}
	return &set, nil
}

// The proof of the service, end to end, on the root of internal/kmstest and over real sockets: `session mint` makes the generations; the
// service started as main starts it (serveContext) signs in a person at an issuer that verifies the client assertion against the key set
// the service itself publishes, publishes the keys of both rings, and signs the identity header of a session with the ring's key. The
// service never makes a pair: the mint's calls are all the root saw of pairs.
func TestServeEndToEndOnTheFakeRoot(t *testing.T) {
	const host = "docs.example.test"
	st := &serveStand{listen: addr(freePort(t)), admin: addr(freePort(t)), checkHTP: addr(freePort(t))}
	issuer := newSigningIssuer(t, st.listen, host)
	site := strings.Replace(siteFile("docs", host, issuer.srv.URL, ""), "mode: session", "mode: identity-header", 1)
	m := newMintStand(t, map[string]string{"docs": site})
	st.args = append(slices.Clone(m.args), "--audit-stdout", "--listen", st.listen, "--admin", st.admin, "--check-http", st.checkHTP, "--check-grpc", "")

	out, err := m.run(t)
	if err != nil {
		t.Fatal(err)
	}
	pairs := mintedPairs(out)
	if len(pairs) < 2 {
		t.Fatalf("the minter made %d pairs:\n%s", len(pairs), out)
	}
	madeByMint := len(m.kms.RootCalls())

	hardenedByStub(t)
	appc := make(chan *app, 1)
	buildApp = func(ctx context.Context, f serveFlags, serve bool) (*app, error) {
		a, err := build(ctx, f, serve)
		if err == nil {
			appc <- a
		}
		return a, err
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serveContext(ctx, st.args) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-done; err != nil {
				t.Errorf("serve = %v", err)
			}
		}
	}
	defer stop()
	waitFor(t, 30*time.Second, "the service's /healthz", func() bool { return get(st.admin, "/healthz", "") == http.StatusOK })
	a := <-appc

	// The key set the service publishes has the active key of each ring, at the address a client of the site reads it.
	set, err := fetchJWKS(st.listen, host)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []string{signin.PurposeClientAssertion, signin.PurposeIdentityHeader} {
		active := 0
		for _, p := range pairs {
			if p.purpose != purpose || p.state != "active" {
				continue
			}
			active++
			if len(set.Key(p.kid)) != 1 {
				t.Errorf("the key set has no key %s, the active key of %s: %v", p.kid, purpose, kids(set))
			}
		}
		if active == 0 {
			t.Errorf("the minter made no active key of %s:\n%s", purpose, out)
		}
	}

	// A sign-in: the service pushes the authorization request with a client assertion signed by the ring, and the issuer verifies it
	// against the key set it fetches from the service over HTTP.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 10 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "http://"+st.listen+core.PathLogin+"?return_to="+url.QueryEscape("/app"), nil) //nolint:noctx // a test's request
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	loc, _ := url.Parse(res.Header.Get("Location"))
	issuer.mu.Lock()
	verified, refused := slices.Clone(issuer.verified), slices.Clone(issuer.failures)
	issuer.mu.Unlock()
	if res.StatusCode != http.StatusFound || loc == nil || loc.Query().Get("request_uri") == "" || !strings.HasPrefix(res.Header.Get("Location"), issuer.srv.URL+"/auth") {
		t.Fatalf("login: %d %q %s (the issuer refused: %v)", res.StatusCode, res.Header.Get("Location"), body, refused)
	}
	if len(verified) != 1 {
		t.Fatalf("the issuer verified %d client assertions, want 1", len(verified))
	}

	// A session signs its identity header with the active key of the identity header's ring, which the key set publishes.
	c := a.sites[0].core
	id, err := c.Create(t.Context(), &core.Record{Subject: "person-1", Issuer: issuer.srv.URL, SID: "sid-1", Claims: core.Claims{Name: "Person", Groups: []string{"staff"}},
		IDToken: "id-token", AccessToken: "access-token"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	d := a.table.Check(t.Context(), core.Request{Method: http.MethodGet, Host: host, Path: "/app/x",
		Header: http.Header{"Cookie": {c.CookieName() + "=" + id}}})
	if d.Outcome != core.Allow || d.Set[core.IdentityHeader] == "" {
		t.Fatalf("the check of a session: %+v", d)
	}
	jws, err := jose.ParseSignedCompact(d.Set[core.IdentityHeader], []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	keys := set.Key(jws.Signatures[0].Header.KeyID)
	if len(keys) != 1 {
		t.Fatalf("the identity header is signed with %q, which the key set does not publish: %v", jws.Signatures[0].Header.KeyID, kids(set))
	}
	if _, err := jws.Verify(keys[0].Public()); err != nil {
		t.Fatalf("the identity header does not verify under the published key: %v", err)
	}
	if !slices.ContainsFunc(pairs, func(p mintedKid) bool { return p.purpose == signin.PurposeIdentityHeader && p.kid == keys[0].KeyID }) {
		t.Fatalf("the identity header is signed with %s, which is no pair the minter made", keys[0].KeyID)
	}

	// The ring the service reads is the minter's: it has a signing key for each purpose, and it made no pair.
	rings, err := a.sites[0].tokens[0].Ring(t.Context(), connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil || len(rings.Msg.GetRings()) != 2 {
		t.Fatalf("rings: %v %v", rings, err)
	}
	for _, r := range rings.Msg.GetRings() {
		if r.GetSigningKid() == "" {
			t.Errorf("the ring of %s has no signing key", r.GetPurpose())
		}
	}
	stop()
	for _, c := range m.kms.RootCalls()[madeByMint:] {
		if c.Op == kmstest.OpGenerateDataKeyPairWithoutPlaintext || c.Op == kmstest.OpEncrypt || c.Op == kmstest.OpGenerateDataKey {
			t.Errorf("the service did %s on the root", c.Op)
		}
	}
}

// kids are the key ids of a key set.
func kids(set *jose.JSONWebKeySet) []string {
	var out []string
	for _, k := range set.Keys {
		out = append(out, k.KeyID)
	}
	return out
}

// When the root refuses to open a generation, the service says so at ERROR with the site, the purpose and the generation: whether
// the blob does not open (an invalid ciphertext), KMS refuses the driver's role (an access denial, which the awskms driver
// reports as permission_denied) or the call fails for another cause. A signature fails in each, never as permission_denied, and
// what the log names is the generation of the encryption context. A refused or failed call is unavailable to the signer's
// caller; a blob that does not open is a ring item that does not hold together, internal.
func TestServeLogsARefusedDecryptOfAGeneration(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		kind   string
		code   string
		signed connect.Code
	}{
		"invalid ciphertext": {&types.InvalidCiphertextException{Message: new("the ciphertext is not valid")}, "invalid_ciphertext", "invalid_argument", connect.CodeInternal},
		"access denied":      {accessDenied(), "access_denied", "permission_denied", connect.CodeUnavailable},
		"another failure":    {errors.New("the call failed"), "refused", "internal", connect.CodeUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			// The generations are in use since a start before; the root refuses the start after it, which opens them.
			m := startStand(t, "docs")
			if _, err := m.start(t); err != nil {
				t.Fatal(err)
			}
			logs := captureLog(t)
			activeKMS.Fail(kmstest.OpDecrypt, 100, tc.err)
			a, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			s := a.sites[0]
			_, err = s.ident.Sign(t.Context(), map[string]any{"sub": "x"})
			if err == nil {
				t.Fatal("the identity header was signed although the root refused every Decrypt")
			}
			if got := connect.CodeOf(err); got != tc.signed {
				t.Errorf("the refused signature is %s, want %s: %v", got, tc.signed, err)
			}
			var want string
			for _, c := range activeKMS.RootCalls() {
				if c.Op == kmstest.OpDecrypt && c.Context["purpose"] == signin.PurposeIdentityHeader {
					want = c.Context["generation"]
				}
			}
			if want == "" {
				t.Fatal("the root saw no Decrypt of the identity header's generation")
			}
			var found []logRecord
			lines := map[string]int64{}
			for _, r := range logs.records("a signing pair of the ring cannot be opened: the root refused the Decrypt") {
				lines[r.attrs["purpose"]]++
				if r.attrs["purpose"] == signin.PurposeIdentityHeader {
					found = append(found, r)
				}
			}
			if len(found) == 0 {
				t.Fatalf("no ERROR record for the refused Decrypt; the log has %d records", len(logs.recs))
			}
			r := found[0]
			if r.level != slog.LevelError || r.attrs["site"] != "docs" || r.attrs["generation"] != want || r.attrs["kind"] != tc.kind || r.attrs["code"] != tc.code {
				t.Errorf("record = %+v, want ERROR, site docs, generation %s, kind %s, code %s", r, want, tc.kind, tc.code)
			}
			if _, err := strconv.ParseUint(r.attrs["generation"], 10, 64); err != nil {
				t.Errorf("the generation %q is not a number", r.attrs["generation"])
			}
			// Each line is counted, under its purpose and its kind and no other. The start opens the pair of each purpose.
			a.table.Samples(func(m core.Sample) {
				if m.Name != "session_pair_open_refused_total" {
					return
				}
				want := int64(0)
				if m.Labels[2].Value == tc.kind {
					want = lines[m.Labels[1].Value]
				}
				if m.Value != want {
					t.Errorf("%v is %d, want %d", m.Labels, m.Value, want)
				}
			})
		})
	}
}

// accessDenied is what the AWS SDK fails with when KMS refuses the role.
func accessDenied() error {
	return &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "the role may not use the key"}
}

// A KMS access denial is the deployment's fault and not the visitor's: a signed-in request that needs the key is answered 503,
// never 401 or 403, nothing is allowed through, and the session is still there once the key policy is right again.
func TestARefusedKMSCallIsNotTheVisitorsMissingPermission(t *testing.T) {
	issuer := discovery(t)
	file := strings.Replace(siteFile("docs", "docs.example.test", issuer, ""), "mode: session", "mode: identity-header", 1)
	m := newMintStand(t, map[string]string{"docs": file})
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	if _, err := m.start(t); err != nil {
		t.Fatal(err)
	}
	// The service starts again while KMS refuses the role: it has the generations, and cannot open one.
	activeKMS.Fail(kmstest.OpDecrypt, 100, accessDenied())
	a, err := m.start(t)
	if err != nil {
		t.Fatal(err)
	}
	c := a.sites[0].core
	id, err := c.Create(t.Context(), &core.Record{Subject: "person-1", Issuer: issuer, SID: "sid-1", Claims: core.Claims{Name: "Person"},
		IDToken: "id-token", AccessToken: "access-token"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	request := core.Request{Method: http.MethodGet, Host: "docs.example.test", Path: "/app",
		Header: http.Header{"Cookie": {c.CookieName() + "=" + id}}}

	d := a.table.Check(t.Context(), request)
	if d.Outcome != core.Unavailable || d.Status != http.StatusServiceUnavailable || d.Set[core.IdentityHeader] != "" {
		t.Fatalf("the check while KMS refuses the role: %+v, want unavailable, 503 and no identity header", d)
	}

	activeKMS.Fail(kmstest.OpDecrypt, 0, nil)
	if d := a.table.Check(t.Context(), request); d.Outcome != core.Allow || d.Set[core.IdentityHeader] == "" {
		t.Fatalf("the check once KMS answers again: %+v", d)
	}
}
