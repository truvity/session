// Package signin is the sign-in handler: the paths under /_session/ (decision 0004), for one or more issuers (decision 0034). The
// sign-in page with one link for each issuer; login with authorisation code, PKCE, PAR and
// private_key_jwt (S3); the callback with the binding cookie, state, iss (RFC 9207) and ID token checks; logout as a POST with
// CSRF, then the issuer's end-session (S6); back-channel logout (OIDC Back-Channel Logout 1.0); whoami; jwks.
//
// It never logs a header value, a cookie, a token, a code or a body, and never shows the issuer's error text to the browser.
package signin

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	tokenv1 "atoom.id/blocks/token/gen/atoom/token/v1alpha1"
	"atoom.id/common/refusal"

	"github.com/truvity/session/core"
)

// Issuer is one issuer of the site and, unless it is verify-only, the site's client at it (decision 0034).
type Issuer struct {
	// ID names the issuer in the site: ?issuer=<id>, and the remembered choice.
	ID string
	// Label is what the sign-in page shows: "Sign in with <Label>".
	Label string
	// URL is the issuer identifier; its discovery document is read at the start.
	URL      string
	ClientID string
	Scopes   []string
	// WithoutPAR sends the authorization request on the browser's URL instead of by PAR (decision 0033). New refuses it when
	// the issuer's discovery offers PAR, so it never turns PAR off at an issuer that has it.
	WithoutPAR bool
	// Resources are the RFC 8707 resource indicators sent as resource= on the authorization request and on the redeeming of the
	// code (decision 0041). Empty sends none.
	Resources []string
	// Endpoints overrides the endpoints of the issuer's discovery document (decision 0041); an empty one is the discovery's.
	Endpoints Endpoints
	// VerifyOnly makes the issuer one that only vouches for bearer tokens (decision 0040, login: false): it is read from discovery
	// for its key set and for nothing else. It has no client, no scopes and no label, is not on the sign-in page, and ?issuer=
	// never names it, and the site makes no client assertion for it.
	VerifyOnly bool
}

// Endpoints are the overrides of an issuer's endpoints.
type Endpoints struct {
	Authorization, Token, EndSession string
}

// Options configure the handler.
type Options struct {
	Core *core.Core
	// Issuers are the site's issuers, one or more, in the order of the sign-in page. The verify-only ones are not on the page.
	Issuers []Issuer
	// Signer signs the client assertion at every issuer that people sign in at: one key, the purpose client-assertion, published at
	// /_session/jwks. A site whose issuers are all verify-only has no sign-in and no such key: the zero Signer.
	Signer Signer
	// Identity is the signer of the identity header, whose public key /_session/jwks publishes too; nil publishes the client
	// key alone.
	Identity *Signer
	// Remember, when positive, keeps the issuer a person signed in with in a cookie for that long, and a sign-in that names no
	// issuer goes to it without the sign-in page. Zero remembers nothing.
	Remember time.Duration
	// PostLogoutRedirect is the site file's signin.post_logout_redirect (decision 0041): empty (the site's root), core.PostLogoutNone,
	// a path of the site or an https URL.
	PostLogoutRedirect string
	// HTTP is the client for the issuer's endpoints; nil is a client with a 10 s timeout.
	HTTP *http.Client
	// Log is the operational log; nil is slog.Default().
	Log *slog.Logger
	// Now is the clock of the JWKS's copy; nil is time.Now. For tests.
	Now func() time.Time
}

// issuer is one issuer as the handler uses it: its discovery, its verifiers and the site's client at it.
type issuer struct {
	Issuer
	provider *oidc.Provider
	idTokens *oidc.IDTokenVerifier
	logouts  *oidc.IDTokenVerifier
	// authURL and tokenURL are the issuer's authorization and token endpoints: the discovery's, or the site file's override.
	authURL, tokenURL string
	endpoints         struct {
		JWKS       string `json:"jwks_uri"`
		PAR        string `json:"pushed_authorization_request_endpoint"`
		EndSession string `json:"end_session_endpoint"`
		Revocation string `json:"revocation_endpoint"`
		IssParam   bool   `json:"authorization_response_iss_parameter_supported"`
	}
}

// Handler serves the sign-in paths of one site.
type Handler struct {
	o       Options
	core    *core.Core
	origin  string    // https://<site host>
	issuers []*issuer // the issuers people sign in at: the sign-in page's
	// verifyOnly are the issuers that only vouch for bearer tokens. They are in neither byID nor byURL, so no sign-in, no session
	// and no logout of theirs is ever looked up.
	verifyOnly []*issuer
	byID       map[string]*issuer
	byURL      map[string]*issuer
	page       *template.Template
	log        *slog.Logger
	jwks       jwksCopy
	logouts    logoutRuns
	// logoutAnswer, logoutPatience and logoutPause are the constants of the same names (finish.go), or a test's.
	logoutAnswer, logoutPatience, logoutPause time.Duration
}

// JWKSCopyAge is how old the copy of /_session/jwks that the process serves may be (decision 0038, R6 A): the key set of a ring
// is a linearizable read of each ring, so the public path keeps the bytes for at most this long. A revoked key then leaves the
// served JWKS within this time, against JWKSMaxAge of every reader's copy.
const JWKSCopyAge = 10 * time.Second

// jwksCopy is the served JWKS and when it was read.
type jwksCopy struct {
	mu   sync.Mutex
	body []byte
	at   time.Time
}

// New reads each issuer's discovery document and returns the handler. Every issuer must offer PAR (S3), except one whose client
// is set to sign in without it (decision 0033), which must offer none.
func New(ctx context.Context, o Options) (*Handler, error) {
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if len(o.Issuers) == 0 {
		return nil, errors.New("signin: at least one issuer")
	}
	h := &Handler{o: o, core: o.Core, origin: "https://" + o.Core.Rules().Host, byID: map[string]*issuer{}, byURL: map[string]*issuer{},
		page: signInPage, log: o.Log, logouts: newLogoutRuns(),
		logoutAnswer: logoutAnswer, logoutPatience: logoutPatience, logoutPause: logoutPause}
	seenID, seenURL := map[string]bool{}, map[string]bool{}
	for _, is := range o.Issuers {
		if is.ID == "" || seenID[is.ID] || seenURL[is.URL] {
			return nil, fmt.Errorf("signin: the issuer %q: an id and an issuer identifier, each once", is.ID)
		}
		seenID[is.ID], seenURL[is.URL] = true, true
		p, err := oidc.NewProvider(oidc.ClientContext(ctx, o.HTTP), is.URL)
		if err != nil {
			return nil, fmt.Errorf("signin: discovery of the issuer %s: %w", is.ID, err)
		}
		e := &issuer{Issuer: is, provider: p}
		if err := p.Claims(&e.endpoints); err != nil {
			return nil, err
		}
		e.authURL, e.tokenURL = cmp.Or(is.Endpoints.Authorization, p.Endpoint().AuthURL), cmp.Or(is.Endpoints.Token, p.Endpoint().TokenURL)
		e.endpoints.EndSession = cmp.Or(is.Endpoints.EndSession, e.endpoints.EndSession)
		if is.VerifyOnly {
			// Nobody signs in at it: its discovery gives its key set, and nothing else of it is read or checked (no PAR, no ID
			// token verifier, no client).
			if e.endpoints.JWKS == "" {
				return nil, fmt.Errorf("signin: the verify-only issuer %s names no jwks_uri: its keys are all it is there for", is.ID)
			}
			h.verifyOnly = append(h.verifyOnly, e)
			continue
		}
		if o.Signer.Tokens == nil {
			return nil, fmt.Errorf("signin: the issuer %s is one people sign in at, and there is no client-assertion signer", is.ID)
		}
		switch {
		case is.WithoutPAR && e.endpoints.PAR != "":
			return nil, fmt.Errorf("signin: the issuer %s offers a pushed authorization request endpoint, and its client.par is "+
				"unavailable: remove the setting, PAR is used where the issuer has it (decision 0033)", is.ID)
		case is.WithoutPAR:
			o.Log.Warn("signin: the issuer has no pushed authorization request endpoint; its sign-in sends the request on the "+
				"browser's URL (client.par: unavailable, decision 0033)", "issuer", is.ID)
		case e.endpoints.PAR == "":
			return nil, fmt.Errorf("signin: the issuer %s offers no pushed authorization request endpoint (S3 needs PAR; "+
				"client.par: unavailable for an issuer that has none, decision 0033)", is.ID)
		}
		e.idTokens = p.VerifierContext(oidc.ClientContext(context.Background(), o.HTTP), &oidc.Config{ClientID: is.ClientID})
		e.logouts = p.VerifierContext(oidc.ClientContext(context.Background(), o.HTTP), &oidc.Config{ClientID: is.ClientID})
		h.issuers = append(h.issuers, e)
		h.byID[is.ID], h.byURL[is.URL] = e, e
	}
	// The verifier of each issuer's access tokens (decision 0040): the key set the discovery names, and nothing else of the
	// issuer's. A site with no route that takes a bearer needs none.
	if h.core.Rules().HasBearerRoutes() {
		verifiers := map[string]core.BearerVerifier{}
		for _, e := range append(append([]*issuer(nil), h.issuers...), h.verifyOnly...) {
			if e.endpoints.JWKS == "" {
				return nil, fmt.Errorf("signin: the issuer %s names no jwks_uri, and a route takes a bearer", e.ID)
			}
			verifiers[e.URL] = newBearerKeys(e.endpoints.JWKS, o.HTTP, o.Now)
		}
		h.core.SetBearer(verifiers)
	}
	return h, nil
}

// Register adds the paths to a mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+core.PathLogin, h.traced(core.SpanLogin, h.Login))
	mux.HandleFunc("GET "+core.PathSignIn, h.SignInPage)
	mux.HandleFunc("GET "+core.PathCallback, h.traced(core.SpanCallback, h.Callback))
	mux.HandleFunc("GET "+core.PathSignOut, h.SignOutPage)
	mux.HandleFunc("POST "+core.PathLogout, h.traced(core.SpanLogout, h.Logout))
	mux.HandleFunc("POST "+core.PathBackChannel, h.traced(core.SpanBackChannelLogout, h.BackChannel))
	mux.HandleFunc("GET "+core.PathWhoami, h.Whoami)
	mux.HandleFunc("GET "+core.PathJWKS, h.JWKS)
	// The protected resource metadata (RFC 9728, decision 0040) is not under the sign-in prefix: an MCP client looks for it at the
	// well-known path, so the proxy routes that one path here without a check. A site with no route that takes a bearer serves none.
	if doc, ok := h.core.ProtectedResource(); ok {
		mux.HandleFunc("GET "+core.PathProtectedResource, func(w http.ResponseWriter, _ *http.Request) { writeMetadata(w, doc) })
	}
	// The documents of the audiences that are URLs of this site with a path (decision 0058): one handler under the well-known path,
	// which serves only the exact paths the route table names.
	if docs := h.core.PathResources(); len(docs) > 0 {
		mux.HandleFunc("GET "+core.PathProtectedResource+"/", func(w http.ResponseWriter, r *http.Request) {
			doc, ok := docs[r.URL.EscapedPath()]
			if !ok {
				http.NotFound(w, r)
				return
			}
			writeMetadata(w, doc)
		})
	}
}

func writeMetadata(w http.ResponseWriter, doc []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(doc)
}

func (h *Handler) redirectURL() string { return h.origin + core.PathCallback }

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	noStore(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeProblem is an error answer to the site's own pages (decision 0063). The back-channel logout keeps the answers of its
// protocol, in writeJSON.
func writeProblem(w http.ResponseWriter, status int, members map[string]string) {
	noStore(w)
	w.Header().Set("Content-Type", core.ProblemType)
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", core.RetryAfter)
	}
	w.WriteHeader(status)
	_, _ = w.Write(core.Problem(status, members))
}

// fail answers the browser with a short page that names no internal detail, and logs the step and the reason word.
func (h *Handler) fail(w http.ResponseWriter, status int, step, reason string, more ...any) {
	h.countRefused(step, reason)
	h.refuse(w, status, step, reason, more...)
}

// failWaiting is fail after a call that ends with the request. left is the step that the browser did not wait for (leftAt): that is
// what is counted then, and not a fault of the store or the issuer.
func (h *Handler) failWaiting(w http.ResponseWriter, status int, step, reason, left string, more ...any) {
	if left != "" {
		h.core.Metrics().CountSignInGone(left)
	} else {
		h.countRefused(step, reason)
	}
	h.refuse(w, status, step, reason, more...)
}

// unserved is failWaiting after a store operation that failed: a 503, whose reason says whether it was the session store or the
// key store, and whose log line says how it failed. The count of a browser that went away keeps the step store.
func (h *Handler) unserved(ctx context.Context, w http.ResponseWriter, step string, err error) {
	more := []any{failure(err)}
	// The word of a refusal is one of a closed list and names no value.
	if word, ok := refusal.Reason(err); ok {
		more = append(more, slog.String("refusal", word))
	}
	h.failWaiting(w, http.StatusServiceUnavailable, step, core.FailedStore(err), leftAt(ctx, core.ReasonStore, 0, err), more...)
}

// refuse logs the end of a path and answers it. more are further attributes of the log line; the answer to the browser has none of
// them, and not the reason either.
func (h *Handler) refuse(w http.ResponseWriter, status int, step, reason string, more ...any) {
	h.log.Info("sign-in path refused", append([]any{"step", step, "reason", reason, "status", status}, more...)...)
	noStore(w)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, http.StatusText(status)+": the sign-in could not be completed. Start again from the site.\n")
}

// safeReturnTo keeps a return address only when it is a path of this site (no open redirect), and never one of session's own.
func safeReturnTo(s string) string {
	if s == "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "\\\r\n\t") ||
		strings.HasPrefix(s, core.Prefix) || len(s) > 2048 {
		return "/"
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return s
}

func hashOf(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

// postForm sends a form with the client's assertion to an endpoint of the issuer and decodes the JSON answer.
func (h *Handler) postForm(ctx context.Context, is *issuer, endpoint string, v url.Values, out any) (int, error) {
	status, body, err := h.post(ctx, is, endpoint, v)
	if err != nil {
		return status, err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return status, errors.New("an answer that is not JSON")
	}
	return status, nil
}

// post sends a form with the site's client assertion at the issuer to an endpoint of that issuer and returns the status and the
// body. The assertion's audience is that issuer's identifier, so an assertion made for one issuer is no good at another.
func (h *Handler) post(ctx context.Context, is *issuer, endpoint string, v url.Values) (int, []byte, error) {
	a, err := h.o.Signer.ClientAssertion(ctx, is.ClientID, is.URL, time.Now())
	if err != nil {
		return 0, nil, fmt.Errorf("client assertion: %w", err)
	}
	v.Set("client_id", is.ClientID)
	v.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	v.Set("client_assertion", a)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(v.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := h.o.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, body, err
}

// Login starts a sign-in at one issuer: ?issuer=<id>, or the only issuer of the site, or the remembered choice. Without one of
// them a site of several issuers sends the browser to the sign-in page. Then a transaction by state that names the issuer, PAR
// at that issuer with the client's assertion, and the browser goes to the issuer with only client_id and request_uri, and gets
// the binding cookie.
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	returnTo := safeReturnTo(r.URL.Query().Get("return_to"))
	if len(h.issuers) == 0 {
		h.fail(w, http.StatusNotFound, "login", "no_login_issuer")
		return
	}
	is, ok := h.chosen(r)
	if !ok {
		h.fail(w, http.StatusBadRequest, "login", "issuer")
		return
	}
	if is == nil {
		noStore(w)
		http.Redirect(w, r, core.PathSignIn+"?"+url.Values{"return_to": {returnTo}}.Encode(), http.StatusFound)
		return
	}
	state, nonce, binding, verifier := core.NewID(), core.NewID(), core.NewID(), oauth2.GenerateVerifier()
	tx := &core.SignIn{Issuer: is.ID, Verifier: verifier, Nonce: nonce, ReturnTo: returnTo, BindingHash: hashOf(binding), Started: h.core.Now()}
	if err := h.core.PutSignIn(ctx, state, tx); err != nil {
		h.unserved(ctx, w, "login", err)
		return
	}
	params := url.Values{
		"response_type":         {"code"},
		"redirect_uri":          {h.redirectURL()},
		"scope":                 {strings.Join(is.Scopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {oauth2.S256ChallengeFromVerifier(verifier)},
		"code_challenge_method": {"S256"},
	}
	if len(is.Resources) > 0 {
		params["resource"] = is.Resources // RFC 8707: one parameter for each resource
	}
	q := url.Values{"client_id": {is.ClientID}}
	if is.WithoutPAR {
		// Decision 0033: the issuer has no PAR. The parameters go on the URL; the callback's checks (the binding cookie,
		// state once, nonce, PKCE, iss, the code redeemed with the client's assertion) are the same.
		for k, v := range params {
			q[k] = v
		}
	} else {
		var par struct {
			RequestURI string `json:"request_uri"`
		}
		status, err := h.postForm(ctx, is, is.endpoints.PAR, params, &par)
		if err != nil || (status != http.StatusCreated && status != http.StatusOK) || par.RequestURI == "" {
			h.failWaiting(w, http.StatusBadGateway, "par", fmt.Sprintf("status %d", status), leftAt(ctx, "par", status, err))
			return
		}
		q.Set("request_uri", par.RequestURI)
	}
	noStore(w)
	w.Header().Add("Set-Cookie", h.core.BindingCookie(binding))
	h.core.Metrics().CountSignInStarted()
	http.Redirect(w, r, is.authURL+"?"+q.Encode(), http.StatusFound)
}

// chosen is the issuer of a sign-in: the one ?issuer= names (ok false when it names none of the site's), else the site's only
// issuer, else the remembered choice when the site remembers it. nil with ok true means the person has to pick.
func (h *Handler) chosen(r *http.Request) (*issuer, bool) {
	if id := r.URL.Query().Get("issuer"); id != "" {
		is := h.byID[id]
		return is, is != nil
	}
	if len(h.issuers) == 1 {
		return h.issuers[0], true
	}
	return h.remembered(r), true
}

// remembered is the issuer of the remembered-choice cookie, when the site remembers the choice and the cookie names one of its
// issuers; else nil.
func (h *Handler) remembered(r *http.Request) *issuer {
	if h.o.Remember <= 0 {
		return nil
	}
	if c, err := r.Cookie(h.core.ChoiceCookieName()); err == nil {
		return h.byID[c.Value]
	}
	return nil
}

// SignInPage is the sign-in page: one link for each issuer, "Sign in with <label>", each to the login path with its issuer and
// the return address. No script, no form, nothing from the issuers. ?issuer=<id> skips the page (CI and the remote runner use
// it), and a site of one issuer has no page: both go to the login path at once.
func (h *Handler) SignInPage(w http.ResponseWriter, r *http.Request) {
	returnTo := safeReturnTo(r.URL.Query().Get("return_to"))
	if len(h.issuers) == 0 {
		h.fail(w, http.StatusNotFound, "signin", "no_login_issuer")
		return
	}
	id := r.URL.Query().Get("issuer")
	if id != "" && h.byID[id] == nil {
		h.fail(w, http.StatusBadRequest, "signin", "issuer")
		return
	}
	if id == "" && len(h.issuers) == 1 {
		id = h.issuers[0].ID
	}
	if id != "" {
		noStore(w)
		http.Redirect(w, r, core.PathLogin+"?"+url.Values{"issuer": {id}, "return_to": {returnTo}}.Encode(), http.StatusFound)
		return
	}
	data := pageData{}
	for _, is := range h.issuers {
		data.Issuers = append(data.Issuers, pageIssuer{Label: is.Label,
			URL: core.PathLogin + "?" + url.Values{"issuer": {is.ID}, "return_to": {returnTo}}.Encode()})
	}
	var b strings.Builder
	if err := h.page.Execute(&b, data); err != nil {
		h.fail(w, http.StatusInternalServerError, "signin", "page")
		return
	}
	noStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", pageCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, b.String())
}

// SignOutPage is the sign-out page (decision 0054): one button that makes the logout of S6, for an app with no sign-out of its
// own to link to. Opening it changes nothing: it reads no session, no cookie and no parameter, and its answer is the same for
// everybody. A site with no sign-in has no page, as it has no sign-in page.
func (h *Handler) SignOutPage(w http.ResponseWriter, _ *http.Request) {
	if len(h.issuers) == 0 {
		h.fail(w, http.StatusNotFound, "signout", "no_login_issuer")
		return
	}
	noStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", signOutCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, signOutPage)
}

type tokenAnswer struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Error        string `json:"error"`
}

type idClaims struct {
	Nonce    string   `json:"nonce"`
	SID      string   `json:"sid"`
	AZP      string   `json:"azp"`
	Name     string   `json:"name"`
	Email    string   `json:"email"`
	Groups   []string `json:"groups"`
	ACR      string   `json:"acr"`
	AuthTime int64    `json:"auth_time"`
}

// Callback ends a sign-in: it takes the transaction of the state once, checks the binding cookie and iss, redeems the code with
// the verifier and the client's assertion, checks the ID token, and makes a session under a new id.
func (h *Handler) Callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	tx, err := h.core.TakeSignIn(ctx, q.Get("state"))
	if errors.Is(err, core.ErrNotFound) {
		h.fail(w, http.StatusBadRequest, "callback", "state")
		return
	}
	if err != nil {
		h.unserved(ctx, w, "callback", err)
		return
	}
	w.Header().Add("Set-Cookie", h.core.ClearBindingCookie())
	// The issuer is the one the person chose at login, kept in the transaction: never one the callback names (decision 0034).
	is := h.byID[tx.Issuer]
	if is == nil {
		h.core.Emit(ctx, core.Event{Kind: core.EventSignInFailed, Reason: "issuer"})
		h.fail(w, http.StatusBadRequest, "callback", "issuer")
		return
	}
	failed := func(status int, reason string) {
		h.core.Emit(ctx, core.Event{Kind: core.EventSignInFailed, Issuer: is.URL, Reason: reason})
		h.fail(w, status, "callback", reason)
	}
	bind := h.core.BindingValue(r.Header)
	if bind == "" || subtle.ConstantTimeCompare([]byte(hashOf(bind)), []byte(tx.BindingHash)) != 1 {
		failed(http.StatusBadRequest, "binding")
		return
	}
	// RFC 9207, the mix-up defence: the issuer that answered is the one the transaction was started with. An issuer that does
	// not send iss is held by the state alone, which names the issuer the code is redeemed at and the ID token verified against.
	if iss := q.Get("iss"); iss != is.URL && (iss != "" || is.endpoints.IssParam) {
		failed(http.StatusBadRequest, "iss")
		return
	}
	if q.Get("error") != "" {
		failed(http.StatusBadRequest, "issuer_error")
		return
	}
	if q.Get("code") == "" {
		failed(http.StatusBadRequest, "code")
		return
	}
	var tok tokenAnswer
	redeem := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {q.Get("code")},
		"redirect_uri":  {h.redirectURL()},
		"code_verifier": {tx.Verifier},
	}
	if len(is.Resources) > 0 {
		redeem["resource"] = is.Resources // RFC 8707 section 2.2: the token request names the resource too
	}
	// The lifetime of the access token is counted from before the request, as at a refresh, so that the stored end is never
	// later than the real one (decision 0083).
	asked := time.Now()
	status, err := h.postForm(ctx, is, is.tokenURL, redeem, &tok)
	if err != nil || status != http.StatusOK || tok.IDToken == "" || tok.AccessToken == "" {
		left := leftAt(ctx, "token", status, err)
		h.core.Emit(ctx, core.Event{Kind: core.EventSignInFailed, Issuer: is.URL, Reason: "token"})
		h.failWaiting(w, http.StatusBadGateway, "callback", "token", left)
		return
	}
	idt, err := is.idTokens.Verify(ctx, tok.IDToken) // signature, iss, aud, exp: of the chosen issuer
	if err != nil {
		failed(http.StatusBadRequest, "id_token")
		return
	}
	// The library requires neither sub nor iat, and OpenID Connect Core section 2 requires both. A missing iat is the zero
	// time, which is before 1970.
	if idt.Subject == "" || idt.IssuedAt.Unix() <= 0 {
		failed(http.StatusBadRequest, "id_token")
		return
	}
	var cl idClaims
	if err := idt.Claims(&cl); err != nil {
		failed(http.StatusBadRequest, "id_token")
		return
	}
	if subtle.ConstantTimeCompare([]byte(cl.Nonce), []byte(tx.Nonce)) != 1 {
		failed(http.StatusBadRequest, "nonce")
		return
	}
	if (len(idt.Audience) > 1 || cl.AZP != "") && cl.AZP != is.ClientID {
		failed(http.StatusBadRequest, "azp")
		return
	}
	rec := &core.Record{
		Subject: idt.Subject, Issuer: idt.Issuer, SID: cl.SID,
		Claims:  core.Claims{Name: cl.Name, Email: cl.Email, Groups: cl.Groups, ACR: cl.ACR, AuthTime: cl.AuthTime},
		IDToken: tok.IDToken, AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken,
	}
	if tok.ExpiresIn > 0 {
		rec.AccessExpiry = asked.Unix() + tok.ExpiresIn
	}
	id, err := h.core.Create(ctx, rec, tx.Started)
	if errors.Is(err, core.ErrLoggedOut) {
		failed(http.StatusBadRequest, "logged_out")
		return
	}
	if err != nil {
		h.unserved(ctx, w, "callback", err)
		return
	}
	// A sign-in completes only after its event is accepted (decision 0008).
	if err := h.core.EmitAccepted(ctx, core.Event{Kind: core.EventSignIn, Subject: rec.Subject, Issuer: rec.Issuer}); err != nil {
		_ = h.core.Delete(context.WithoutCancel(ctx), id) // also when the browser gave up waiting
		h.fail(w, http.StatusServiceUnavailable, "callback", "audit", failure(err))
		return
	}
	h.core.Metrics().CountSignIn("")
	noStore(w)
	w.Header().Add("Set-Cookie", h.core.SessionCookie(id))
	if h.o.Remember > 0 && len(h.issuers) > 1 {
		w.Header().Add("Set-Cookie", h.core.ChoiceCookie(is.ID, h.o.Remember))
	}
	// The address was checked at login and kept server-side; it is checked again here.
	http.Redirect(w, r, safeReturnTo(tx.ReturnTo), http.StatusFound) //nolint:gosec // G710: a path of this site only (safeReturnTo)
}

// Logout is the person's own logout (S6, decision 0031): a POST with CSRF, which deletes the session, revokes its refresh
// token at the issuer (best effort), clears session's cookies and sends the browser to the issuer's end-session, also when
// there is no live session, so that "sign out" always ends the issuer's session. id_token_hint goes with it when the session
// is live (without it Keycloak asks the person to confirm, a finding of the reference stand). A request that asks for JSON
// (the browser helper's fetch, which cannot follow a cross-origin redirect) gets {"logout_url"} with 200; any other gets a
// 303 to the same address. Once the session was read, the logout does not end with the request (decision 0074, ownlogout.go).
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !h.core.CSRFOK(r.Method, r.Header) {
		h.core.Emit(ctx, core.Event{Kind: core.EventDenied, Route: core.PathLogout, Reason: "csrf"})
		writeProblem(w, http.StatusForbidden, map[string]string{"error": "csrf"})
		return
	}
	id, _ := h.core.SplitCookies(r.Header)
	var hint string
	// The end-session is the session's own issuer's (decision 0034). Without a live session it is the site's only issuer, or
	// the remembered choice; a site of several issuers that remembers nothing sends the browser back to the site.
	is, _ := h.chosen(&http.Request{URL: &url.URL{}, Header: r.Header})
	if id != "" {
		s, status := h.endSession(ctx, id)
		if status != http.StatusOK {
			writeProblem(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		if s != nil {
			if is = h.byURL[s.Issuer]; is != nil {
				hint = s.IDToken
			}
		}
	}
	param, target := core.PostLogoutTarget(h.origin, h.o.PostLogoutRedirect)
	if is != nil && is.endpoints.EndSession != "" {
		q := url.Values{"client_id": {is.ClientID}}
		if param != "" {
			q.Set("post_logout_redirect_uri", param)
		}
		if hint != "" {
			q.Set("id_token_hint", hint)
		}
		target = is.endpoints.EndSession + "?" + q.Encode()
	}
	w.Header().Add("Set-Cookie", h.core.ClearSessionCookie())
	w.Header().Add("Set-Cookie", h.core.ClearBindingCookie())
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusOK, map[string]string{"logout_url": target})
		return
	}
	noStore(w)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// revoke revokes a refresh token at the issuer's revocation endpoint (RFC 7009) with the client's assertion, best effort and
// bounded by the exchange timeout (decision 0031): only when the issuer names the endpoint; a failure is counted and logged,
// and the logout goes on, because the session is already deleted.
func (h *Handler) revoke(ctx context.Context, is *issuer, token string) {
	if is.endpoints.Revocation == "" {
		return
	}
	bound := h.core.Rules().ExchangeTimeout
	if bound <= 0 {
		bound = core.DefaultExchangeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	status, _, err := h.post(ctx, is, is.endpoints.Revocation, url.Values{"token": {token}, "token_type_hint": {"refresh_token"}})
	if err == nil && status == http.StatusOK {
		return
	}
	h.core.Metrics().CountRevocationFailed()
	if err != nil {
		h.log.Info("logout: the refresh token could not be revoked", "error", err.Error())
		return
	}
	h.log.Info("logout: the issuer refused to revoke the refresh token", "status", status)
}

const backChannelEvent = "http://schemas.openid.net/event/backchannel-logout"

// BackChannel receives a logout token from the issuer (OIDC Back-Channel Logout 1.0, section 2.6) and ends the sessions of its
// sid, or of its subject when it has no sid, on every replica (decision 0010). A replayed jti is refused.
// The work does not end with the request (decision 0072).
func (h *Handler) BackChannel(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	refuse := func(reason string) {
		h.core.Emit(ctx, core.Event{Kind: core.EventBackChannelLogout, Reason: reason})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
	}
	raw := r.PostForm.Get("logout_token")
	if raw == "" {
		refuse("no_token")
		return
	}
	if typ, ok := jwtType(raw); ok && typ != "" && typ != "logout+jwt" && typ != "JWT" {
		refuse("typ")
		return
	}
	// The token is verified by the issuer its iss names, among the site's only, with that issuer's keys and the site's client at
	// it as aud; its sid or subject then ends only that issuer's sessions, whose index entries are keyed by issuer (decision 0034).
	is := h.byURL[unverifiedIssuer(raw)]
	if is == nil {
		refuse("issuer")
		return
	}
	switch h.receiveLogout(ctx, is, raw) {
	case http.StatusOK:
		noStore(w)
		w.WriteHeader(http.StatusOK)
	case http.StatusBadRequest:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
	}
}

// maxLogText bounds the text of an error that a stranger can make long.
const maxLogText = 200

// logText is the text of err as one line of at most maxLogText bytes. An error of go-oidc carries the whole answer of the issuer's
// key endpoint, and anyone can cause one with a forged token.
func logText(err error) string {
	s := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(err.Error(), "?"))
	if len(s) <= maxLogText {
		return s
	}
	n := maxLogText
	for !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// logout verifies a logout token of the issuer, ends its sessions, and returns the status for the issuer. The signature is checked
// within check, and checked is called when that is over; answered is closed when the request has had its answer.
func (h *Handler) logout(ctx, check context.Context, checked func(), answered <-chan struct{}, is *issuer, raw string) int {
	refuse := func(reason string) int {
		h.core.Emit(ctx, core.Event{Kind: core.EventBackChannelLogout, Reason: reason, Issuer: is.URL})
		return http.StatusBadRequest
	}
	arrived := h.core.Now()
	vctx, cancel := context.WithTimeout(check, logoutVerify)
	defer cancel()
	tok, err := is.logouts.Verify(vctx, raw) // signature, iss, aud, exp
	checked()
	switch {
	case err == nil:
	case keysNotFetched(err):
		// No verdict on the token, so not a 400, which no issuer sends again.
		h.log.Warn("back-channel logout: not done, the issuer's keys could not be fetched", "issuer", is.URL, "error", logText(err))
		return http.StatusServiceUnavailable
	default:
		return refuse("token")
	}
	var cl struct {
		Events map[string]json.RawMessage `json:"events"`
		SID    string                     `json:"sid"`
		Nonce  *string                    `json:"nonce"`
		JTI    string                     `json:"jti"`
		IAT    int64                      `json:"iat"`
	}
	if err := tok.Claims(&cl); err != nil {
		return refuse("claims")
	}
	ev, ok := cl.Events[backChannelEvent]
	if !ok || !json.Valid(ev) || !strings.HasPrefix(strings.TrimSpace(string(ev)), "{") || cl.Nonce != nil ||
		(cl.SID == "" && tok.Subject == "") || cl.JTI == "" || cl.IAT == 0 {
		return refuse("claims")
	}
	now := arrived
	// The iat bounds a logout by subject (decision 0053). One before 1970, or after the token's own exp, is refused, and so is
	// a token with no exp (the verifier refuses it too): the jti's claim outlives exp, so a replay is refused at the claim
	// until the verifier refuses it as expired. One in the future is an issuer's clock that runs ahead: the logout is taken as
	// issued now, so that issuer's logouts still end the sessions, and it is logged and counted. The seconds are compared
	// before time.Unix, so a huge iat cannot overflow.
	if tok.Expiry.IsZero() || cl.IAT < 0 || cl.IAT > tok.Expiry.Unix() {
		return refuse("claims")
	}
	issued := now
	if cl.IAT <= now.Unix() {
		issued = time.Unix(cl.IAT, 0)
	} else {
		h.core.Metrics().CountLogoutIatAhead()
		h.log.Warn("back-channel logout: the token's iat is in the future; taken as now",
			"issuer", tok.Issuer, "ahead", (time.Duration(min(cl.IAT-now.Unix(), 1<<32)) * time.Second).String())
	}
	if age := now.Sub(issued); age > 10*time.Minute {
		h.log.Warn("back-channel logout: the token's iat is old; a logout by subject reaches only the sessions begun up to it",
			"issuer", tok.Issuer, "age", age.Round(time.Second).String())
	}
	until := tok.Expiry
	if until.Before(now) {
		until = now.Add(10 * time.Minute)
	}
	return h.finishLogout(ctx, answered, logoutToken{logoutKey: logoutKey{jti: tok.Issuer + "\x00" + cl.JTI, sid: cl.SID, subject: tok.Subject, iat: cl.IAT},
		issuer: tok.Issuer, until: until.Add(time.Minute), issued: issued, arrived: arrived})
}

// unverifiedIssuer reads the iss of a compact JWS's payload without trusting it: it picks the issuer whose keys then verify it.
func unverifiedIssuer(raw string) string {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var cl struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(b, &cl) != nil {
		return ""
	}
	return cl.Iss
}

// jwtType reads the typ of a compact JWS header without trusting it.
func jwtType(raw string) (string, bool) {
	sig, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512, jose.PS256, jose.PS384, jose.PS512, jose.EdDSA})
	if err != nil || len(sig.Signatures) != 1 {
		return "", false
	}
	t, _ := sig.Signatures[0].Protected.ExtraHeaders["typ"].(string)
	return t, true
}

// Whoami answers the person's issuer id (idp, decision 0035), subject, name, groups and when the session ends. It reads the session itself, from the cookie:
// the paths of session are routed without a check.
func (h *Handler) Whoami(w http.ResponseWriter, r *http.Request) {
	id, _ := h.core.SplitCookies(r.Header)
	s, err := h.core.Load(r.Context(), id)
	if errors.Is(err, core.ErrNotFound) {
		writeProblem(w, http.StatusUnauthorized, map[string]string{"error": "login_required", "login_url": core.LoginURL("/")})
		return
	}
	if err != nil {
		writeProblem(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		return
	}
	ends := s.Expires
	if idle := s.IdleExpires(h.core.Rules().Idle); idle.Before(ends) {
		ends = idle
	}
	groups := s.Claims.Groups
	if groups == nil {
		groups = []string{}
	}
	// idp is the site's id of the session's issuer (decision 0035): a person is idp and sub.
	idp := ""
	if is := h.byURL[s.Issuer]; is != nil {
		idp = is.ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"idp": idp, "sub": s.Subject, "name": s.Claims.Name, "email": s.Claims.Email,
		"groups": groups, "expires_at": ends.UTC().Format(time.RFC3339)})
}

// JWKS publishes the service's public keys, the token block's key set: the keys of the client assertion's ring, which the issuer
// reads, and of the identity header's ring, which apps read, each key pre-published, active or retiring (decision 0038). Each has
// its own kid; an app tells its key by the kid of the header it verifies. The bytes are read again when the copy is
// JWKSCopyAge old; a key set that cannot be read is 503, never an older copy.
func (h *Handler) JWKS(w http.ResponseWriter, r *http.Request) {
	body, err := h.keySet(r.Context())
	if err != nil {
		writeProblem(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		return
	}
	w.Header().Set("Cache-Control", "max-age="+strconv.Itoa(int(JWKSMaxAge/time.Second)))
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// keySet is the served JWKS: the copy while it is younger than JWKSCopyAge, or else the key set read again.
func (h *Handler) keySet(ctx context.Context) ([]byte, error) {
	now := time.Now
	if h.o.Now != nil {
		now = h.o.Now
	}
	h.jwks.mu.Lock()
	defer h.jwks.mu.Unlock()
	t := now().Round(0) // the wall clock: the copy ages also while the process stands still (decision 0075)
	if h.jwks.body != nil && t.Sub(h.jwks.at) < JWKSCopyAge && !t.Before(h.jwks.at) {
		return h.jwks.body, nil
	}
	// The client assertion's key is published when the site signs people in; the identity header's, when it has one.
	// The two purposes may be in two token blocks (a site on an anchor client-assertion key, decision 0052): each is asked for its
	// own key set, with the host keys of the switch, and the keys are joined in order, one entry for each kid.
	var signers []Signer
	if h.o.Signer.Tokens != nil {
		signers = append(signers, h.o.Signer)
	}
	if h.o.Identity != nil {
		signers = append(signers, *h.o.Identity)
	}
	if len(signers) == 0 {
		return nil, errors.New("signin: the site has no key to publish")
	}
	var keys []json.RawMessage
	seen := map[string]bool{}
	for _, s := range signers {
		res, err := s.Tokens.KeySet(ctx, connect.NewRequest(&tokenv1.KeySetRequest{Purposes: []string{s.Purpose}, Keys: s.HostKeys}))
		if err != nil {
			return nil, err
		}
		var doc struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if err := json.Unmarshal(res.Msg.GetJwksJson(), &doc); err != nil {
			return nil, err
		}
		for _, k := range doc.Keys {
			var kid struct {
				Kid string `json:"kid"`
			}
			if err := json.Unmarshal(k, &kid); err != nil {
				return nil, err
			}
			if !seen[kid.Kid] {
				seen[kid.Kid] = true
				keys = append(keys, k)
			}
		}
	}
	body, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		return nil, err
	}
	h.jwks.body, h.jwks.at = append(body, '\n'), t
	return h.jwks.body, nil
}
