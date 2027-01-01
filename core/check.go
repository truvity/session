package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Request is what an adapter hands the check: the method, the host, the path with its query as the proxy routes it, and the
// headers. Never a body.
type Request struct {
	Method string
	Host   string
	Path   string
	Header http.Header
}

// Outcome is the kind of a decision.
type Outcome int

// The outcomes. An adapter turns each into its proxy's protocol.
const (
	Allow       Outcome = iota // the request passes, with the headers of the decision
	Redirect                   // a 302 to Location (a navigation without a session)
	Deny                       // a 4xx with a JSON body
	Unavailable                // the store or a dependency failed: 503, never allow
)

// OwnedHeaders are the headers the check owns on the upstream request (S8). A browser-sent value never passes: the allow answer removes them, or
// sets them. Cookie is rewritten without session's own cookies.
var OwnedHeaders = []string{"authorization", "x-session-token", "x-session-identity"}

// Decision is the check's answer.
type Decision struct {
	Outcome     Outcome
	Status      int
	Reason      string // a short machine word: login_required, invalid_token, csrf, forbidden, no_route, no_site, site_unavailable, site_busy, bad_path, store, key_store, rotate, policy,exchange_refused, exchange, refresh, identity, bearer, gone
	Location    string
	ContentType string
	Body        []byte
	// Set are the upstream request headers to set, overwriting a browser-sent value (lower-case names).
	Set map[string]string
	// Remove are the upstream request headers to remove (lower-case names).
	Remove []string
	// SetCookies are Set-Cookie values for the response to the browser.
	SetCookies []string
	// Headers are response headers for a deny or a redirect: a name (lower-case) to its values. WWW-Authenticate of a bearer
	// route's 401 is the first (decision 0040); the next header needs no new field.
	Headers map[string][]string
	// Subject is the session's subject on an allow, for the adapter's own log line; it is never a header of the answer.
	Subject string
}

// The CSRF rule (S5): a state-changing request carries this header with exactly this value, which a cross-site form cannot
// send, and its Origin and Sec-Fetch-Site say it came from the site's own pages.
const (
	CSRFHeader = "X-Requested-With"
	CSRFValue  = "XMLHttpRequest"
)

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// CSRFOK applies S5 to a request: a safe method passes; any other needs the CSRF header with its value, a Sec-Fetch-Site that is
// same-origin when present, and an Origin that is the site's own, or no Origin with Sec-Fetch-Site same-origin.
func (c *Core) CSRFOK(method string, h http.Header) bool {
	if safeMethod(method) {
		return true
	}
	if h.Get(CSRFHeader) != CSRFValue {
		return false
	}
	return c.originOK(h)
}

// CSRFMode is a route's CSRF rule on the cookie path (decision 0049). The empty value is CSRFModeHeader.
type CSRFMode string

// The CSRF modes of a route.
const (
	// CSRFModeHeader is S5 as it is: the header and the origin checks. The default.
	CSRFModeHeader CSRFMode = "header"
	// CSRFModeSameOrigin is the origin checks of S5 alone, for an upstream that serves its own forms and protects them itself.
	CSRFModeSameOrigin CSRFMode = "same-origin"
)

// routeCSRFOK applies the route's CSRF rule to a request on the cookie path. A route in the default mode is held to CSRFOK; a route
// that says same-origin is held to the origin checks of S5 without the header (decision 0049). Session's own paths never come
// here: Handler.Logout calls CSRFOK itself.
func (c *Core) routeCSRFOK(route Route, method string, h http.Header) bool {
	if route.CSRF != CSRFModeSameOrigin {
		return c.CSRFOK(method, h)
	}
	return safeMethod(method) || c.originOK(h)
}

// originOK is the part of S5 that reads Origin and Sec-Fetch-Site: a Sec-Fetch-Site that is same-origin when present, and an
// Origin that is the site's own, or no Origin with Sec-Fetch-Site same-origin.
func (c *Core) originOK(h http.Header) bool {
	sfs := h.Get("Sec-Fetch-Site")
	if sfs != "" && sfs != "same-origin" {
		return false
	}
	if o := h.Get("Origin"); o != "" {
		return o == "https://"+c.rules.Host
	}
	return sfs == "same-origin"
}

// IsNavigation says whether a request is a top-level navigation (decision 0004): GET, Sec-Fetch-Mode navigate, Accept with
// text/html.
func IsNavigation(r Request) bool {
	return r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Mode") == "navigate" &&
		strings.Contains(r.Header.Get("Accept"), "text/html")
}

// cleanPath refuses a path that the proxy should have normalised: the check must match on the path the proxy routes on
// (decision 0011), so a path with dot segments, empty segments, encoded dots, slashes or backslashes is refused, not guessed.
func cleanPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || strings.Contains(p, `\`) {
		return false
	}
	lower := strings.ToLower(p)
	for _, bad := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// LoginURL is the sign-in address with the page to return to.
func LoginURL(returnTo string) string { return PathLogin + "?return_to=" + url.QueryEscape(returnTo) }

func jsonBody(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func (c *Core) deny(status int, reason string, members map[string]string) Decision {
	return Decision{Outcome: Deny, Status: status, Reason: reason, ContentType: ProblemType, Body: Problem(status, members)}
}

// NoSite is the answer to a request whose host no site of the installation has (decision 0039, D2): a 404 that fails closed, as
// no_route does. It is the installation's answer, not a site's, so no site counts it.
func NoSite() Decision {
	return Decision{Outcome: Deny, Status: http.StatusNotFound, Reason: "no_site", ContentType: ProblemType,
		Body: Problem(http.StatusNotFound, map[string]string{"error": "no_site"})}
}

// SiteUnavailable is the answer to a request for a site that is named but not served (decision 0039, D4): a bad site file or
// bundle, a host two sites claim, or a site over its cap of checks in flight. A 503, never an allow; the body is the one of every
// 503, and the reason, a word of the answer's own, goes to the logs and the counters.
func SiteUnavailable(reason string) Decision { return unavailable(reason) }

func unavailable(reason string) Decision {
	return Decision{Outcome: Unavailable, Status: http.StatusServiceUnavailable, Reason: reason,
		ContentType: ProblemType, Body: Problem(http.StatusServiceUnavailable, map[string]string{"error": "unavailable"}),
		Headers: map[string][]string{"retry-after": {RetryAfter}}}
}

// failed is the answer when a call of the check failed. The reason says what failed, or that the caller went away and nobody reads the
// answer: a caller must not be able to report an outage by hanging up.
func failed(ctx context.Context, err error, reason string) Decision {
	switch {
	case CallerGone(ctx, err):
		reason = OutcomeGone
	case errors.Is(err, ErrKeyStore):
		reason = ReasonKeyStore
	case errors.Is(err, ErrRotate):
		reason = ReasonRotate
	}
	return unavailable(reason)
}

// defaultErrorPage is the page a navigation gets when the issuer refuses the exchange of its route and the site file names
// no page of its own.
const defaultErrorPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Access refused</title></head>
<body><h1>Access refused</h1><p>You are signed in, but this part of the site is not available to you.</p></body></html>
`

// exchangeRefused is the answer when the issuer refuses the exchange for a route (decision 0005): the site's error page to a
// navigation, a JSON 403 to anything else. The session stays.
func (c *Core) exchangeRefused(r Request) Decision {
	if IsNavigation(r) {
		return Decision{Outcome: Deny, Status: http.StatusForbidden, Reason: "exchange_refused",
			ContentType: "text/html; charset=utf-8", Body: c.rules.ErrorPage}
	}
	return c.deny(http.StatusForbidden, "exchange_refused", map[string]string{"error": "exchange_refused"})
}

// Check is the whole decision for one request. It fails closed: a store failure is 503, never allow.
func (c *Core) Check(ctx context.Context, r Request) Decision {
	ctx, end := c.span(ctx, SpanCheck)
	// The real clock, not the block's: how long the check took.
	began := time.Now()
	d := c.check(ctx, r)
	took := time.Since(began)
	outcome := d.Outcome.word()
	end(outcome, d.Reason)
	c.metrics.countDuration(outcome, took)
	label := outcome
	if d.Reason != "" {
		label += "/" + d.Reason
	}
	c.metrics.count(label)
	return d
}

// word is the outcome as the counters name it.
func (o Outcome) word() string {
	switch o {
	case Allow:
		return "allow"
	case Redirect, Deny:
		return "deny"
	default:
		return "unavailable"
	}
}

func (c *Core) check(ctx context.Context, r Request) Decision {
	path, _, _ := strings.Cut(r.Path, "?")
	if !cleanPath(path) {
		return c.deny(http.StatusBadRequest, "bad_path", map[string]string{"error": "bad_path"})
	}
	id, otherCookies := c.SplitCookies(r.Header)
	// allow is the allow answer: the owned headers are removed, except those the route sets, which overwrite a browser-sent
	// value; Cookie keeps only the cookies that are not session's. A header is never both set and removed.
	allow := func(s *Session, set map[string]string) Decision {
		d := Decision{Outcome: Allow, Set: map[string]string{}}
		for k, v := range set {
			d.Set[k] = v
		}
		for _, h := range OwnedHeaders {
			if _, ok := d.Set[h]; !ok {
				d.Remove = append(d.Remove, h)
			}
		}
		for _, h := range c.emailStrip {
			if _, ok := d.Set[h]; !ok {
				d.Remove = append(d.Remove, h)
			}
		}
		if otherCookies != "" {
			d.Set["cookie"] = otherCookies
		} else {
			d.Remove = append(d.Remove, "cookie")
		}
		if s != nil {
			d.Subject = s.Subject
		}
		return d
	}
	// The sign-in paths run before a session exists. They are routed to the service without a check; a check that arrives
	// for one anyway passes, with the owned headers stripped.
	if strings.HasPrefix(path, Prefix) {
		return allow(nil, nil)
	}
	route, ok := c.rules.match(path)
	if !ok {
		return c.deny(http.StatusNotFound, "no_route", map[string]string{"error": "no_route"})
	}
	if !route.needsSession() {
		return allow(nil, nil)
	}
	unauthenticated := func() Decision {
		if route.callers() == CallersBearer {
			// A caller without a browser cannot follow a sign-in page: a 401 and the challenge, never a redirect, and no login
			// address, which would lead to a session this route never reads.
			d := c.deny(http.StatusUnauthorized, "login_required", map[string]string{"error": "login_required"})
			d.Headers = map[string][]string{"www-authenticate": {c.challenge(route, false)}}
			return d
		}
		redirect := route.Unauthenticated == UnauthenticatedRedirect ||
			(route.Unauthenticated == UnauthenticatedDefault && IsNavigation(r))
		if route.deniesRedirect(r.Header) {
			redirect = false
		}
		login := LoginURL(r.Path)
		if redirect {
			return Decision{Outcome: Redirect, Status: http.StatusFound, Reason: "login_required", Location: login}
		}
		d := c.deny(http.StatusUnauthorized, "login_required", map[string]string{"error": "login_required", "login_url": login})
		if route.acceptsBearer() {
			d.Headers = map[string][]string{"www-authenticate": {c.challenge(route, false)}}
		}
		return d
	}
	// A presented bearer on a route that takes one is judged alone (decision 0040): the cookie is not read, and a bad token is a
	// 401, never a fall back to the cookie. A request with no bearer takes the browser path below, CSRF included, unless the
	// route is bearer only.
	if route.acceptsBearer() {
		if token, presented, malformed := bearerFrom(r.Header); presented {
			return c.bearerCheck(ctx, r, route, path, token, malformed, allow)
		}
		if route.callers() == CallersBearer {
			return unauthenticated()
		}
	}
	if id == "" {
		c.metrics.loginNoCookie.Add(1)
		return unauthenticated()
	}
	if !c.routeCSRFOK(route, r.Method, r.Header) {
		c.Emit(ctx, Event{Kind: EventDenied, Route: route.Name, Reason: "csrf"})
		return c.deny(http.StatusForbidden, "csrf", map[string]string{"error": "csrf"})
	}
	s, err := c.Load(ctx, id)
	if errors.Is(err, ErrNotFound) {
		c.metrics.loginNoSession.Add(1)
		return unauthenticated()
	}
	if err != nil {
		return failed(ctx, err, "store")
	}
	// A site that refreshes on every route asks the issuer before anything is allowed (decision 0061): a person the issuer no
	// longer accepts loses access when the sign-in token ends, not when the session does.
	if c.rules.RefreshEveryRoute {
		switch err := c.freshen(ctx, s); {
		case errors.Is(err, errSessionEnded):
			c.metrics.loginNoSession.Add(1)
			d := unauthenticated()
			d.SetCookies = append(d.SetCookies, c.ClearSessionCookie())
			return d
		case err != nil:
			return failed(ctx, err, "refresh")
		}
	}
	// refused is the policy's answer for the session as it is now: nil when the request may pass.
	refused := func() *Decision {
		if c.policy == nil {
			return nil
		}
		res, err := c.policy.Decide(ctx, PolicyInput{Site: c.rules.Site, Route: route, Method: r.Method, Path: path,
			Subject: s.Subject, Issuer: s.Issuer, Claims: s.Claims})
		if err != nil {
			d := unavailable("policy")
			return &d
		}
		if res.Allow {
			return nil
		}
		reason := "forbidden"
		if res.Misfit {
			reason = "misfit"
		}
		c.Emit(ctx, Event{Kind: EventDenied, Subject: s.Subject, Issuer: s.Issuer, Route: route.Name, Reason: reason, PolicyDigest: res.Digest})
		d := c.deny(http.StatusForbidden, "forbidden", map[string]string{"error": "forbidden"})
		return &d
	}
	if d := refused(); d != nil {
		return *d
	}
	set := map[string]string{}
	switch route.Mode {
	case ModeExchange:
		groups := s.Claims.Groups
		tok, err := c.tokenFor(ctx, s, route.Audience)
		switch {
		case errors.Is(err, errSessionEnded):
			c.metrics.loginNoSession.Add(1)
			d := unauthenticated()
			d.SetCookies = append(d.SetCookies, c.ClearSessionCookie())
			return d
		case errors.Is(err, errExchangeRefused):
			return c.exchangeRefused(r)
		case err != nil:
			return failed(ctx, err, "exchange")
		}
		// On the way to the token the sign-in may have been refreshed, here or by a check this one waited for. Groups that
		// changed with it are decided on again before anything passes (decision 0082).
		if !slices.Equal(groups, s.Claims.Groups) {
			if d := refused(); d != nil {
				return *d
			}
		}
		set["authorization"] = "Bearer " + tok
	case ModeIdentityHeader:
		h, err := c.identityFor(ctx, s, route)
		if err != nil {
			return failed(ctx, err, "identity")
		}
		set[IdentityHeader] = h
	}
	c.setEmail(set, s.Claims.Email)
	c.touch(ctx, s)
	return allow(s, set)
}
