package core

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Prefix is the one path prefix session owns on every site (decision 0004). It is not per site.
const Prefix = "/_session/"

// The paths under Prefix.
const (
	PathLogin       = Prefix + "login"
	PathSignIn      = Prefix + "signin"
	PathCallback    = Prefix + "callback"
	PathSignOut     = Prefix + "signout"
	PathLogout      = Prefix + "logout"
	PathBackChannel = Prefix + "backchannel-logout"
	PathWhoami      = Prefix + "whoami"
	PathJWKS        = Prefix + "jwks"
)

// The defaults of decision 0004, of the first spike and of step 3.1 (decision 0016).
const (
	DefaultIdle         = 30 * time.Minute
	DefaultMax          = 8 * time.Hour
	DefaultTouchEvery   = time.Minute
	DefaultStoreTimeout = 1500 * time.Millisecond
	SignInLifetime      = 10 * time.Minute
	// DefaultExchangeTimeout bounds the part of a check that makes an exchange: the wait for the lock, the call to the issuer, the
	// audit record and the cache write. A check that waits for another's exchange waits as long. Two things that have begun are not
	// cut short by it: a write of the lock, which has StoreTimeout, and a refresh (decision 0061).
	DefaultExchangeTimeout = 2 * time.Second
	// DefaultExchangeSkew is taken off a token's expiry: a cached token is not used, and a sign-in token is refreshed, this
	// long before the token ends.
	DefaultExchangeSkew = 30 * time.Second
	// DefaultIdentityLifetime is the life of a signed identity header (decision 0005: about a minute).
	DefaultIdentityLifetime = time.Minute
)

// Mode is what a route needs (design section 10).
type Mode string

// The route modes. ModeExchange needs the block's Issuer and ModeIdentityHeader its Identity signer (decision 0016).
const (
	ModePublic         Mode = "public"
	ModeSession        Mode = "session"
	ModeExchange       Mode = "exchange"
	ModeIdentityHeader Mode = "identity-header"
)

// Unauthenticated says what a route answers without a session (design section 5.3).
type Unauthenticated string

// The answers without a session. The empty value is the default: a redirect for a top-level navigation, a JSON 401 otherwise.
const (
	UnauthenticatedDefault  Unauthenticated = ""
	UnauthenticatedRedirect Unauthenticated = "redirect"
	Unauthenticated401      Unauthenticated = "401"
)

// Route is one row of the route table. Exactly one of Prefix and Exact is set. Routes are matched in order; the first match wins.
type Route struct {
	Name            string // the route's name: the Cedar resource id and the audit field. Defaults to its match
	Prefix          string
	Exact           string
	Mode            Mode
	Unauthenticated Unauthenticated
	// Audience is the API audience of the token for ModeExchange (required), and the aud claim of the identity header for
	// ModeIdentityHeader (optional; the site's own origin when empty).
	Audience string
	// Callers is who may call the route (decision 0040): browser (the default), bearer or both.
	Callers Callers
	// Bearer is what a bearer must be for this route; required for the callers bearer and both, and for no other.
	Bearer BearerRoute
	// DenyRedirect are header matchers (decision 0041): a request one of them matches is answered with a 401 where the route would
	// send it to sign in. Empty is the navigation test alone.
	DenyRedirect []HeaderMatch
	// CSRF is the route's CSRF rule on the cookie path (decision 0049): header (the default, S5 as it is) or same-origin (the
	// origin checks alone, for an upstream that has forms of its own and protects them itself).
	CSRF CSRFMode
}

func (r Route) matches(path string) bool {
	if r.Exact != "" {
		return path == r.Exact
	}
	return strings.HasPrefix(path, r.Prefix)
}

func (r Route) needsSession() bool { return r.Mode != ModePublic }

// Rules are what session hands the block: one site's lifetimes, host and route table.
type Rules struct {
	// Site is the site's name: the cookie is __Host-<Site>.
	Site string
	// EmailHeader is the upstream request header that carries the person's email, unsigned (decision 0057); empty is none.
	EmailHeader string
	// OtherEmailHeaders are the email headers of the installation's other sites: removed here too.
	OtherEmailHeaders []string
	// Host is the host (and port, when it is not the default) the browser uses for the site. The CSRF check compares Origin
	// with https://<Host>.
	Host string
	// Idle and Max are the idle and the absolute lifetime of a session.
	Idle, Max time.Duration
	// PersistentCookie gives the session cookie a Max-Age of Max, so that a browser keeps it after its window closes (decision
	// 0062). Off, the default, sends none. The server's idle and absolute lifetimes are the same either way.
	PersistentCookie bool
	// TouchEvery is how often the idle time is refreshed at most.
	TouchEvery time.Duration
	// StoreTimeout bounds every store call. It must be shorter than the proxy's timeout for the check (decision 0011).
	StoreTimeout time.Duration
	// Routes is the route table.
	Routes []Route
	// ExchangeTimeout bounds the exchange of one check (the wait for the lock, the issuer call, the audit record, the cache write); a
	// refresh that has begun has a time of its own (decision 0061), as has a write of the lock. ExchangeSkew is taken off
	// every token's expiry; IdentityLifetime is the life of a signed identity header.
	ExchangeTimeout, ExchangeSkew, IdentityLifetime time.Duration
	// RefreshEveryRoute makes every check with a session refresh the sign-in token when it is due, not only a check that makes
	// an exchange (decision 0061). Off by default.
	RefreshEveryRoute bool
	// Issuers are the site's issuers (decision 0034): the id of each in the site file and its identifier. A session whose issuer
	// is not one of them is no session, so an issuer taken out of the site file ends its sessions at the next start. The id is
	// the idp claim of the identity header (decision 0035). Empty accepts a session of any issuer, with an empty idp.
	Issuers []SiteIssuer
	// ErrorPage is the page a navigation gets when the issuer refuses the exchange for its route (decision 0005: a plain
	// error page from a template for each site). Empty is the built-in page.
	ErrorPage []byte
}

// SiteIssuer is one issuer of the site as the core knows it: its id in the site file and its identifier (the iss of its ID
// tokens).
type SiteIssuer struct {
	ID         string
	Identifier string
	// BearerTyp is the typ of the JWS header of this issuer's access tokens (decision 0040): at+jwt (RFC 9068, the default when
	// empty) or JWT, for an issuer that does not use RFC 9068, such as sluis v1.
	BearerTyp string
	// BearerAudit is the issuer's `bearer.audit` (decision 0040, the opt-in for a foreign issuer): BearerAuditAccepted writes one
	// audit record for each bearer of this issuer that the check accepts. Empty, the default, writes none.
	BearerAudit string
	// VerifyOnly says that the issuer only verifies bearer tokens (decision 0040, `login: false` in the site file): nobody signs in
	// at it, it has no client, and no session of it is a session. Its id is still the idp of the identity header of its tokens.
	VerifyOnly bool
}

// issuerID is the site's id of the issuer identifier, or "" when the rules name no such issuer. It finds a verify-only issuer too:
// the idp of a bearer's identity header names it.
func (r *Rules) issuerID(identifier string) string {
	for _, is := range r.Issuers {
		if is.Identifier == identifier {
			return is.ID
		}
	}
	return ""
}

// loginIssuerID is the site's id of the issuer identifier when the issuer can log people in, or "": a session of a verify-only
// issuer is no session.
func (r *Rules) loginIssuerID(identifier string) string {
	for _, is := range r.Issuers {
		if is.Identifier == identifier && !is.VerifyOnly {
			return is.ID
		}
	}
	return ""
}

// HasLoginIssuers says that the site has an issuer a person can sign in at. The rules with no issuers at all accept a session of
// any issuer (see Issuers), so for them it says true.
func (r Rules) HasLoginIssuers() bool {
	if len(r.Issuers) == 0 {
		return true
	}
	for _, is := range r.Issuers {
		if !is.VerifyOnly {
			return true
		}
	}
	return false
}

// WithDefaults returns a copy of the rules with the defaults filled in.
func (r Rules) WithDefaults() Rules {
	r.Routes = append([]Route(nil), r.Routes...)
	r.Issuers = append([]SiteIssuer(nil), r.Issuers...)
	if r.Idle == 0 {
		r.Idle = DefaultIdle
	}
	if r.Max == 0 {
		r.Max = DefaultMax
	}
	if r.TouchEvery == 0 {
		r.TouchEvery = DefaultTouchEvery
	}
	if r.StoreTimeout == 0 {
		r.StoreTimeout = DefaultStoreTimeout
	}
	if r.ExchangeTimeout == 0 {
		r.ExchangeTimeout = DefaultExchangeTimeout
	}
	if r.ExchangeSkew == 0 {
		r.ExchangeSkew = DefaultExchangeSkew
	}
	if r.IdentityLifetime == 0 {
		r.IdentityLifetime = DefaultIdentityLifetime
	}
	if len(r.ErrorPage) == 0 {
		r.ErrorPage = []byte(defaultErrorPage)
	}
	for i := range r.Issuers {
		if r.Issuers[i].BearerTyp == "" {
			r.Issuers[i].BearerTyp = BearerTypATJWT
		}
	}
	for i := range r.Routes {
		if r.Routes[i].acceptsBearer() && r.Routes[i].Bearer.MaxTTL == 0 {
			r.Routes[i].Bearer.MaxTTL = MaxBearerTTL
		}
		r.Routes[i].DenyRedirect = r.Routes[i].compileDenyRedirect()
		if r.Routes[i].Name == "" {
			r.Routes[i].Name = r.Routes[i].Prefix + r.Routes[i].Exact
		}
	}
	return r
}

// ValidSiteName says whether a site name can be part of a cookie name: 1 to 32 lower-case letters, digits and '-'.
func ValidSiteName(s string) bool {
	if s == "" || len(s) > 32 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// NormalHost is a host as the installation compares it (decision 0039, D2): lower case, and a port 443 dropped. The host of a site
// file names a port only when it is not the default, so the host of a request and the host of a site file are made the same way.
func NormalHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ":443")
}

// Validate refuses rules the check cannot serve.
func (r Rules) Validate() error {
	var errs []error
	if !ValidSiteName(r.Site) {
		errs = append(errs, fmt.Errorf("site %q: 1 to 32 lower-case letters, digits and '-'", r.Site))
	}
	for _, h := range append([]string{r.EmailHeader}, r.OtherEmailHeaders...) {
		if err := CheckEmailHeader(h); err != nil {
			errs = append(errs, fmt.Errorf("email_header: %w", err))
		}
	}
	if r.Host == "" || strings.ContainsAny(r.Host, "/ ") {
		errs = append(errs, errors.New("host: a host name, with a port when it is not 443"))
	}
	if r.Idle <= 0 || r.Max <= 0 || r.Idle > r.Max {
		errs = append(errs, errors.New("session: idle and max must be positive, and idle at most max"))
	}
	if r.StoreTimeout <= 0 {
		errs = append(errs, errors.New("store timeout must be positive"))
	}
	if r.ExchangeTimeout <= 0 || r.ExchangeSkew <= 0 || r.IdentityLifetime <= 0 {
		errs = append(errs, errors.New("the exchange timeout, the exchange skew and the identity header's lifetime must be positive"))
	}
	seenIssuer := map[string]bool{}
	for i, iss := range r.Issuers {
		if iss.ID == "" || iss.Identifier == "" || seenIssuer["id "+iss.ID] || seenIssuer[iss.Identifier] {
			errs = append(errs, fmt.Errorf("issuers[%d]: an id and an issuer identifier, each once", i))
		}
		seenIssuer["id "+iss.ID], seenIssuer[iss.Identifier] = true, true
		if iss.BearerTyp != "" && iss.BearerTyp != BearerTypATJWT && iss.BearerTyp != BearerTypJWT {
			errs = append(errs, fmt.Errorf("issuers[%d].bearer.typ %q: %s (the default) or %s", i, iss.BearerTyp, BearerTypATJWT, BearerTypJWT))
		}
		if iss.BearerAudit != "" && iss.BearerAudit != BearerAuditAccepted {
			errs = append(errs, fmt.Errorf("issuers[%d].bearer.audit %q: %s, or leave it out for none", i, iss.BearerAudit, BearerAuditAccepted))
		}
	}
	if len(r.Routes) == 0 {
		errs = append(errs, errors.New("routes: at least one route"))
	}
	loginRoutes := r.HasLoginIssuers()
	names := map[string]bool{}
	for i, rt := range r.Routes {
		at := fmt.Sprintf("routes[%d]", i)
		switch {
		case (rt.Prefix == "") == (rt.Exact == ""):
			errs = append(errs, fmt.Errorf("%s: exactly one of prefix and exact", at))
		case !strings.HasPrefix(rt.Prefix+rt.Exact, "/"):
			errs = append(errs, fmt.Errorf("%s: a match starts with /", at))
		case strings.HasPrefix(rt.Prefix+rt.Exact, Prefix):
			errs = append(errs, fmt.Errorf("%s: %s is session's own prefix", at, Prefix))
		}
		switch rt.Mode {
		case ModePublic, ModeSession:
			if rt.Audience != "" {
				errs = append(errs, fmt.Errorf("%s: mode %s takes no audience", at, rt.Mode))
			}
		case ModeExchange:
			if rt.Audience == "" {
				errs = append(errs, fmt.Errorf("%s: mode exchange needs the API audience", at))
			}
		case ModeIdentityHeader:
		default:
			errs = append(errs, fmt.Errorf("%s: mode %q: public, session, exchange or identity-header", at, rt.Mode))
		}
		if len(rt.Audience) > maxAudience || strings.ContainsAny(rt.Audience, " \t\r\n") {
			errs = append(errs, fmt.Errorf("%s: an audience of at most %d characters, without white space", at, maxAudience))
		}
		switch rt.Unauthenticated {
		case UnauthenticatedDefault, UnauthenticatedRedirect, Unauthenticated401:
		default:
			errs = append(errs, fmt.Errorf("%s: unauthenticated %q: redirect or 401", at, rt.Unauthenticated))
		}
		if rt.Mode == ModePublic && rt.Unauthenticated != UnauthenticatedDefault {
			errs = append(errs, fmt.Errorf("%s: a public route needs no session, so it has no unauthenticated answer", at))
		}
		errs = append(errs, r.validateCallers(at, rt)...)
		errs = append(errs, rt.validateCSRF(at)...)
		errs = append(errs, rt.validateDenyRedirect(at)...)
		// Nobody could sign in on a site whose issuers are all verify-only, so a route a browser may call needs none of its own:
		// a public route needs no sign-in, and a route for bearer callers never sends a person to one (decision 0040).
		if !loginRoutes && rt.Mode != ModePublic && rt.callers() != CallersBearer {
			errs = append(errs, fmt.Errorf("%s: callers %s, and no issuer of the site can log people in (every one has login: false): "+
				"set callers to bearer, or give the site an issuer with a client", at, rt.callers()))
		}
		if names[rt.Name] {
			errs = append(errs, fmt.Errorf("%s: the name %q is used twice", at, rt.Name))
		}
		names[rt.Name] = true
	}
	return errors.Join(errs...)
}

// maxAudience bounds an audience: a client id or a URL.
const maxAudience = 256

// Delegates says that a route of the table exchanges a bearer (decision 0058).
func (r Rules) Delegates() bool {
	return slices.ContainsFunc(r.Routes, func(rt Route) bool { return rt.acceptsBearer() && rt.Bearer.Delegation })
}

// needs says which of the block's optional dependencies the route table needs.
func (r Rules) needs() (issuer, identity bool) {
	for _, rt := range r.Routes {
		issuer = issuer || rt.Mode == ModeExchange
		identity = identity || rt.Mode == ModeIdentityHeader
	}
	return issuer, identity
}

// match returns the first route that matches the path, or false.
func (r *Rules) match(path string) (Route, bool) {
	for _, rt := range r.Routes {
		if rt.matches(path) {
			return rt, true
		}
	}
	return Route{}, false
}

// validateCSRF checks a route's CSRF mode (decision 0049): header or same-origin, and same-origin only where there is a cookie
// path to protect, which a public route and a route for bearer callers have not.
func (r Route) validateCSRF(at string) []error {
	switch r.CSRF {
	case "", CSRFModeHeader:
		return nil
	case CSRFModeSameOrigin:
		switch {
		case r.Mode == ModePublic:
			return []error{fmt.Errorf("%s: csrf %s on a public route: there is no session to protect", at, r.CSRF)}
		case r.callers() == CallersBearer:
			return []error{fmt.Errorf("%s: csrf %s on a route whose callers is bearer: it has no cookie path", at, r.CSRF)}
		}
		return nil
	}
	return []error{fmt.Errorf("%s: csrf %q: %s (the default) or %s", at, r.CSRF, CSRFModeHeader, CSRFModeSameOrigin)}
}

// validateCallers checks a route's caller mode and its bearer settings (decision 0040).
func (r Rules) validateCallers(at string, rt Route) []error {
	var errs []error
	switch rt.callers() {
	case CallersBrowser:
		if !rt.Bearer.IsZero() {
			errs = append(errs, fmt.Errorf("%s: bearer settings on a route whose callers is browser: set callers to bearer or both, or remove them", at))
		}
		return errs
	case CallersBearer, CallersBoth:
	default:
		return []error{fmt.Errorf("%s: callers %q: browser, bearer or both", at, rt.Callers)}
	}
	switch rt.Mode {
	case ModePublic:
		errs = append(errs, fmt.Errorf("%s: a public route takes no caller mode", at))
	case ModeExchange:
		// The issuer takes a caller's token only in a delegated exchange, so the site has to ask for that (decision 0058).
		if !rt.Bearer.Delegation {
			errs = append(errs, fmt.Errorf("%s: callers %s on a route of mode exchange needs bearer.delegation: true (decision 0058)", at, rt.callers()))
		}
	}
	if rt.Bearer.Delegation {
		if rt.Mode != ModeExchange {
			errs = append(errs, fmt.Errorf("%s: bearer.delegation is for a route of mode exchange", at))
		}
		if !slices.ContainsFunc(r.Issuers, func(is SiteIssuer) bool { return !is.VerifyOnly && rt.Bearer.takesIssuer(is.ID) }) {
			errs = append(errs, fmt.Errorf("%s: bearer.delegation needs an issuer people sign in at: the exchange is made as the site's client of it", at))
		}
	}
	switch {
	case rt.Bearer.Issuers == nil:
	case len(rt.Bearer.Issuers) == 0:
		errs = append(errs, fmt.Errorf("%s: bearer.issuers: an empty list takes nobody: list the issuers' ids, or leave the key out for every issuer", at))
	}
	for i, id := range rt.Bearer.Issuers {
		switch {
		case !slices.ContainsFunc(r.Issuers, func(is SiteIssuer) bool { return is.ID == id }):
			errs = append(errs, fmt.Errorf("%s: bearer.issuers %q: not the id of an issuer of the site", at, id))
		case slices.Contains(rt.Bearer.Issuers[:i], id):
			errs = append(errs, fmt.Errorf("%s: bearer.issuers %q: listed twice", at, id))
		}
	}
	if rt.callers() == CallersBearer && rt.Unauthenticated == UnauthenticatedRedirect {
		errs = append(errs, fmt.Errorf("%s: a route for bearer callers never redirects: unauthenticated redirect is for browsers", at))
	}
	if len(r.Issuers) == 0 {
		errs = append(errs, fmt.Errorf("%s: a route that takes a bearer needs the site's issuers", at))
	}
	switch {
	case rt.Bearer.Audience != "" && len(rt.Bearer.Audiences) > 0:
		errs = append(errs, fmt.Errorf("%s: bearer.audience and bearer.audiences are two forms of one setting: set one of them", at))
	case rt.Bearer.Audience == "" && len(rt.Bearer.Audiences) == 0:
		errs = append(errs, fmt.Errorf("%s: bearer.audience: required when callers is %s", at, rt.callers()))
	case len(rt.Bearer.Audiences) > MaxBearerAudiences:
		errs = append(errs, fmt.Errorf("%s: bearer.audiences: at most %d", at, MaxBearerAudiences))
	}
	seen := map[string]bool{}
	for _, a := range rt.Bearer.accepted() {
		switch {
		case a == "":
			errs = append(errs, fmt.Errorf("%s: bearer audience: not empty", at))
		case len(a) > maxAudience || strings.ContainsAny(a, " \t\r\n"):
			errs = append(errs, fmt.Errorf("%s: bearer audience: at most %d characters, without white space", at, maxAudience))
		case strings.Contains(a, "://") && !strings.HasPrefix(a, "https://"):
			errs = append(errs, fmt.Errorf("%s: bearer audience %q: an exchange client's id, or an https URL", at, a))
		case seen[a]:
			errs = append(errs, fmt.Errorf("%s: bearer audience %q: listed twice", at, a))
		}
		seen[a] = true
	}
	if len(rt.Bearer.Scopes) > MaxBearerScopes {
		errs = append(errs, fmt.Errorf("%s: bearer.scopes: at most %d", at, MaxBearerScopes))
	}
	for _, sc := range rt.Bearer.Scopes {
		if !validScope(sc) {
			errs = append(errs, fmt.Errorf("%s: bearer.scopes %q: a scope of at most %d visible characters, without white space, quote or backslash",
				at, sc, maxScope))
		}
	}
	switch {
	case rt.Bearer.Clients == nil:
	case len(rt.Bearer.Clients) == 0:
		errs = append(errs, fmt.Errorf("%s: bearer.clients: an empty list takes nobody: list the clients, or leave the key out for any client", at))
	case len(rt.Bearer.Clients) > MaxBearerClients:
		errs = append(errs, fmt.Errorf("%s: bearer.clients: at most %d", at, MaxBearerClients))
	}
	listed := map[string]bool{}
	for _, cl := range rt.Bearer.Clients {
		switch {
		case cl == "" || len(cl) > MaxClientID || strings.ContainsAny(cl, " \t\r\n*"):
			errs = append(errs, fmt.Errorf("%s: bearer.clients %q: an exact client id of 1 to %d characters, without white space or '*'", at, cl, MaxClientID))
		case listed[cl]:
			errs = append(errs, fmt.Errorf("%s: bearer.clients %q: listed twice", at, cl))
		}
		listed[cl] = true
	}
	if rt.Bearer.MaxTTL < 0 || rt.Bearer.MaxTTL > MaxBearerTTL {
		errs = append(errs, fmt.Errorf("%s: bearer.max_ttl %s: more than 0 and at most %s", at, rt.Bearer.MaxTTL, MaxBearerTTL))
	}
	return errs
}
