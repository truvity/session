package core

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"
)

// Bearer callers beside browsers (decision 0040): a route may take an access token of the site's issuer in Authorization: Bearer
// from a caller that has no browser. The token is verified here and never forwarded; what the upstream gets is the route mode's,
// the same as for a browser.

// Callers says who may call a route (decision 0040). The empty value is browser.
type Callers string

// The caller modes of a route.
const (
	// CallersBrowser lets a person with a session in. Authorization is ignored and stripped. The default.
	CallersBrowser Callers = "browser"
	// CallersBearer lets a caller with an access token in. The cookie is never read.
	CallersBearer Callers = "bearer"
	// CallersBoth lets either in: the cookie is read only when no bearer is presented, and a presented bearer is judged alone.
	CallersBoth Callers = "both"
)

// The typ of the JWS header that an issuer's access tokens carry (decision 0040): RFC 9068, or JWT for an issuer that does not use it
// (sluis v1).
const (
	BearerTypATJWT = "at+jwt"
	BearerTypJWT   = "JWT"
)

// BearerAuditAccepted is the one value of an issuer's `bearer.audit` (decision 0040): the check writes an audit record for each
// accepted bearer of that issuer. Without the setting an accepted bearer is the metric allow/bearer and nothing more.
const BearerAuditAccepted = "accepted"

const (
	// MaxBearerTTL is the cap on a route's bearer.max_ttl, and its default: the longest a token may live, exp - iat.
	MaxBearerTTL = 15 * time.Minute
	// MaxBearerSize bounds a bearer token: a longer one is refused before any parsing.
	MaxBearerSize = 8 << 10
	// BearerSkew is the clock skew that exp, iat and nbf are allowed.
	BearerSkew = 30 * time.Second
	// PathProtectedResource is the well-known path of the protected resource metadata (RFC 9728) of the site's origin, where an MCP
	// client looks for the issuer.
	PathProtectedResource = "/.well-known/oauth-protected-resource"
)

// BearerRoute is a route's bearer settings: what a token must name, and how long it may live.
type BearerRoute struct {
	// Audience is what the token's aud must contain, exactly: a declared exchange client of the issuer, or the exact https
	// resource URL. Never a sign-in client of the site.
	Audience string
	// Audiences is the list form (decision 0041, the small settings): the token's aud must contain one of them, exactly, each as
	// Audience is. Exactly one of Audience and Audiences is set, and the list has at most MaxBearerAudiences entries.
	Audiences []string
	// MaxTTL is the cap on exp - iat. Zero is MaxBearerTTL; more than MaxBearerTTL is refused.
	MaxTTL time.Duration
}

// MaxBearerAudiences bounds the list form of a route's bearer audience: the most Envoy Gateway's jwt provider takes.
const MaxBearerAudiences = 8

// IsZero says that no bearer setting is made.
func (b BearerRoute) IsZero() bool { return b.Audience == "" && len(b.Audiences) == 0 && b.MaxTTL == 0 }

// accepted is every audience the route takes: Audience, or the list.
func (b BearerRoute) accepted() []string {
	if b.Audience != "" {
		return []string{b.Audience}
	}
	return b.Audiences
}

func (r Route) callers() Callers {
	if r.Callers == "" {
		return CallersBrowser
	}
	return r.Callers
}

// acceptsBearer says that the route reads Authorization as a credential.
func (r Route) acceptsBearer() bool { return r.callers() != CallersBrowser }

// HasBearerRoutes says that a route of the table accepts a bearer.
func (r Rules) HasBearerRoutes() bool {
	for _, rt := range r.Routes {
		if rt.acceptsBearer() {
			return true
		}
	}
	return false
}

// auditsAccepted says that the issuer's entry asks for a record of each accepted bearer (`bearer.audit: accepted`).
func (r *Rules) auditsAccepted(identifier string) bool {
	for _, is := range r.Issuers {
		if is.Identifier == identifier {
			return is.BearerAudit == BearerAuditAccepted
		}
	}
	return false
}

// typOf is the typ of the issuer's access tokens, by issuer identifier: at+jwt unless the issuer's entry says JWT.
func (r *Rules) typOf(identifier string) (string, bool) {
	for _, is := range r.Issuers {
		if is.Identifier == identifier {
			if is.BearerTyp == "" {
				return BearerTypATJWT, true
			}
			return is.BearerTyp, true
		}
	}
	return "", false
}

// ErrBearerUnavailable is a verifier's answer when it cannot tell: the issuer's keys could not be fetched. The check answers it with 503,
// never an allow and never a 401.
var ErrBearerUnavailable = errors.New("session: the issuer's keys are unavailable")

// BearerVerifier checks the signature of a token against the keys of one issuer (decision 0040). internal/signin is the
// implementation, over the issuer's discovered key set.
type BearerVerifier interface {
	// Verify returns the payload of the compact JWS raw when a key of the issuer signed it with an asymmetric algorithm. It checks
	// nothing else: the claims are the check's. A token that does not verify is any error; ErrBearerUnavailable is the one that
	// says the issuer's keys could not be had.
	Verify(ctx context.Context, raw string) ([]byte, error)
}

// SetBearer gives the check the verifier of each issuer, by issuer identifier. internal/signin makes them from the discovery it reads
// at start, which is after the block is made, so the verifiers arrive here. A route that accepts a bearer answers 503 until they do.
func (c *Core) SetBearer(v map[string]BearerVerifier) { c.bearer.Store(&v) }

// The reasons of a refused bearer: closed words, in the audit record and in the metric, and never in the answer.
const (
	bearerExpired   = "expired"
	bearerAudience  = "audience"
	bearerTyp       = "typ"
	bearerTooLong   = "too_long"
	bearerSignature = "signature"
	bearerIssuer    = "issuer"
	bearerMalformed = "malformed"
	bearerIDToken   = "id_token" // a nonce or an at_hash: an ID token, never an access token
	bearerTTL       = "ttl"      // exp - iat over the route's cap
	bearerNotYet    = "not_yet"  // iat or nbf in the future
	bearerClaims    = "claims"   // sub, exp or iat missing or not what they must be
	bearerMaxClaim  = 128        // the longest client or jti the audit record carries
)

// bearerToken is a token as far as the check has judged it. The subject, client and jti are set only after the signature verified:
// until then nothing the token says is trusted, and the audit record names none of it.
type bearerToken struct {
	hash     string // of the raw token, to key the identity header's reuse; never stored and never logged
	issuer   string // the issuer identifier, once the token's iss is one of the site's
	subject  string
	claims   Claims
	client   string
	jti      string
	issuedAt time.Time
	expires  time.Time
}

// bearerFrom reads the Authorization header. presented is whether it carries a bearer credential: the scheme Bearer in any case and a
// token. Another scheme counts as not presented. malformed says that the header cannot be read as one credential (more than one
// Authorization header, or a token with white space in it), which is a refusal when the scheme is Bearer.
func bearerFrom(h http.Header) (token string, presented, malformed bool) {
	vs := h.Values("Authorization")
	if len(vs) == 0 {
		return "", false, false
	}
	for _, v := range vs {
		scheme, rest, _ := strings.Cut(strings.TrimSpace(v), " ")
		if !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(rest) == "" {
			continue
		}
		if len(vs) > 1 {
			return "", true, true
		}
		token = strings.TrimSpace(rest)
		if strings.ContainsAny(token, " \t\r\n") {
			return "", true, true
		}
		return token, true, false
	}
	return "", false, false
}

func b64(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return b, err == nil
}

// verifyBearer judges a token for a route. It returns what it learned and, when the token is refused, the reason word; err is
// ErrBearerUnavailable (or another failure of the check itself), never a verdict on the token.
func (c *Core) verifyBearer(ctx context.Context, route Route, raw string) (t *bearerToken, reason string, err error) {
	t = &bearerToken{}
	if len(raw) > MaxBearerSize {
		return t, bearerTooLong, nil
	}
	// The cheap checks, before any key is fetched: the shape, the issuer the token names and the typ of its header. What an
	// unverified token says is used only to pick the issuer whose keys then judge it.
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return t, bearerMalformed, nil
	}
	hb, ok1 := b64(parts[0])
	pb, ok2 := b64(parts[1])
	if !ok1 || !ok2 {
		return t, bearerMalformed, nil
	}
	var head struct {
		Typ string `json:"typ"`
	}
	var peek struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(hb, &head) != nil || json.Unmarshal(pb, &peek) != nil {
		return t, bearerMalformed, nil
	}
	typ, known := c.rules.typOf(peek.Iss)
	if !known {
		return t, bearerIssuer, nil
	}
	t.issuer = peek.Iss
	if head.Typ != typ {
		return t, bearerTyp, nil
	}
	verifiers := c.bearer.Load()
	if verifiers == nil || (*verifiers)[peek.Iss] == nil {
		return t, "", ErrBearerUnavailable
	}
	payload, err := (*verifiers)[peek.Iss].Verify(ctx, raw)
	if errors.Is(err, ErrBearerUnavailable) {
		return t, "", err
	}
	if err != nil {
		return t, bearerSignature, nil
	}
	// The signature verified: from here the claims are the issuer's own.
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return t, bearerMalformed, nil
	}
	var iss string
	if json.Unmarshal(m["iss"], &iss) != nil || iss != peek.Iss {
		return t, bearerIssuer, nil
	}
	if _, ok := m["nonce"]; ok {
		return t, bearerIDToken, nil
	}
	if _, ok := m["at_hash"]; ok {
		return t, bearerIDToken, nil
	}
	var sub string
	if json.Unmarshal(m["sub"], &sub) != nil || sub == "" {
		return t, bearerClaims, nil
	}
	t.subject = sub
	t.client = firstString(m, bearerMaxClaim, "client_id", "azp")
	t.jti = firstString(m, bearerMaxClaim, "jti")
	if !audienceHasAny(m["aud"], route.Bearer.accepted()) {
		return t, bearerAudience, nil
	}
	exp, okE := numericDate(m["exp"])
	iat, okI := numericDate(m["iat"])
	if !okE || !okI {
		return t, bearerClaims, nil
	}
	now := c.now()
	if now.After(exp.Add(BearerSkew)) {
		return t, bearerExpired, nil
	}
	if iat.After(now.Add(BearerSkew)) {
		return t, bearerNotYet, nil
	}
	if raw, ok := m["nbf"]; ok {
		nbf, ok := numericDate(raw)
		if !ok {
			return t, bearerClaims, nil
		}
		if nbf.After(now.Add(BearerSkew)) {
			return t, bearerNotYet, nil
		}
	}
	ttl := route.Bearer.MaxTTL
	if ttl <= 0 {
		ttl = MaxBearerTTL
	}
	if !exp.After(iat) {
		return t, bearerClaims, nil
	}
	if exp.Sub(iat) > ttl {
		return t, bearerTTL, nil
	}
	t.issuedAt, t.expires = iat, exp
	var cl Claims
	_ = json.Unmarshal(m["name"], &cl.Name)
	_ = json.Unmarshal(m["email"], &cl.Email)
	// groups from the token's groups claim; one that is not a list of strings is no groups, never a guess.
	if err := json.Unmarshal(m["groups"], &cl.Groups); err != nil {
		cl.Groups = nil
	}
	t.claims = cl
	d := sha256.Sum256([]byte(raw))
	t.hash = hex.EncodeToString(d[:])
	return t, "", nil
}

// firstString is the first of the named claims that is a non-empty string of at most max bytes; "" when none is.
func firstString(m map[string]json.RawMessage, limit int, names ...string) string {
	for _, n := range names {
		var s string
		if json.Unmarshal(m[n], &s) == nil && s != "" && len(s) <= limit {
			return s
		}
	}
	return ""
}

// audienceHasAny says whether the aud claim contains one of want, exactly.
func audienceHasAny(raw json.RawMessage, want []string) bool {
	for _, w := range want {
		if audienceHas(raw, w) {
			return true
		}
	}
	return false
}

// audienceHas says whether the aud claim, a string or a list of strings, contains want exactly.
func audienceHas(raw json.RawMessage, want string) bool {
	if want == "" || len(raw) == 0 {
		return false
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

// numericDate reads a NumericDate (RFC 7519): a JSON number of seconds, whole or fractional. Absent or not a number is not ok.
func numericDate(raw json.RawMessage) (time.Time, bool) {
	var f float64
	if len(raw) == 0 || json.Unmarshal(raw, &f) != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1<<40 {
		return time.Time{}, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), true
}

// PRMURL is the absolute address of the site's protected resource metadata, the resource_metadata of a bearer challenge.
func (c *Core) PRMURL() string { return c.Origin() + PathProtectedResource }

// ProtectedResource is the protected resource metadata document of the site (RFC 9728, decision 0040): the resource is the site's
// origin, the authorization servers are the identifiers of the site's issuers, and the token goes in the header. An MCP client that
// gets a bearer route's 401 reads it from the challenge's resource_metadata to find the issuer and sign in there. ok is false for a
// site with no route that takes a bearer: it serves no document.
func (c *Core) ProtectedResource() (doc []byte, ok bool) {
	if !c.rules.HasBearerRoutes() {
		return nil, false
	}
	servers := make([]string, 0, len(c.rules.Issuers))
	for _, is := range c.rules.Issuers {
		servers = append(servers, is.Identifier)
	}
	doc, err := json.Marshal(struct {
		Resource               string   `json:"resource"`
		AuthorizationServers   []string `json:"authorization_servers"`
		BearerMethodsSupported []string `json:"bearer_methods_supported"`
	}{c.Origin(), servers, []string{"header"}})
	if err != nil {
		return nil, false
	}
	return doc, true
}

// challenge is the WWW-Authenticate value of a bearer route's 401: the metadata address, and error="invalid_token" when a token
// was presented (RFC 6750). It says no more about why a token failed.
func (c *Core) challenge(presented bool) string {
	v := `Bearer resource_metadata="` + c.PRMURL() + `"`
	if presented {
		v += `, error="invalid_token"`
	}
	return v
}

// bearerRefused is the 401 of a presented bearer that failed. It is a 401 whatever the route's other caller modes: never a redirect,
// and never a fall back to the cookie.
func (c *Core) bearerRefused() Decision {
	d := c.deny(http.StatusUnauthorized, "invalid_token", map[string]string{"error": "invalid_token"})
	d.Headers = map[string][]string{"www-authenticate": {c.challenge(true)}}
	return d
}

// bearerCheck is the whole decision for a request that presents a bearer on a route that accepts one. The cookie is not read, and
// there is no CSRF check: a bearer is no ambient credential.
func (c *Core) bearerCheck(ctx context.Context, r Request, route Route, path, raw string, malformed bool,
	allow func(*Session, map[string]string) Decision) Decision {
	var (
		t      = &bearerToken{}
		reason string
		err    error
	)
	if malformed {
		reason = bearerMalformed
	} else {
		t, reason, err = c.verifyBearer(ctx, route, raw)
	}
	if err != nil {
		return unavailable("bearer")
	}
	if reason != "" {
		c.Emit(ctx, Event{Kind: EventBearer, Subject: t.subject, Issuer: t.issuer, Route: route.Name, Client: t.client, JTI: t.jti, Reason: reason})
		return c.bearerRefused()
	}
	s := &Session{Record: Record{Subject: t.subject, Issuer: t.issuer, Claims: t.claims}}
	if c.policy != nil {
		res, err := c.policy.Decide(ctx, PolicyInput{Site: c.rules.Site, Route: route, Method: r.Method, Path: path,
			Subject: s.Subject, Issuer: s.Issuer, Claims: s.Claims})
		if err != nil {
			return unavailable("policy")
		}
		if !res.Allow {
			reason := "forbidden"
			if res.Misfit {
				reason = "misfit"
			}
			c.Emit(ctx, Event{Kind: EventDenied, Subject: s.Subject, Issuer: s.Issuer, Route: route.Name, Reason: reason, PolicyDigest: res.Digest})
			return c.deny(http.StatusForbidden, "forbidden", map[string]string{"error": "forbidden"})
		}
	}
	set := map[string]string{}
	if route.Mode == ModeIdentityHeader {
		h, err := c.identityForBearer(ctx, t, s, route)
		if err != nil {
			return unavailable("identity")
		}
		set[IdentityHeader] = h
	}
	c.setEmail(set, s.Claims.Email)
	d := allow(s, set)
	// The metric allow/bearer counts the accepted bearers. An accepted bearer is no audit record at session: the issuer audits the
	// token where it mints it (decision 0040, the decision of 2026-12-08). Only an issuer whose entry says `bearer.audit: accepted`
	// has a record of each accepted bearer, for an issuer whose mints the installation's audit does not hold. The record has the
	// members of a refusal's, with status success, and never the token; a record that cannot be written does not change the answer.
	if c.rules.auditsAccepted(t.issuer) {
		c.Emit(ctx, Event{Kind: EventBearer, Subject: t.subject, Issuer: t.issuer, Route: route.Name, Client: t.client, JTI: t.jti})
	}
	d.Reason = "bearer"
	return d
}

// identityForBearer is the signed identity header for a verified bearer: the claims come from the token, not from a session, and
// the header is the same as a browser's. The header is reused for half its life, keyed by the token's hash and the audience, in
// this process only; the token itself is checked on every request.
func (c *Core) identityForBearer(ctx context.Context, t *bearerToken, s *Session, route Route) (string, error) {
	now := c.now()
	key := "bearer\x00" + t.hash + "\x00" + route.Audience
	if h, ok := c.identity.get(key, now); ok {
		return h, nil
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	h, err := c.identity.signer.Sign(ctx, c.IdentityClaims(s, route, now))
	if err != nil {
		return "", err
	}
	c.identity.put(key, h, now.Add(c.rules.IdentityLifetime/2), now)
	return h, nil
}
