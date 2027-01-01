package core

import (
	"context"
	"time"
)

// Sealer is the part of atoom's seal block that the core uses: Seal, Open and Mac by purpose (decision 0006).
// internal/sealer is the implementation, over the block's client.
//
// aad is the address the value is bound to: a value sealed under one address does not open under another.
type Sealer interface {
	Seal(ctx context.Context, purpose string, aad, plaintext []byte) ([]byte, error)
	Open(ctx context.Context, purpose string, aad, sealed []byte) ([]byte, error)
	Mac(ctx context.Context, purpose string, data []byte) ([]byte, error)
}

// The purposes of the core: internal/sealer declares them to the seal block. Keys are per purpose and installation, never per person.
const (
	PurposeSessionRecord = "session-record" // Seal and Open of a session record
	PurposeSignInRecord  = "signin-record"  // Seal and Open of a sign-in transaction
	PurposeSessionKey    = "session-key"    // Mac of a cookie id into the store key of its session
	PurposeLookupKey     = "lookup-key"     // Mac of a sid, a subject, a state, a claimed name or an audience into a store key
	PurposeExchanged     = "exchanged"      // Seal and Open of a cached token for one API audience
)

// Issuer is the client of the issuer's token endpoint that the check needs for the route mode exchange (decision 0005): the
// token exchange of RFC 8693, and the refresh of the sign-in token. internal/exchange is the implementation. An answer of the
// issuer that refuses the request is a *RefusedError; any other error is an outage, and the check answers it with 503. A
// refresh that fails for a while only is a *TemporaryError, which lets a sign-in token that has not ended be used (decision
// 0083).
type Issuer interface {
	// Exchange trades the session's access token for a token of the audience.
	Exchange(ctx context.Context, subjectToken, audience string) (Token, error)
	// Refresh trades the refresh token for new sign-in tokens.
	Refresh(ctx context.Context, refreshToken string) (Refreshed, error)
}

// Token is an access token and how long it lives from the moment it was issued (0 when the issuer did not say).
type Token struct {
	AccessToken string
	ExpiresIn   time.Duration
}

// Refreshed is the answer to a refresh. An empty RefreshToken or IDToken means the issuer kept the old one.
type Refreshed struct {
	Token
	RefreshToken string
	IDToken      string
	// IDTokenVerified says that the client checked IDToken with the issuer's verifier: signature, iss, aud for the client and
	// exp. An ID token that it does not vouch for is never stored (decision 0055).
	IDTokenVerified bool
}

// RefusedError is an issuer's refusal: an OAuth error answer of its token endpoint (RFC 6749 section 5.2, RFC 8693 section
// 2.2.2). Code is the OAuth error code, never the issuer's description.
type RefusedError struct {
	Code string
}

func (e *RefusedError) Error() string { return "the issuer refused: " + e.Code }

// TemporaryError is a refresh that failed for a while only (decision 0083): the token endpoint answered 429 or a 5xx, or did
// not answer. Only an Issuer's Refresh returns it. A failure before the request was sent, such as one of the client's
// assertion, is not one.
type TemporaryError struct {
	// RetryAfter is what the Retry-After header of the answer asked for, counted from now; HasRetryAfter says whether the
	// answer had a usable one.
	RetryAfter    time.Duration
	HasRetryAfter bool
	// Err says what failed. It never holds a token or the body of an answer.
	Err error
}

func (e *TemporaryError) Error() string {
	if e.Err == nil {
		return "the issuer failed for a while"
	}
	return "the issuer failed for a while: " + e.Err.Error()
}

// Unwrap gives the cause.
func (e *TemporaryError) Unwrap() error { return e.Err }

// Signer signs the claims of a signed identity header as a compact JWS, with a key of the key port (decision 0005). The key
// is the service's own, published at /_session/jwks. internal/signin.Signer is the implementation.
type Signer interface {
	Sign(ctx context.Context, claims map[string]any) (string, error)
}

// Policy decides whether a person may reach a route (decision 0007). It runs in-process on every check of a route that needs
// a session, with no I/O. A nil Policy means the route table decides alone.
type Policy interface {
	Decide(ctx context.Context, in PolicyInput) (PolicyResult, error)
}

// PolicyInput is everything a decision may read: the session record the check already read and the route. No extra read.
type PolicyInput struct {
	Site    string
	Route   Route
	Method  string
	Path    string // the path without the query
	Subject string
	Issuer  string
	Claims  Claims
}

// PolicyResult is a decision and the digest of the policy set that made it, for the audit event. Misfit says that the request
// did not fit the schema of the set: a denial, audited with the reason misfit.
type PolicyResult struct {
	Allow  bool
	Misfit bool
	Digest string
}

// Event is a security-audit event (decision 0008). Never a usage record: allowed requests are counted as metrics, not events.
// An event carries no header value, cookie, token or body.
type Event struct {
	Time         time.Time
	Kind         EventKind
	Site         string
	Subject      string // empty when no session is known
	Issuer       string
	Route        string
	Audience     string // the API audience of a token exchange
	Reason       string // a short machine word
	Client       string // the client of a bearer: the token's client_id or azp, a name the issuer made
	JTI          string // the name of a bearer token, when it has one; never the token
	PolicyDigest string // the digest of the policy set that decided, on a policy denial
}

// EventKind names a security-audit event.
type EventKind string

// The event kinds of the core and of the sign-in handler.
const (
	EventSignIn            EventKind = "sign-in"
	EventSignInFailed      EventKind = "sign-in-failed"
	EventLogout            EventKind = "logout"
	EventBackChannelLogout EventKind = "back-channel-logout"
	EventDenied            EventKind = "denied"
	EventExchange          EventKind = "token-exchange" // Reason empty when a token was issued, else why not
	EventRefreshFailed     EventKind = "refresh-failed" // the refresh failed, wholly or for the ID token; Reason says which
	EventBearer            EventKind = "bearer"         // a bearer token (decision 0040); Reason is why it was refused, empty when accepted
)

// Auditor takes security-audit events. A check never waits on it for a decision: the core emits and goes on, and counts an
// event the Auditor refused. internal/audit is the emitter of truvity/audit over atoom's transport port (decision 0023).
type Auditor interface {
	Emit(ctx context.Context, e Event) error
}

type discardAuditor struct{}

func (discardAuditor) Emit(context.Context, Event) error { return nil }
