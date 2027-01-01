// Package exchange is the exchange client (design section 7, decisions 0005 and 0016): the client of the issuer's token
// endpoint that the check uses for the route mode exchange. It makes the token exchange of RFC 8693 and the refresh of the
// sign-in token, both with the client's private_key_jwt assertion, and implements core.Issuer.
//
// The exchange request is the one the sluis v2 exchange actor serves (actors/exchange, checkRequest): grant_type token-exchange,
// the session's access token as subject_token of type access_token, requested_token_type access_token, and audience. No
// scope, no resource and, for a session, no actor token: sluis refuses each of them. A caller's bearer is exchanged with an
// actor token beside it (decision 0058).
//
// It never logs a token, and never passes the issuer's error description on: a refusal is its OAuth error code only.
package exchange

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/truvity/session/core"
)

// The registered names of RFC 8693.
//
//nolint:gosec // G101: names of the RFC, not credentials
const (
	GrantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
)

// Asserter makes the client's private_key_jwt assertion (internal/signin.Signer).
type Asserter interface {
	ClientAssertion(ctx context.Context, clientID, audience string, now time.Time) (string, error)
}

// Options configure the client.
type Options struct {
	// Issuer is the issuer's identifier: the audience of the client assertion (FAPI 2.0, decision 0015), and where the token
	// endpoint is discovered when TokenURL is empty.
	Issuer   string
	ClientID string
	Asserter Asserter
	// TokenURL is the issuer's token endpoint; empty reads it from the issuer's discovery document.
	TokenURL string
	// HTTP is the client for the token endpoint; nil is a client with a 10 s timeout. The check bounds every call with its
	// own exchange timeout as well.
	HTTP *http.Client
	// Verifier checks the ID token of a refresh (decision 0055). Nil makes the issuer's own from the discovery document; with
	// TokenURL given the discovery is not read, there is no verifier, and no refreshed ID token is taken.
	Verifier *oidc.IDTokenVerifier
	// ActorToken returns the workload's own token, the actor_token of a delegated exchange (decision 0058), read at every
	// call. Nil makes Delegate fail.
	ActorToken func() (string, error)
}

// Client is the exchange client of one site.
type Client struct {
	o Options
}

// verifyTimeout bounds the check of a refreshed ID token, which may have to fetch the issuer's keys: the check that runs the
// refresh still has to write the new tokens. A fetch that takes longer goes on and serves the next refresh.
const verifyTimeout = time.Second

// New returns the client, reading the issuer's discovery document when no token endpoint is given.
func New(ctx context.Context, o Options) (*Client, error) {
	if o.Issuer == "" || o.ClientID == "" || o.Asserter == nil {
		return nil, errors.New("exchange: the issuer, the client id and the asserter are required")
	}
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	if o.TokenURL == "" {
		p, err := oidc.NewProvider(oidc.ClientContext(ctx, o.HTTP), o.Issuer)
		if err != nil {
			return nil, fmt.Errorf("exchange: discovery of the issuer: %w", err)
		}
		o.TokenURL = p.Endpoint().TokenURL
		if o.Verifier == nil {
			// The key set is fetched with a context of its own, not of this start.
			o.Verifier = p.VerifierContext(oidc.ClientContext(context.Background(), o.HTTP), &oidc.Config{ClientID: o.ClientID})
		}
	}
	if o.TokenURL == "" {
		return nil, errors.New("exchange: the issuer has no token endpoint")
	}
	return &Client{o: o}, nil
}

// answer is a token endpoint's answer, success or error (RFC 6749 sections 5.1 and 5.2, RFC 8693 section 2.2).
type answer struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	RefreshToken    string `json:"refresh_token"`
	IDToken         string `json:"id_token"`
	Error           string `json:"error"`
}

// reply is how a request that was sent ended.
type reply struct {
	status     int    // 0 when no answer came
	retryAfter string // the Retry-After header of the answer
	cut        bool   // no answer, or one whose body did not arrive whole
}

// temporary says whether the failure is one that passes (decision 0083): 429, a 5xx, no answer or a timeout.
func (r *reply) temporary() bool {
	return r != nil && (r.cut || r.status == http.StatusTooManyRequests || r.status >= http.StatusInternalServerError)
}

// post sends a form with the client's assertion. An OAuth error answer (a 4xx with an error code) is a *core.RefusedError,
// except a 429, which is never one (decision 0083); anything else that is not a 200 with JSON is an outage. The reply is nil
// when nothing was sent.
func (c *Client) post(ctx context.Context, form url.Values) (*answer, *reply, error) {
	a, err := c.o.Asserter.ClientAssertion(ctx, c.o.ClientID, c.o.Issuer, time.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("exchange: the client assertion: %w", err)
	}
	// An assertion that was ready only as the time of the call ended: nothing is sent, and that is not the issuer's failure.
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("exchange: no time is left for the call after the client assertion: %w", err)
	}
	form.Set("client_id", c.o.ClientID)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", a)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.o.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := c.o.HTTP.Do(req)
	if err != nil {
		return nil, &reply{cut: true}, err
	}
	defer func() { _ = res.Body.Close() }()
	sent := &reply{status: res.StatusCode, retryAfter: res.Header.Get("Retry-After")}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		sent.cut = true
		return nil, sent, err
	}
	var out answer
	jsonErr := json.Unmarshal(body, &out)
	switch {
	case res.StatusCode >= 400 && res.StatusCode < 500 && res.StatusCode != http.StatusTooManyRequests && jsonErr == nil &&
		validCode(out.Error):
		return nil, sent, &core.RefusedError{Code: out.Error}
	case res.StatusCode != http.StatusOK:
		return nil, sent, fmt.Errorf("exchange: the token endpoint answered status %d", res.StatusCode)
	case jsonErr != nil:
		return nil, sent, errors.New("exchange: the token endpoint answered something that is not JSON")
	case out.AccessToken == "":
		return nil, sent, errors.New("exchange: the token endpoint answered without an access token")
	case !strings.EqualFold(out.TokenType, "Bearer"):
		return nil, sent, fmt.Errorf("exchange: a token of type %q, not Bearer", out.TokenType)
	}
	return &out, sent, nil
}

// maxRetryAfter stands for a Retry-After above it; the core holds the pause far below (decision 0083).
const maxRetryAfter = 24 * time.Hour

// retryAfter reads a Retry-After header (RFC 9110 section 10.2.3): seconds, or an HTTP date, counted from now and not below
// zero. It says false for a header that is absent or neither.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if strings.Trim(v, "0123456789") == "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > int64(maxRetryAfter/time.Second) {
			return maxRetryAfter, true
		}
		return time.Duration(n) * time.Second, true
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0, false
	}
	return min(max(t.Sub(now), 0), maxRetryAfter), true
}

// validCode accepts an OAuth error code: 1 to 64 characters of the RFC 6749 set without the quote and the backslash (the
// code goes into an audit event).
func validCode(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			return false
		}
	}
	return true
}

// Exchange makes the token exchange of RFC 8693 for one audience.
func (c *Client) Exchange(ctx context.Context, subjectToken, audience string) (core.Token, error) {
	return c.exchange(ctx, url.Values{
		"grant_type":           {GrantTokenExchange},
		"subject_token":        {subjectToken},
		"subject_token_type":   {TokenTypeAccess},
		"requested_token_type": {TokenTypeAccess},
		"audience":             {audience},
	})
}

func (c *Client) exchange(ctx context.Context, form url.Values) (core.Token, error) {
	out, _, err := c.post(ctx, form)
	if err != nil {
		return core.Token{}, err
	}
	if out.IssuedTokenType != "" && out.IssuedTokenType != TokenTypeAccess {
		return core.Token{}, fmt.Errorf("exchange: an issued token of type %q, not an access token", out.IssuedTokenType)
	}
	return core.Token{AccessToken: out.AccessToken, ExpiresIn: seconds(out.ExpiresIn)}, nil
}

// TokenTypeJWT is the actor_token_type of a workload's own token, such as a ServiceAccount's.
//
//nolint:gosec // G101: a name of the RFC, not a credential
const TokenTypeJWT = "urn:ietf:params:oauth:token-type:jwt"

// Delegate makes the delegated exchange of RFC 8693 section 1.1: the caller's access token is the subject token, and the
// workload's own token is the actor token. It implements core.Delegator.
func (c *Client) Delegate(ctx context.Context, subjectToken, audience string) (core.Token, error) {
	if c.o.ActorToken == nil {
		return core.Token{}, errors.New("exchange: no actor token is configured")
	}
	actor, err := c.o.ActorToken()
	if err != nil {
		return core.Token{}, fmt.Errorf("exchange: the actor token: %w", err)
	}
	return c.exchange(ctx, url.Values{
		"grant_type":           {GrantTokenExchange},
		"subject_token":        {subjectToken},
		"subject_token_type":   {TokenTypeAccess},
		"actor_token":          {actor},
		"actor_token_type":     {TokenTypeJWT},
		"requested_token_type": {TokenTypeAccess},
		"audience":             {audience},
	})
}

// Refresh trades the refresh token for new sign-in tokens (RFC 6749 section 6). A failure that passes (429, a 5xx, no
// answer) is a *core.TemporaryError (decision 0083).
func (c *Client) Refresh(ctx context.Context, refreshToken string) (core.Refreshed, error) {
	out, sent, err := c.post(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
	if err != nil && sent.temporary() {
		temp := &core.TemporaryError{Err: err}
		temp.RetryAfter, temp.HasRetryAfter = retryAfter(sent.retryAfter, time.Now())
		return core.Refreshed{}, temp
	}
	if err != nil {
		return core.Refreshed{}, err
	}
	return core.Refreshed{Token: core.Token{AccessToken: out.AccessToken, ExpiresIn: seconds(out.ExpiresIn)},
		RefreshToken: out.RefreshToken, IDToken: out.IDToken, IDTokenVerified: c.verified(ctx, out.IDToken)}, nil
}

// verified says whether the ID token passes the issuer's verifier: signature, iss, aud for the client and exp. A failure is
// not an error of the refresh: the core keeps the old ID token (decision 0055).
func (c *Client) verified(ctx context.Context, idToken string) bool {
	if idToken == "" || c.o.Verifier == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	_, err := c.o.Verifier.Verify(ctx, idToken)
	return err == nil
}

func seconds(n int64) time.Duration {
	if n <= 0 || n > int64(24*time.Hour/time.Second) {
		return 0
	}
	return time.Duration(n) * time.Second
}
