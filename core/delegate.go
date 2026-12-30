package core

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"
)

// A bearer on a route of mode exchange (decision 0058): the caller's token is the subject token of a delegated exchange (RFC 8693
// section 1.1), with session's own actor token beside it, and the upstream gets the exchanged token.

// Delegator is an Issuer that can make a delegated exchange: the subject token is a caller's access token, and the actor token is
// the workload's own, which the implementation holds. internal/exchange is the implementation. A refusal is a *RefusedError; any
// other error is an outage.
type Delegator interface {
	Delegate(ctx context.Context, subjectToken, audience string) (Token, error)
}

// The bounds of the cache of exchanged tokens, and how much later than the caller's token an exchanged one may end before it is
// taken for a fault: expires_in counts from the issuer's answer, whole seconds.
const (
	maxDelegated       = 10000
	delegationLifeSlop = 30 * time.Second
)

// delegations is the cache of exchanged tokens of bearers, in this process only: it is apart from the sessions' cache, and keyed by
// an HMAC with a key of this process over the issuer, the audience and the caller's token, so it holds no caller's token. It makes
// one exchange for one key at a time.
type delegations struct {
	key      []byte
	mu       sync.Mutex
	tokens   map[string]exchanged
	inFlight map[string]*delegation
}

type delegation struct {
	done  chan struct{}
	token string
	err   error
}

func newDelegations() (*delegations, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("session core: the key of the delegation cache: %w", err)
	}
	return &delegations{key: key, tokens: map[string]exchanged{}, inFlight: map[string]*delegation{}}, nil
}

func (d *delegations) entry(issuer, audience, token string) string {
	m := hmac.New(sha256.New, d.key)
	for _, s := range []string{issuer, audience, token} {
		_, _ = m.Write([]byte(s))
		_, _ = m.Write([]byte{0})
	}
	return string(m.Sum(nil))
}

// put keeps a token until ends. A full cache drops what has ended, and keeps nothing more when that is not enough: the next request
// exchanges again. The caller holds d.mu.
func (d *delegations) put(key, token string, ends, now time.Time) {
	if len(d.tokens) >= maxDelegated {
		for k, t := range d.tokens {
			if t.Ends <= now.UnixMilli() {
				delete(d.tokens, k)
			}
		}
		if len(d.tokens) >= maxDelegated {
			return
		}
	}
	d.tokens[key] = exchanged{Token: token, Ends: ends.UnixMilli()}
}

// delegatedToken returns the token the upstream gets for a verified bearer: from the cache, or by a delegated exchange at the
// bearer's own issuer. It returns errExchangeRefused, or another error for an outage.
func (c *Core) delegatedToken(ctx context.Context, t *bearerToken, raw string, route Route) (string, error) {
	// An issuer nobody signs in at has no client here, so nothing can be asked of it: a refusal.
	iss, ok := c.issuers[t.issuer].(Delegator)
	if !ok {
		c.Emit(ctx, Event{Kind: EventExchange, Subject: t.subject, Issuer: t.issuer, Audience: route.Audience, Reason: "no_client"})
		return "", errExchangeRefused
	}
	d := c.delegated
	key := d.entry(t.issuer, route.Audience, raw)
	d.mu.Lock()
	if e, ok := d.tokens[key]; ok && c.now().UnixMilli() < e.Ends {
		d.mu.Unlock()
		return e.Token, nil
	}
	call, running := d.inFlight[key]
	if !running {
		call = &delegation{done: make(chan struct{})}
		d.inFlight[key] = call
	}
	d.mu.Unlock()
	if running {
		select {
		case <-call.done:
			return call.token, call.err
		case <-ctx.Done():
			return "", fmt.Errorf("session: waiting for the exchange of another check: %w", ctx.Err())
		}
	}
	// The others wait for this call, so it does not end when this caller goes away.
	xctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.rules.ExchangeTimeout)
	defer cancel()
	token, ends, err := c.delegate(xctx, iss, t, raw, route)
	d.mu.Lock()
	delete(d.inFlight, key)
	if err == nil && ends.After(c.now()) {
		d.put(key, token, ends, c.now())
	}
	d.mu.Unlock()
	call.token, call.err = token, err
	close(call.done)
	return token, err
}

// delegate asks the issuer. ends is until when the token may be served from the cache: never past the caller's token.
func (c *Core) delegate(ctx context.Context, iss Delegator, t *bearerToken, raw string, route Route) (string, time.Time, error) {
	xctx, end := c.span(ctx, SpanExchange)
	out, err := iss.Delegate(xctx, raw, route.Audience)
	c.countExchange(ctx, err, out.AccessToken != "" && out.AccessToken != raw, end)
	var refused *RefusedError
	if errors.As(err, &refused) {
		c.Emit(ctx, Event{Kind: EventExchange, Subject: t.subject, Issuer: t.issuer, Audience: route.Audience, Reason: refused.Code})
		return "", time.Time{}, errExchangeRefused
	}
	if err != nil {
		return "", time.Time{}, fmt.Errorf("session: the delegated exchange: %w", err)
	}
	now := c.now()
	switch {
	case out.AccessToken == "" || out.AccessToken == raw:
		return "", time.Time{}, errors.New("session: the issuer answered a delegated exchange without a token of its own")
	case out.ExpiresIn <= 0 || now.Add(out.ExpiresIn).After(t.expires.Add(delegationLifeSlop)):
		return "", time.Time{}, errors.New("session: the exchanged token outlives the caller's, or does not say how long it lives")
	}
	c.Emit(ctx, Event{Kind: EventExchange, Subject: t.subject, Issuer: t.issuer, Audience: route.Audience})
	ends := now.Add(out.ExpiresIn)
	if t.expires.Before(ends) {
		ends = t.expires
	}
	return out.AccessToken, ends.Add(-c.rules.ExchangeSkew), nil
}
