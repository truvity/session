package signin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
)

// The keys of an issuer for its access tokens (decision 0040).
//
// go-oidc's key set is not used for them. Its RemoteKeySet keeps the keys it fetched until a token fails to verify, with no end of
// its own, and it fetches again at every failure, with no floor between fetches, so a stream of tokens with unknown or bad keys would
// make session hammer the issuer, and a key the issuer removed would be trusted for the life of the process. This key set ends the
// keys after the issuer's Cache-Control (bounded), fetches at most once in a floor, and says apart a token that does not verify
// from keys that could not be had.

const (
	// BearerKeysFloor is the least time between two fetches of one issuer's key set, whoever asks: a token with an unknown kid
	// is refused until the floor has passed, and never makes a fetch of its own.
	BearerKeysFloor = 10 * time.Second
	// BearerKeysDefaultTTL is how long fetched keys are trusted when the issuer's answer names no max-age; the bounds hold for a
	// max-age it does name.
	BearerKeysDefaultTTL = 5 * time.Minute
	bearerKeysMinTTL     = time.Minute
	bearerKeysMaxTTL     = time.Hour
	bearerKeysTimeout    = 10 * time.Second
	bearerKeysMaxBody    = 1 << 20
)

// bearerAlgs are the algorithms of an access token: asymmetric ones only. Never none, never an HMAC.
var bearerAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512, jose.EdDSA}

// bearerKeys is the key set of one issuer and core.BearerVerifier of its tokens.
type bearerKeys struct {
	url   string
	http  *http.Client
	now   func() time.Time
	floor time.Duration

	fetchMu sync.Mutex // one fetch at a time, and the floor is read and written under it

	mu      sync.RWMutex
	keys    []jose.JSONWebKey
	fetched time.Time // when the kept keys were fetched
	expires time.Time // the keys are trusted until then
	last    time.Time // the last fetch, successful or not
}

// trusted says whether the kept keys may be used at now: they have not run out, and their fetch does not lie ahead of the clock. A
// wall clock that stepped back would otherwise keep a key that the issuer withdrew trusted for longer. k.mu is held.
func (k *bearerKeys) trusted(now time.Time) bool {
	return !now.Before(k.fetched) && now.Before(k.expires)
}

func newBearerKeys(url string, c *http.Client, now func() time.Time) *bearerKeys {
	if now == nil {
		now = time.Now
	}
	// The wall clock alone: the life of the copy runs also while the process stands still (decision 0075).
	wall := func() time.Time { return now().Round(0) }
	return &bearerKeys{url: url, http: c, now: wall, floor: BearerKeysFloor}
}

var _ core.BearerVerifier = (*bearerKeys)(nil)

// Verify implements core.BearerVerifier: the signature of raw against the issuer's keys, and nothing else.
func (k *bearerKeys) Verify(ctx context.Context, raw string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(raw, bearerAlgs)
	if err != nil {
		return nil, errors.New("malformed token")
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("one signature only")
	}
	keys, fresh := k.cached()
	if fresh {
		if payload, ok := verifyWith(keys, jws); ok {
			return payload, nil
		}
	}
	// No key of the cache verifies it: a key it does not hold, or keys that have run out. Fetch once the floor allows.
	keys, err = k.refresh(ctx)
	if err != nil {
		return nil, err
	}
	if payload, ok := verifyWith(keys, jws); ok {
		return payload, nil
	}
	return nil, errors.New("no key of the issuer verifies the token")
}

func (k *bearerKeys) cached() ([]jose.JSONWebKey, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.keys, k.trusted(k.now())
}

// refresh fetches the keys when the floor allows, and returns the keys to try. Within the floor it returns the cached keys while they
// are still trusted, and ErrBearerUnavailable when they have run out: a failed fetch is no verdict on a token.
func (k *bearerKeys) refresh(ctx context.Context) ([]jose.JSONWebKey, error) {
	k.fetchMu.Lock()
	defer k.fetchMu.Unlock()
	now := k.now()
	k.mu.RLock()
	keys, trusted, last := k.keys, k.trusted(now), k.last
	k.mu.RUnlock()
	// A wall clock that stepped back does not hold the next fetch.
	if !last.IsZero() && !now.Before(last) && now.Sub(last) < k.floor {
		if trusted {
			return keys, nil
		}
		return nil, core.ErrBearerUnavailable
	}
	// The fetch is the process's, not the request's: a caller that goes away must not fail the callers that wait behind it.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), bearerKeysTimeout)
	defer cancel()
	got, ttl, err := k.fetch(fctx)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.last = now
	if err != nil {
		if k.trusted(now) {
			return k.keys, nil
		}
		return nil, fmt.Errorf("%w: %w", core.ErrBearerUnavailable, err)
	}
	k.keys, k.fetched, k.expires = got, now, now.Add(ttl)
	return got, nil
}

func (k *bearerKeys) fetch(ctx context.Context) ([]jose.JSONWebKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := k.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, bearerKeysMaxBody+1))
	if err != nil {
		return nil, 0, err
	}
	if res.StatusCode != http.StatusOK || len(body) > bearerKeysMaxBody {
		return nil, 0, fmt.Errorf("the key set answered %d", res.StatusCode)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, 0, errors.New("the key set is not JSON")
	}
	var keys []jose.JSONWebKey
	for _, raw := range set.Keys {
		var k jose.JSONWebKey
		// A key of a type or algorithm that go-jose does not know is skipped, as RFC 7517 section 5 says; so is a key that is
		// not public (a symmetric key or a private key in a key set is never used to verify).
		if json.Unmarshal(raw, &k) != nil || !k.Valid() || !k.IsPublic() {
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, 0, errors.New("the key set has no usable key")
	}
	return keys, cacheTTL(res.Header.Get("Cache-Control")), nil
}

// cacheTTL is how long the issuer says its keys may be kept, kept within bounds.
func cacheTTL(cc string) time.Duration {
	ttl := BearerKeysDefaultTTL
	for _, d := range strings.Split(strings.ToLower(cc), ",") {
		d = strings.TrimSpace(d)
		switch {
		case d == "no-store" || d == "no-cache":
			return bearerKeysMinTTL
		case strings.HasPrefix(d, "max-age="):
			if n, err := strconv.Atoi(strings.TrimPrefix(d, "max-age=")); err == nil && n >= 0 {
				ttl = time.Duration(n) * time.Second
			}
		}
	}
	return min(max(ttl, bearerKeysMinTTL), bearerKeysMaxTTL)
}

// verifyWith verifies jws with the first key that matches its kid and algorithm. A token without a kid is tried against every key.
func verifyWith(keys []jose.JSONWebKey, jws *jose.JSONWebSignature) ([]byte, bool) {
	sig := jws.Signatures[0]
	kid, alg := sig.Header.KeyID, sig.Header.Algorithm
	for i := range keys {
		key := &keys[i]
		if kid != "" && key.KeyID != kid {
			continue
		}
		if key.Use != "" && key.Use != "sig" || key.Algorithm != "" && key.Algorithm != alg {
			continue
		}
		if payload, err := jws.Verify(key); err == nil {
			return payload, true
		}
	}
	return nil, false
}
