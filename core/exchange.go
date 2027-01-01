package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
)

// The route mode exchange (design section 7, decisions 0005 and 0016). For a route that names an API audience, the check puts
// a token of that audience in the allow answer. The token is cached in the store under the session, sealed, until it ends
// minus a skew; a cache miss takes a short lock in the store for the session and the audience, so parallel checks make one
// exchange; the holder refreshes the sign-in token first when it is old.

// The errors of an exchange that the check answers apart from an outage.
var (
	// errSessionEnded: the sign-in token is old and could not be refreshed, so the session was ended (decision 0005).
	errSessionEnded = errors.New("session: the sign-in token could not be refreshed")
	// errExchangeRefused: the issuer refused the exchange for this audience. The session stays.
	errExchangeRefused = errors.New("session: the issuer refused the exchange")
	// errStillRefreshing: the wait for another check's refresh reached its own limit. It is answered as a temporary failure
	// is (decision 0083).
	errStillRefreshing = errors.New("session: waiting for the refresh of another check: its limit ended")
)

// pollEvery is how often a check that waits for another check's exchange looks at the cache again.
const pollEvery = 50 * time.Millisecond

// A store call that fails this close to the limit of a wait ended because the wait did: a driver may end a call a moment before
// the caller's own timer does.
const waitSlack = 10 * time.Millisecond

// A check that has waited begins no write of the refresh lock when less than this is left of its wait. The write is not cut at
// the limit, because a write that is cut off may still arrive and leave a lock that nobody holds (decision 0083).
const lockMargin = 500 * time.Millisecond

// The kinds of the items under a session's key: a cached token and an exchange lock, one of each for each audience.
const (
	childExchanged = "e"
	childLock      = "l"
	// childRefresh is the lock of the sign-in's refresh, one for each session: with rotation a refresh token is good once, so
	// two checks of one session must never refresh at once, whatever their routes and audiences (decision 0061).
	childRefresh = "r"
)

// exchanged is the sealed value of a cached token.
type exchanged struct {
	Token string `json:"t"`
	Ends  int64  `json:"e"` // unix milliseconds: when the token ends, minus the skew
}

// childKey is the store key of an item under the session: the session's key, the kind and a keyed hash of the audience and
// the scope (the cache key of decision 0005). The scope is empty in this version: sluis refuses a scope in an exchange.
func (c *Core) childKey(ctx context.Context, s *Session, kind, audience string) ([]byte, error) {
	m, err := c.mac(ctx, PurposeLookupKey, "audience", audience, "")
	if err != nil {
		return nil, err
	}
	return []byte(string(s.key) + "/" + kind + "/" + m), nil
}

// cached reads a cached token. A missing or ended entry is not an error.
func (c *Core) cached(ctx context.Context, key []byte) (string, bool, error) {
	ctx, cancel := c.bound(ctx)
	defer cancel()
	res, err := c.items.Get(ctx, connect.NewRequest(&storev1.ItemGetRequest{Key: key, Linearizable: true}))
	if notFound(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	plain, err := c.seal.Open(ctx, PurposeExchanged, key, res.Msg.GetItem().GetValue())
	if err != nil {
		return "", false, fmt.Errorf("session: a cached token that does not open: %w", err)
	}
	var e exchanged
	if err := json.Unmarshal(plain, &e); err != nil {
		return "", false, err
	}
	if !c.now().Before(time.UnixMilli(e.Ends)) {
		return "", false, nil
	}
	return e.Token, true, nil
}

// lock takes a lock of a session (an exchange's or the refresh's): a put on the condition that the key is absent, which ends on
// its own after ttl, so a check that dies holding it does not block the next one for long.
func (c *Core) lock(ctx context.Context, key []byte, ttl time.Duration) (bool, uint64, error) {
	return c.lockIf(ctx, key, ttl, &storev1.Condition{Key: key, Expect: &storev1.Condition_Absent{Absent: true}})
}

// lockIf is lock on a condition of the caller's.
func (c *Core) lockIf(ctx context.Context, key []byte, ttl time.Duration, cond *storev1.Condition) (bool, uint64, error) {
	// The write is not cut short by the caller: a lock that was taken and never learnt of would be held until it ends.
	bctx, cancel := c.bound(context.WithoutCancel(ctx))
	defer cancel()
	res, err := c.items.Transact(bctx, connect.NewRequest(&storev1.TransactRequest{
		Conditions: []*storev1.Condition{cond},
		Puts:       []*storev1.Put{{Key: key, Value: []byte{1}, ExpiresAt: timestamppb.New(c.now().Add(ttl))}},
	}))
	if aborted(err) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	var v uint64
	if items := res.Msg.GetItems(); len(items) == 1 {
		v = items[0].GetVersion()
	}
	if err := ctx.Err(); err != nil {
		c.unlock(key, v)
		return false, 0, fmt.Errorf("session: the caller of the check is gone: %w", err)
	}
	return true, v, nil
}

// unlock releases a lock that this check holds; a lock that has ended or was taken again is left alone.
func (c *Core) unlock(key []byte, version uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), c.rules.StoreTimeout)
	defer cancel()
	_, _ = c.items.Transact(ctx, connect.NewRequest(&storev1.TransactRequest{
		Conditions: []*storev1.Condition{{Key: key, Expect: &storev1.Condition_Version{Version: version}}},
		Deletes:    []*storev1.Delete{{Key: key}},
	}))
}

// tokenFor returns a token of the audience for the session: from the cache, or by an exchange under the lock. It returns
// errSessionEnded, errExchangeRefused, or another error for an outage (the check answers 503).
func (c *Core) tokenFor(ctx context.Context, s *Session, audience string) (string, error) {
	entry, err := c.childKey(ctx, s, childExchanged, audience)
	if err != nil {
		return "", err
	}
	if tok, ok, err := c.cached(ctx, entry); err != nil || ok {
		return tok, err
	}
	lockKey, err := c.childKey(ctx, s, childLock, audience)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, c.rules.ExchangeTimeout)
	defer cancel()
	for {
		held, version, err := c.lock(ctx, lockKey, c.rules.ExchangeTimeout)
		if err != nil {
			return "", err
		}
		if held {
			defer c.unlock(lockKey, version)
			return c.exchange(ctx, s, audience, entry)
		}
		// Another check is exchanging for this session and audience: wait for its token.
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("session: waiting for the exchange of another check: %w", ctx.Err())
		case <-time.After(pollEvery):
		}
		if tok, ok, err := c.cached(ctx, entry); err != nil || ok {
			return tok, err
		}
	}
}

// exchange runs under the lock: it looks at the cache once more (another check may have just finished), refreshes the
// sign-in token when it is old, asks the issuer, and caches the answer.
func (c *Core) exchange(ctx context.Context, s *Session, audience string, entry []byte) (string, error) {
	if tok, ok, err := c.cached(ctx, entry); err != nil || ok {
		return tok, err
	}
	if err := c.freshen(ctx, s); err != nil {
		return "", err
	}
	iss, err := c.issuerOf(s)
	if err != nil {
		return "", err
	}
	// A sign-in token whose end is known and has passed is not exchanged, whatever the refresh above gave (decision 0083).
	if s.AccessExpiry != 0 && !c.now().Before(time.Unix(s.AccessExpiry, 0)) {
		return "", errors.New("session: the sign-in token has ended, so it is not exchanged")
	}
	xctx, end := c.span(ctx, SpanExchange)
	t, err := iss.Exchange(xctx, s.AccessToken, audience)
	c.countExchange(ctx, err, t.AccessToken != "", end)
	var refused *RefusedError
	if errors.As(err, &refused) {
		c.Emit(ctx, Event{Kind: EventExchange, Subject: s.Subject, Issuer: s.Issuer, Audience: audience, Reason: refused.Code})
		return "", errExchangeRefused
	}
	if err != nil {
		return "", fmt.Errorf("session: the token exchange: %w", err)
	}
	if t.AccessToken == "" {
		return "", errors.New("session: the issuer answered an exchange without a token")
	}
	c.Emit(ctx, Event{Kind: EventExchange, Subject: s.Subject, Issuer: s.Issuer, Audience: audience})
	// A token that lives no longer than the skew is used for this request only.
	if t.ExpiresIn > c.rules.ExchangeSkew {
		ends := c.now().Add(t.ExpiresIn - c.rules.ExchangeSkew)
		if err := c.putExchanged(ctx, entry, t.AccessToken, ends); err != nil {
			c.metrics.cacheWriteFailed.Add(1)
		}
	}
	return t.AccessToken, nil
}

// putExchanged caches a token. A caller that goes away does not end the write, as in touch: the token was made, and the next check
// can use it. The time of the exchange does: the lock ends with it.
func (c *Core) putExchanged(ctx context.Context, key []byte, token string, ends time.Time) error {
	ctx, release := Detached(ctx)
	defer release()
	ctx, cancel := c.bound(ctx)
	defer cancel()
	plain, err := json.Marshal(exchanged{Token: token, Ends: ends.UnixMilli()})
	if err != nil {
		return err
	}
	sealed, err := c.seal.Seal(ctx, PurposeExchanged, key, plain)
	if err != nil {
		return err
	}
	_, err = c.items.Transact(ctx, connect.NewRequest(&storev1.TransactRequest{
		Puts: []*storev1.Put{{Key: key, Value: sealed, ExpiresAt: timestamppb.New(ends)}}}))
	return err
}

// issuerOf is the client of the session's own issuer (decision 0034): the exchange and the refresh never go to another issuer.
// A session whose issuer has no client is an outage, not a refusal: core.New checks that every issuer of the rules has one.
func (c *Core) issuerOf(s *Session) (Issuer, error) {
	if iss := c.issuers[s.Issuer]; iss != nil {
		return iss, nil
	}
	return nil, errors.New("session: no exchange client for the session's issuer")
}

// refreshDue says whether the sign-in access token ends within the skew. A sign-in whose issuer named no lifetime is never due.
func (c *Core) refreshDue(s *Session) bool {
	return s.AccessExpiry != 0 && !c.now().Add(c.rules.ExchangeSkew).Before(time.Unix(s.AccessExpiry, 0))
}

// freshen refreshes the sign-in access token when it is due, under the session's refresh lock (decisions 0005 and 0061). The
// check that holds the lock reads the session again before it refreshes, and the others wait for what it writes: s is then the
// session as the store holds it. A session whose access token another check has replaced is taken as it is, also when the new
// token is already due, so that waiting checks do not refresh one after another. A session that ended in the meantime is
// errSessionEnded. A refresh that failed for a while, or that another check has not finished when the wait for it ends
// (decision 0083), is no error while the sign-in access token has not ended.
func (c *Core) freshen(ctx context.Context, s *Session) error {
	// Once for a check: a token that lives no longer than the skew is due as soon as it is stored, and an exchange that
	// follows the check's own refresh would otherwise refresh again.
	if s.freshened || !c.refreshDue(s) {
		return nil
	}
	err := c.refreshOnce(ctx, s)
	var temp *TemporaryError
	if errors.As(err, &temp) || errors.Is(err, errStillRefreshing) {
		err = c.onOldToken(ctx, s, err)
	}
	if err != nil {
		return err
	}
	s.freshened = true
	return nil
}

// refreshOnce is freshen for a sign-in token that is due. A check that does not get the lock waits for the other check's refresh
// at most the exchange timeout. That limit bounds every read of the wait, and a read that it ends is the end of the wait, not a
// failure of the store; a store that fails before the limit is one. A write of the lock is bounded by its own timeout only: none
// begins late in the wait, and a lock that a check learns of after the limit is released (decision 0083). After the wait
// freshen reads the session once more.
func (c *Core) refreshOnce(ctx context.Context, s *Session) error {
	limit := time.Now().Add(c.rules.ExchangeTimeout)
	wait, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	over := func() bool { return wait.Err() != nil || !time.Now().Add(waitSlack).Before(limit) }
	// waitEnded says whose limit ended the wait: a caller that is gone, or out of time, is answered as before.
	waitEnded := func() error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("session: waiting for the refresh of another check: %w", err)
		}
		return errStillRefreshing
	}
	// cut is the error of a step of the wait: what the end of the wait caused is the end of the wait.
	cut := func(err error) error {
		var temp *TemporaryError
		if err == nil || errors.Is(err, errSessionEnded) || errors.As(err, &temp) || !over() {
			return err
		}
		return waitEnded()
	}
	lockKey := []byte(string(s.key) + "/" + childRefresh)
	seen, seenExpiry := s.AccessToken, s.AccessExpiry
	done := false
	reload := func(ctx context.Context) error {
		fresh, err := c.loadKey(ctx, s.key)
		if errors.Is(err, ErrNotFound) {
			return errSessionEnded
		}
		if err != nil {
			return err
		}
		*s = *fresh
		done = s.AccessToken != seen || s.AccessExpiry != seenExpiry || !c.refreshDue(s)
		return nil
	}
	// The holder needs the lock for the issuer's call and for the writes after it, each of which has a time of its own, and
	// for the write of the lock, the read under it, the proof that the session can be sealed and an audit event.
	ttl := c.rules.ExchangeTimeout + c.saveTimeout() + 3*c.rules.StoreTimeout + time.Second
	for first := true; ; first = false {
		var held bool
		var version uint64
		var err error
		if first || time.Until(limit) >= lockMargin {
			held, version, err = c.lock(ctx, lockKey, ttl)
		}
		// Only the lock that the first write of a check takes was not waited for.
		waited := !first || !held
		if err == nil && !held && !over() {
			held, version, err = c.behindLock(ctx, lockKey, ttl, limit, first)
		}
		if err != nil {
			return cut(err)
		}
		if held && waited && over() {
			c.unlock(lockKey, version)
			return waitEnded()
		}
		if held {
			marked := false
			defer func() {
				if !marked {
					c.unlock(lockKey, version)
				}
			}()
			// This check refreshes: it no longer waits, and the limit of the wait does not bound what follows.
			if err := reload(ctx); err != nil || done {
				return err
			}
			err := c.refresh(ctx, s)
			var temp *TemporaryError
			if errors.As(err, &temp) {
				marked = c.markFailed(lockKey, version, temp)
			}
			return err
		}
		if over() {
			return waitEnded()
		}
		select {
		case <-wait.Done():
			return waitEnded()
		case <-time.After(pollEvery):
		}
		if err := reload(wait); err != nil || done {
			return cut(err)
		}
		// Before the lock is tried again: a wait that is over takes no lock.
		if over() {
			return waitEnded()
		}
	}
}

// saveTimeout bounds the writes that follow a refresh: each try reads or writes the store twice.
func (c *Core) saveTimeout() time.Duration { return 2 * saveTries * c.rules.StoreTimeout }

// unnamedLifetime is taken for an access token whose issuer named no lifetime, on a site that refreshes on every route:
// without it the session would never be checked at the issuer again (decision 0061).
const unnamedLifetime = 5 * time.Minute

// refresh asks the session's issuer for new tokens and stores them; the caller holds the refresh lock. A refresh the
// issuer refuses with invalid_grant (the refresh token is no longer good), or a session without a refresh token, ends the
// session (errSessionEnded). Any other refusal (such as invalid_client, a fault of the installation, not of the person) and
// an issuer that does not answer are outages: the session stays and the check answers 503 (decision 0016), unless the failure
// is a *TemporaryError and the old access token has not ended (decision 0083). A new ID token
// that names another person ends the session too; one that fails another check is dropped and the old one kept (decision
// 0055).
func (c *Core) refresh(ctx context.Context, s *Session) error {
	// With rotation the issuer's answer is the only copy of the new refresh token, so what has begun is not cut short: the call
	// has the whole exchange timeout however long this check waited, the writes have their own time after it, and a caller that
	// goes away stops neither.
	detached := context.WithoutCancel(ctx)
	end := func(reason string) error {
		ctx, cancel := context.WithTimeout(detached, c.saveTimeout())
		defer cancel()
		c.Emit(ctx, Event{Kind: EventRefreshFailed, Subject: s.Subject, Issuer: s.Issuer, Reason: reason})
		if err := c.deleteSession(ctx, s.key); err != nil {
			return err
		}
		return errSessionEnded
	}
	if s.RefreshToken == "" {
		return end("no_refresh_token")
	}
	iss, err := c.issuerOf(s)
	if err != nil {
		return err
	}
	if err := c.provePut(detached, s); err != nil {
		return err
	}
	call, cancelCall := context.WithTimeout(detached, c.rules.ExchangeTimeout)
	defer cancelCall()
	call, endSpan := c.span(call, SpanRefresh)
	// The lifetime of the new access token is counted from before the call, so that the stored end is never later than the
	// real one.
	called := c.now()
	r, err := iss.Refresh(call, s.RefreshToken)
	c.countRefresh(err, r.AccessToken != "", endSpan)
	var refused *RefusedError
	if errors.As(err, &refused) && refused.Code == "invalid_grant" {
		return end(refused.Code)
	}
	if errors.As(err, &refused) {
		c.Emit(detached, Event{Kind: EventRefreshFailed, Subject: s.Subject, Issuer: s.Issuer, Reason: refused.Code})
	}
	if err != nil {
		return fmt.Errorf("session: the refresh: %w", err)
	}
	if r.AccessToken == "" {
		return errors.New("session: the issuer answered a refresh without a token")
	}
	// A new ID token replaces the session's only when it passes the checks of decision 0055; what is taken of one, the
	// verdict says.
	var taken idTokenVerdict
	if r.IDToken != "" {
		taken = c.checkRefreshedIDToken(s, r.IDToken, r.IDTokenVerified)
		if taken.reason == reasonIDTokenSubject {
			return end(taken.reason)
		}
		if taken.reason != "" {
			// The other tokens are taken all the same: with rotation, to drop the new refresh token would end the session.
			c.Emit(detached, Event{Kind: EventRefreshFailed, Subject: s.Subject, Issuer: s.Issuer, Reason: taken.reason})
			r.IDToken = ""
		}
	}
	apply := func(rec *Record) {
		rec.AccessToken = r.AccessToken
		rec.AccessExpiry = 0
		switch {
		case r.ExpiresIn > 0:
			rec.AccessExpiry = called.Add(r.ExpiresIn).Unix()
		case c.rules.RefreshEveryRoute:
			rec.AccessExpiry = called.Add(unnamedLifetime).Unix()
		}
		if r.RefreshToken != "" {
			rec.RefreshToken = r.RefreshToken
		}
		if r.IDToken != "" {
			rec.IDToken = r.IDToken
		}
		// In the same write as the tokens (decision 0082). The other claims stay those of the sign-in.
		if taken.takesGroups {
			rec.Claims.Groups = taken.groups
		}
	}
	apply(&s.Record)
	save, cancelSave := context.WithTimeout(detached, c.saveTimeout())
	defer cancelSave()
	return c.saveTokens(save, s, apply)
}

// provePut makes the put of the session as it is and drops it: a server that cannot seal the session must not spend its refresh token,
// because it could not store the new one, and an issuer that rotates them ends the session at the next try. The data keys it needs
// are those of the write that follows, and stay open for it: what the block reads for them here, the write does not read again.
func (c *Core) provePut(ctx context.Context, s *Session) error {
	ctx, cancel := c.bound(ctx)
	defer cancel()
	if _, err := c.sessionPut(ctx, s.key, s.Created, c.now(), s.Expires, &s.Record); err != nil {
		return fmt.Errorf("session: the session cannot be sealed, so its refresh token is not used: %w", err)
	}
	return nil
}

// saveTries bounds the writes of refreshed tokens that lose a race with an idle refresh or do not get through.
const saveTries = 3

// saveTokens writes a session whose tokens changed, at the version that was read. With rotation these tokens are the only
// copy, so every failure is tried again while the time lasts: a lost race (an idle refresh of another check), a write that
// timed out or whose outcome is unknown, a read or a seal that failed. Each further try reads the session again, which shows
// whether the last write landed, and applies the tokens to what it shows: that is harmless either way. A session that is
// gone (a logout in the meantime) is errSessionEnded.
func (c *Core) saveTokens(ctx context.Context, s *Session, apply func(*Record)) error {
	var err error
	reread := false
	for try := 1; try <= saveTries && (try == 1 || ctx.Err() == nil); try++ {
		if reread {
			var fresh *Session
			fresh, err = c.loadKey(ctx, s.key)
			if errors.Is(err, ErrNotFound) {
				return errSessionEnded
			}
			if err != nil {
				continue
			}
			apply(&fresh.Record)
			*s = *fresh
		}
		if err = c.saveOnce(ctx, s); err == nil {
			return nil
		}
		reread = true
	}
	return err
}

// saveOnce is one write of saveTokens.
func (c *Core) saveOnce(ctx context.Context, s *Session) error {
	ctx, cancel := c.bound(ctx)
	defer cancel()
	now := c.now()
	put, err := c.sessionPut(ctx, s.key, s.Created, now, s.Expires, &s.Record)
	if err != nil {
		return err
	}
	res, err := c.items.Transact(ctx, connect.NewRequest(&storev1.TransactRequest{
		Conditions: []*storev1.Condition{{Key: s.key, Expect: &storev1.Condition_Version{Version: s.version}}},
		Puts:       []*storev1.Put{put},
	}))
	if err != nil {
		return err
	}
	if items := res.Msg.GetItems(); len(items) == 1 {
		s.version = items[0].GetVersion()
	}
	s.LastSeen = time.Unix(now.Unix(), 0)
	return nil
}
