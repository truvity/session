package core

import (
	"context"
	"encoding/binary"
	"errors"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
)

// The pause after a refresh that failed for a while (decision 0083). The check that held the session's refresh lock does not
// release it but replaces it by a mark that says until when no check of this session asks the issuer again. The mark ends on
// its own, holds no secret and holds back no other session. While it lasts, and after the failed call itself, a check goes on
// with the sign-in token that it has, as long as that token has not ended.

// The pause between two refreshes of one session at a failing issuer: what Retry-After asks for, within the bounds, and the
// default without it.
const (
	minRefreshPause     = time.Second
	maxRefreshPause     = 10 * time.Second
	defaultRefreshPause = 2 * time.Second
)

// clockSlack is how far behind the writer's clock a replica may be and still read a mark of the longest pause as one.
const clockSlack = time.Second

// A mark is this byte and the time it ends, in unix milliseconds. The value of a held lock is the one byte 1.
const (
	markFormat = 2
	markLen    = 9
)

var errRefreshPaused = errors.New("session: a refresh of this session failed a moment ago")

// pause is how long no check of the session asks the issuer again.
func pause(f *TemporaryError) time.Duration {
	if !f.HasRetryAfter {
		return defaultRefreshPause
	}
	return min(max(f.RetryAfter, minRefreshPause), maxRefreshPause)
}

// markFailed replaces the refresh lock, held at this version, by the mark of a failed refresh. It says whether it did: a
// caller that could not write the mark releases the lock instead.
func (c *Core) markFailed(key []byte, version uint64, f *TemporaryError) bool {
	ctx, cancel := context.WithTimeout(context.Background(), c.rules.StoreTimeout)
	defer cancel()
	until := c.now().Add(pause(f))
	v := make([]byte, markLen)
	v[0] = markFormat
	binary.BigEndian.PutUint64(v[1:], uint64(until.UnixMilli()))
	_, err := c.items.Transact(ctx, connect.NewRequest(&storev1.TransactRequest{
		Conditions: []*storev1.Condition{{Key: key, Expect: &storev1.Condition_Version{Version: version}}},
		Puts:       []*storev1.Put{{Key: key, Value: v, ExpiresAt: timestamppb.New(until)}},
	}))
	return err == nil
}

// behindLock looks at a refresh lock that this check did not get. A mark that has not ended is a *TemporaryError: the check
// neither waits nor asks the issuer. A mark that has ended is absent, also while the store still has it: the check takes the
// lock in its place, and held says so, unless this is not the check's first try and too little of its wait is left. A mark that
// ends later than the longest pause and the clock slack from now counts as ended too: it was written by a clock ahead of this
// one, and must not hold this replica longer than that. Anything else, a lock that another check holds or none, is neither. The
// limit bounds the read.
func (c *Core) behindLock(ctx context.Context, key []byte, ttl time.Duration, limit time.Time, first bool) (held bool, version uint64, err error) {
	gctx, cancel := c.bound(ctx)
	defer cancel()
	gctx, end := context.WithDeadline(gctx, limit)
	defer end()
	res, err := c.items.Get(gctx, connect.NewRequest(&storev1.ItemGetRequest{Key: key, Linearizable: true}))
	if notFound(err) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	it := res.Msg.GetItem()
	v := it.GetValue()
	if len(v) != markLen || v[0] != markFormat {
		return false, 0, nil
	}
	until := time.UnixMilli(int64(binary.BigEndian.Uint64(v[1:]))) //nolint:gosec // G115: written from a positive int64
	if now := c.now(); now.Before(until) && !until.After(now.Add(maxRefreshPause+clockSlack)) {
		return false, 0, &TemporaryError{Err: errRefreshPaused}
	}
	if !first && time.Until(limit) < lockMargin {
		return false, 0, nil
	}
	return c.lockIf(ctx, key, ttl, &storev1.Condition{Key: key, Expect: &storev1.Condition_Version{Version: it.GetVersion()}})
}

// onOldToken decides what a check does after a refresh that failed for a while. It reads the session again, so that a logout
// in the meantime counts and the check goes on with the session as the store holds it, and with no other groups or claims.
// The check goes on while the sign-in access token has not ended, without the skew; otherwise the failure stands.
func (c *Core) onOldToken(ctx context.Context, s *Session, failure error) error {
	fresh, err := c.loadKey(ctx, s.key)
	if errors.Is(err, ErrNotFound) {
		return errSessionEnded
	}
	if err != nil {
		return err
	}
	*s = *fresh
	// Not due: somebody else has refreshed in the meantime.
	if !c.refreshDue(s) || (s.AccessExpiry != 0 && c.now().Before(time.Unix(s.AccessExpiry, 0))) {
		return nil
	}
	return failure
}
