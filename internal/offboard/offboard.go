// Package offboard counts and deletes what one site keeps in session's store (decision 0039, D3, D7 and D9): every key the site's
// instance of session wrote begins with <site>/, in the installation's one table, so a site's items are one prefix, and nothing of
// the installation is outside a site. It is the second half of `session site erase`: the seal block's Erase of the site's scope
// has already made every sealed item unreadable, and this removes the items themselves.
package offboard

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"connectrpc.com/connect"

	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
)

// Prefix is the start of every key of the site: <site>/. The slash ends the name, so a site's prefix is never another site's.
func Prefix(site string) string { return site + "/" }

// DataKeysMarker is the key of the item that says that the site's data keys lie under the root: <site>/data-keys (decision 0073).
func DataKeysMarker(site string) string { return Prefix(site) + kindDataKeys }

// The kinds of key under a site, as the layout of decision 0039 (D7) names them. A key of another shape is counted as other.
const (
	kindSessions     = "sessions"    // <site>/s/: a session, its index entries and the items under it (cached tokens, locks)
	kindTombstones   = "tombstones"  // <site>/t/
	kindTransactions = "sign-ins"    // <site>/x/: sign-in transactions
	kindLogoutJTI    = "logout-jti"  // <site>/o/: claimed jti of back-channel logouts
	kindWraps        = "seal"        // <site>/seal/ and <site>/seal-wrapped/: the seal blocks' wraps
	kindRings        = "token-rings" // <site>/token-ring/ and <site>/token-ring-wrapped/
	kindDataKeys     = "data-keys"   // <site>/data-keys: the mark of data keys under the root
	kindOther        = "other"       // anything else under the prefix
	batch            = 50            // deletes in one Transact: store/dynamodb takes 100
	pageSize         = 500           // the largest page a Query serves
	maxPasses        = 1 << 20       // a bound on a runaway loop, never reached by a store that answers
)

// Tally is what a site holds: the number of items under its prefix, by kind.
type Tally struct {
	Total  int
	ByKind map[string]int
}

// Kinds are the kinds of a tally in a stable order.
func (t Tally) Kinds() []string {
	out := make([]string, 0, len(t.ByKind))
	for k := range t.ByKind {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func kindOf(site, key string) string {
	rest := strings.TrimPrefix(key, Prefix(site))
	head, _, _ := strings.Cut(rest, "/")
	switch head {
	case "s":
		return kindSessions
	case "t":
		return kindTombstones
	case "x":
		return kindTransactions
	case "o":
		return kindLogoutJTI
	case "seal", "seal-wrapped":
		return kindWraps
	case "token-ring", "token-ring-wrapped":
		return kindRings
	case kindDataKeys:
		return kindDataKeys
	}
	return kindOther
}

func checkSite(site string) error {
	if !core.ValidSiteName(site) {
		return fmt.Errorf("offboard: %q is not a site name", site)
	}
	return nil
}

// each calls fn with the keys of every page under the site's prefix, until the prefix is exhausted. The read is linearizable, so
// that it sees every write acknowledged before it.
func each(ctx context.Context, items storev1alpha1connect.ItemServiceClient, site string, fn func(keys []string) error) error {
	var token []byte
	for range maxPasses {
		res, err := items.Query(ctx, connect.NewRequest(&storev1.QueryRequest{Prefix: []byte(Prefix(site)), PageSize: pageSize, PageToken: token,
			Linearizable: true}))
		if err != nil {
			return fmt.Errorf("offboard: list %s: %w", Prefix(site), err)
		}
		keys := make([]string, 0, len(res.Msg.GetItems()))
		for _, it := range res.Msg.GetItems() {
			keys = append(keys, string(it.GetKey()))
		}
		if len(keys) > 0 {
			if err := fn(keys); err != nil {
				return err
			}
		}
		token = res.Msg.GetNextPageToken()
		if len(token) == 0 {
			return nil
		}
	}
	return errors.New("offboard: the store does not end its pages")
}

// Count tallies the items under the site's prefix. It changes nothing.
func Count(ctx context.Context, items storev1alpha1connect.ItemServiceClient, site string) (Tally, error) {
	if err := checkSite(site); err != nil {
		return Tally{}, err
	}
	t := Tally{ByKind: map[string]int{}}
	err := each(ctx, items, site, func(keys []string) error {
		for _, k := range keys {
			t.Total++
			t.ByKind[kindOf(site, k)]++
		}
		return nil
	})
	return t, err
}

// Delete removes every item under the site's prefix, and nothing outside it: a page of keys at a time, each in one transaction. It
// then reads the prefix again and fails when anything is there, which means something still writes under the site (a replica that
// still serves it): the error says how many items are left, and a second run finishes the work once the writer is gone. It returns
// the number of items it deleted.
func Delete(ctx context.Context, items storev1alpha1connect.ItemServiceClient, site string) (int, error) {
	if err := checkSite(site); err != nil {
		return 0, err
	}
	deleted := 0
	err := each(ctx, items, site, func(keys []string) error {
		for len(keys) > 0 {
			n := min(batch, len(keys))
			del := make([]*storev1.Delete, 0, n)
			for _, k := range keys[:n] {
				// The key is checked again against the prefix: nothing outside the site is deleted whatever the store answered.
				if !strings.HasPrefix(k, Prefix(site)) {
					return fmt.Errorf("offboard: the store listed %q under %s", k, Prefix(site))
				}
				del = append(del, &storev1.Delete{Key: []byte(k)})
			}
			if _, err := items.Transact(ctx, connect.NewRequest(&storev1.TransactRequest{Deletes: del})); err != nil {
				return fmt.Errorf("offboard: delete under %s: %w", Prefix(site), err)
			}
			deleted += n
			keys = keys[n:]
		}
		return nil
	})
	if err != nil {
		return deleted, err
	}
	left, err := Count(ctx, items, site)
	if err != nil {
		return deleted, err
	}
	if left.Total > 0 {
		return deleted, fmt.Errorf("offboard: %d items are under %s after the deletion: something still writes there, "+
			"a replica that still serves the site; stop it and run the command again", left.Total, Prefix(site))
	}
	return deleted, nil
}
