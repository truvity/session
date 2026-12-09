package sealedkeys

import (
	"context"

	"github.com/truvity/session/internal/sealedkeys/recipients"
)

// Rewrapper makes the seal blocks of every site hold exactly the wraps for the verified list: it adds the wraps of the recipients
// that lack one and removes the wraps of the recipients that are not listed. It is idempotent: a node that stopped before it
// persisted the version runs it again.
//
// TODO: atoom remove_unlisted (atoom PR #174, unreleased). atoom 0.15.0's RewrapRequest is empty and only adds wraps. When a release
// has `RewrapRequest.remove_unlisted`, the implementation of this interface sets the recipients of each site's seal block to the
// list and calls Rewrap with remove_unlisted true; session's rules for the request path keep refusing OpRewrap (record 0046,
// "Consequences"), so the call is made on a block that only this driver reaches. Until then, no implementation exists in the tree.
type Rewrapper interface {
	RewrapRemoveUnlisted(ctx context.Context, list *recipients.List) error
}
