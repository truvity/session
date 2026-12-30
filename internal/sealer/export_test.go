package sealer

import (
	"context"
	"time"

	"connectrpc.com/connect"

	sealv1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
)

// SealAnswersAfterItsKeyCalls makes a failed Seal of b's block reach its caller only when no call of the key store runs any more.
// The block's handler and its caller are two goroutines, and a busy machine lets the handler finish first; this is that order, every
// time.
func SealAnswersAfterItsKeyCalls(b *Block) {
	b.C = &lateSeal{SealServiceClient: b.C, keys: b.keys}
}

type lateSeal struct {
	sealv1alpha1connect.SealServiceClient
	keys *keyCalls
}

func (l *lateSeal) Seal(ctx context.Context, r *connect.Request[sealv1.SealRequest]) (*connect.Response[sealv1.SealResponse], error) {
	res, err := l.SealServiceClient.Seal(ctx, r)
	for end := time.Now().Add(10 * time.Second); err != nil && l.keys.running.Load() != 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	return res, err
}
