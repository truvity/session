package sealer

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	"atoom.id/common/refusal"
	keyv1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"

	"github.com/truvity/session/core"
)

// keyCalls is the key port as the seal block of a site calls it, with a count of the calls that make or open a data key: those
// that run now and those that failed (decision 0076). The block's answer does not always say which port failed: when the caller's
// own time ends while a key is being opened, it is a plain deadline_exceeded, the same as for a session store that hangs.
type keyCalls struct {
	keyv1alpha1connect.KeyStoreServiceClient
	running, failed atomic.Int64
}

func counted[S any](ctx context.Context, k *keyCalls, call func() (S, error)) (S, error) {
	k.running.Add(1)
	// The failure is counted before the call stops counting as running, so that a reader that looks at running first misses neither.
	defer k.running.Add(-1)
	res, err := call()
	// A caller that cancelled says nothing about the key store, and nor does a blob that does not open.
	if err != nil && !errors.Is(ctx.Err(), context.Canceled) && connect.CodeOf(err) != connect.CodeInvalidArgument {
		k.failed.Add(1)
	}
	return res, err
}

func (k *keyCalls) Decrypt(ctx context.Context, r *connect.Request[keyv1.DecryptRequest]) (*connect.Response[keyv1.DecryptResponse], error) {
	return counted(ctx, k, func() (*connect.Response[keyv1.DecryptResponse], error) {
		return k.KeyStoreServiceClient.Decrypt(ctx, r)
	})
}

func (k *keyCalls) Ecdh(ctx context.Context, r *connect.Request[keyv1.EcdhRequest]) (*connect.Response[keyv1.EcdhResponse], error) {
	return counted(ctx, k, func() (*connect.Response[keyv1.EcdhResponse], error) { return k.KeyStoreServiceClient.Ecdh(ctx, r) })
}

func (k *keyCalls) GenerateDataKey(ctx context.Context, r *connect.Request[keyv1.GenerateDataKeyRequest]) (*connect.Response[keyv1.GenerateDataKeyResponse], error) {
	return counted(ctx, k, func() (*connect.Response[keyv1.GenerateDataKeyResponse], error) {
		return k.KeyStoreServiceClient.GenerateDataKey(ctx, r)
	})
}

// failedSoFar is read before a call of the block, and given to told with its error.
func (s *Sealer) failedSoFar() int64 {
	if s.keys == nil {
		return 0
	}
	return s.keys.failed.Load()
}

// told marks the error of a call of the block with core.ErrKeyStore when it is the key store's: the block's refusal says that the
// key port or the root did not answer or refused, or the call ran out of time (or was refused as stale) while a call for a data key
// was running or had just failed.
func (s *Sealer) told(failedBefore int64, err error) error {
	word, refused := refusal.Reason(err)
	switch {
	case refused && (word == seal.ReasonKey || word == seal.ReasonRoot || word == seal.ReasonDenied):
	case s.keys == nil:
		return err
	default:
		code := connect.CodeOf(err)
		late := !refused && (code == connect.CodeDeadlineExceeded || code == connect.CodeCanceled || code == connect.CodeUnavailable)
		stale := refused && word == seal.ReasonStale
		if !late && !stale {
			return err
		}
		if s.keys.running.Load() == 0 && s.keys.failed.Load() == failedBefore {
			return err
		}
	}
	return fmt.Errorf("%w: %w", core.ErrKeyStore, err)
}
