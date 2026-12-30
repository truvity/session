package sealer_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	"atoom.id/common/refusal"
	keyv1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/storetest"
)

// The ways a key store can fail a call for a data key.
const (
	keysUp int32 = iota
	keysAway
	keysHang
)

// flakyKeys is a key port whose calls for a data key fail while state says so.
type flakyKeys struct {
	keyv1alpha1connect.KeyStoreServiceClient
	state atomic.Int32
}

func (f *flakyKeys) fail(ctx context.Context) error {
	switch f.state.Load() {
	case keysAway:
		return refusal.New(connect.CodeUnavailable, "store", "")
	case keysHang:
		<-ctx.Done()
		return connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
	}
	return nil
}

func (f *flakyKeys) Ecdh(ctx context.Context, r *connect.Request[keyv1.EcdhRequest]) (*connect.Response[keyv1.EcdhResponse], error) {
	if err := f.fail(ctx); err != nil {
		return nil, err
	}
	return f.KeyStoreServiceClient.Ecdh(ctx, r)
}

// A data key that cannot be opened because the key store does not answer, or does not answer in the caller's time, is marked as
// the key store's failure; a session store that fails is not (decision 0076).
func TestAKeyStoreThatDoesNotAnswerIsMarked(t *testing.T) {
	dir := privateDir(t)
	keys, err := atoomx.SoftwareKeys(dir, sealer.KeyPurposes("docs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	flaky := &flakyKeys{KeyStoreServiceClient: keys.Keys}
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	open := func(items storev1alpha1connect.ItemServiceClient) *sealer.Block {
		b, err := sealer.Open(context.Background(), sealer.Options{Keys: flaky, Items: items, Installation: "session/docs", Site: "docs",
			Wraps: seal.WrapsProven})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Stop)
		return b
	}
	sealed, err := open(items).Seal(context.Background(), core.PurposeSessionRecord, []byte("s/a"), []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	for name, state := range map[string]int32{"away": keysAway, "hangs": keysHang} {
		t.Run(name, func(t *testing.T) {
			// A block that has no data key in memory yet, so that the open needs the key store.
			b := open(items)
			flaky.state.Store(state)
			defer flaky.state.Store(keysUp)
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			_, err := b.Open(ctx, core.PurposeSessionRecord, []byte("s/a"), sealed)
			if !errors.Is(err, core.ErrKeyStore) || core.FailedStore(err) != "key_store" {
				t.Fatalf("not marked as the key store's: %v", err)
			}
		})
	}
	t.Run("a session store that fails", func(t *testing.T) {
		own := storetest.New(nil)
		c, stop := own.Client()
		b := open(c)
		stop()
		_, err := b.Open(context.Background(), core.PurposeSessionRecord, []byte("s/a"), sealed)
		if err == nil || errors.Is(err, core.ErrKeyStore) {
			t.Fatalf("want an error that is not the key store's: %v", err)
		}
	})
	t.Run("a value that does not open", func(t *testing.T) {
		_, err := open(items).Open(context.Background(), core.PurposeSessionRecord, []byte("s/b"), sealed)
		if err == nil || errors.Is(err, core.ErrKeyStore) {
			t.Fatalf("want an error that is not the key store's: %v", err)
		}
	})
}
