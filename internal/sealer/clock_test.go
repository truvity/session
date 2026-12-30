package sealer_test

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	keyv1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/storetest"
)

// countedKeys counts the calls that open a wrapped data key.
type countedKeys struct {
	keyv1alpha1connect.KeyStoreServiceClient
	opens atomic.Int32
}

func (k *countedKeys) Decrypt(ctx context.Context, r *connect.Request[keyv1.DecryptRequest]) (*connect.Response[keyv1.DecryptResponse], error) {
	k.opens.Add(1)
	return k.KeyStoreServiceClient.Decrypt(ctx, r)
}

func (k *countedKeys) Ecdh(ctx context.Context, r *connect.Request[keyv1.EcdhRequest]) (*connect.Response[keyv1.EcdhResponse], error) {
	k.opens.Add(1)
	return k.KeyStoreServiceClient.Ecdh(ctx, r)
}

// Decision 0075: the data seal block times the opened keys it keeps by the clock of Options, so a clock without a monotonic reading
// ages them also while the process stands still.
func TestTheSealBlockTimesItsKeysByTheClockItIsGiven(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	driver, err := atoomx.SoftwareKeys(dir, sealer.KeyPurposes("docs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(driver.Stop)
	keys := &countedKeys{KeyStoreServiceClient: driver.Keys}
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	var ahead atomic.Int64
	b, err := sealer.Open(ctx, sealer.Options{Keys: keys, Items: items, Installation: "session/docs", Site: "docs", Wraps: seal.WrapsProven,
		Clock: func() time.Time { return time.Now().Round(0).Add(time.Duration(ahead.Load())) }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	aad := []byte("s/addr")
	sealed, err := b.Seal(ctx, core.PurposeSessionRecord, aad, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	open := func() int32 {
		t.Helper()
		before := keys.opens.Load()
		if _, err := b.Open(ctx, core.PurposeSessionRecord, aad, sealed); err != nil {
			t.Fatal(err)
		}
		return keys.opens.Load() - before
	}
	if n := open(); n != 0 {
		t.Fatalf("the key that was just made was opened again %d time(s)", n)
	}
	ahead.Store(int64(time.Hour))
	if n := open(); n == 0 {
		t.Fatal("the key outlived an hour of the given clock")
	}
}
