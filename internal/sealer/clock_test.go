package sealer_test

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	keyv1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/freezetest"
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

// setClock is a clock that stands until the test moves it.
type setClock struct{ t atomic.Pointer[time.Time] }

func (c *setClock) set(t time.Time) { c.t.Store(&t) }
func (c *setClock) now() time.Time  { return *c.t.Load() }

func sealingStand(t *testing.T) (*countedKeys, *storetest.Store, sealer.Options) {
	t.Helper()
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
	store := storetest.New(nil)
	items, stop := store.Client()
	t.Cleanup(stop)
	return keys, store, sealer.Options{Keys: keys, Items: items, Installation: "session/docs", Site: "docs", Wraps: seal.WrapsProven}
}

// Decision 0078: the data seal block of atoom counts the time a process stood still for the opened keys it keeps, also with a clock
// that has a monotonic reading, as time.Now.
func TestTheSealBlockCountsAFreezeForItsKeys(t *testing.T) {
	ctx := context.Background()
	keys, _, o := sealingStand(t)
	start := time.Now()
	clock := &setClock{}
	clock.set(start)
	o.Clock = clock.now
	b, err := sealer.Open(ctx, o)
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
	clock.set(freezetest.Frozen(start, time.Hour))
	if n := open(); n == 0 {
		t.Fatal("the key outlived an hour in which the process stood still")
	}
}

// Decision 0078: not every limit of the seal block counts a freeze. It tells of an item that it does not trust once in the time to
// live of its cache, by the monotonic clock alone, so the authorizer on Lambda still gives the blocks a clock without that reading.
// When atoom counts the freeze here too, the first case fails: look then whether cmd/session still needs its wallClock.
func TestTheSealBlockNeedsTheWallClockForItsNotices(t *testing.T) {
	for _, c := range []struct {
		name  string
		strip bool
		again int // the notices after the freeze
	}{
		{"a clock with a monotonic reading", false, 0},
		{"the wall clock alone", true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			_, store, o := sealingStand(t)
			first, err := sealer.Open(ctx, o)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(first.Stop)
			aad := []byte("s/addr")
			sealed, err := first.Seal(ctx, core.PurposeSessionRecord, aad, []byte("secret"))
			if err != nil {
				t.Fatal(err)
			}
			spoilDataKeys(t, store)

			start := time.Now()
			if c.strip {
				start = start.Round(0)
			}
			clock := &setClock{}
			clock.set(start)
			var notices atomic.Int32
			o.Clock = clock.now
			o.SealObserve = func(_ context.Context, e seal.Event) {
				if e.Action == seal.EventUntrusted {
					notices.Add(1)
				}
			}
			b, err := sealer.Open(ctx, o)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Stop)
			open := func() int32 {
				before := notices.Load()
				if _, err := b.Open(ctx, core.PurposeSessionRecord, aad, sealed); err == nil {
					t.Fatal("a spoilt data key opened the value")
				}
				return notices.Load() - before
			}
			if n := open(); n == 0 {
				t.Fatal("no notice of the spoilt data key")
			}
			if n := open(); n != 0 {
				t.Fatalf("%d notices again at once", n)
			}
			later := start.Add(time.Hour)
			if !c.strip {
				later = freezetest.Frozen(start, time.Hour)
			}
			clock.set(later)
			if n := open(); int(min(n, 1)) != c.again {
				t.Fatalf("%d notices after the freeze, want %d", n, c.again)
			}
		})
	}
}

// spoilDataKeys changes one byte of every wrapped data key in the store.
func spoilDataKeys(t *testing.T, store *storetest.Store) {
	t.Helper()
	n := 0
	for _, key := range store.Keys() {
		if !strings.Contains(key, "/seal") {
			continue
		}
		it, ok := store.Item(key).ProtoReflect().Interface().(*storev1.DriverItem)
		if !ok || len(it.GetValue()) == 0 {
			continue
		}
		v := bytes.Clone(it.GetValue())
		v[len(v)-1] ^= 1
		it.Value = v
		store.SetItem(it)
		n++
	}
	if n == 0 {
		t.Fatalf("no data key in the store: %q", store.Keys())
	}
}
