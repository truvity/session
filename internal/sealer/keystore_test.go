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
	"atoom.id/key/awskms"
	keyv1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/storetest"
)

// The ways a key store can fail a call for a data key.
const (
	keysUp int32 = iota
	keysAway
	keysHang
	keysRefuse
	keysBusy
)

// flakyKeys is a key port whose calls for a data key fail while state says so.
type flakyKeys struct {
	keyv1alpha1connect.KeyStoreServiceClient
	state atomic.Int32
	// The calls of Decrypt and of GenerateDataKey that came while they were to fail.
	decrypts, makes atomic.Int32
}

func (f *flakyKeys) Decrypt(ctx context.Context, r *connect.Request[keyv1.DecryptRequest]) (*connect.Response[keyv1.DecryptResponse], error) {
	if f.state.Load() != keysUp {
		f.decrypts.Add(1) // counted as it arrives: a call that hangs ends after its caller has its answer
	}
	if err := f.fail(ctx); err != nil {
		return nil, err
	}
	return f.KeyStoreServiceClient.Decrypt(ctx, r)
}

func (f *flakyKeys) GenerateDataKey(ctx context.Context, r *connect.Request[keyv1.GenerateDataKeyRequest]) (*connect.Response[keyv1.GenerateDataKeyResponse], error) {
	if f.state.Load() != keysUp {
		f.makes.Add(1)
	}
	if err := f.fail(ctx); err != nil {
		return nil, err
	}
	return f.KeyStoreServiceClient.GenerateDataKey(ctx, r)
}

func (f *flakyKeys) fail(ctx context.Context) error {
	switch f.state.Load() {
	case keysAway:
		return refusal.New(connect.CodeUnavailable, "store", "")
	case keysHang:
		<-ctx.Done()
		return connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
	case keysRefuse:
		return refusal.New(connect.CodePermissionDenied, "denied", "")
	case keysBusy:
		return refusal.New(connect.CodeResourceExhausted, "busy", "")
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
			ctx := context.Background()
			if state == keysHang {
				ctx = endedAtTheKeyStore(&flaky.decrypts, context.DeadlineExceeded)
			}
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

// endedContext is a context that the test ends, with the error it gives. It states no deadline, so the block's handler learns of
// the end only from its caller going: a cancellation, which is what it also sees when the caller's deadline comes before its own.
type endedContext struct {
	context.Context
	done chan struct{}
	err  error
}

func (c *endedContext) Done() <-chan struct{} { return c.done }

func (c *endedContext) Err() error {
	select {
	case <-c.done:
		return c.err
	default:
		return nil
	}
}

// endedAtTheKeyStore is a caller whose context ends, with err, when the key store gets the next of the calls that calls counts:
// not after a time, which a busy machine can use up before the key store is asked at all.
func endedAtTheKeyStore(calls *atomic.Int32, err error) context.Context {
	ctx := &endedContext{Context: context.Background(), done: make(chan struct{}), err: err}
	before := calls.Load()
	go func() {
		// The second limit only keeps a test whose call never comes from hanging.
		for end := time.Now().Add(10 * time.Second); calls.Load() == before && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
		close(ctx.done)
	}()
	return ctx
}

// A new data key is made with the context of the block's handler. When the caller's time ends, the handler sees its caller go and
// ends the call of the key store, and may have done so before the caller reads what the key calls did: it is still the key store's
// failure. A caller that cancelled says nothing about the key store.
func TestTheKeyStoreIsMarkedWhenItsCallEndsBeforeTheCallerReads(t *testing.T) {
	for _, c := range []struct {
		name   string
		end    error
		marked bool
	}{
		{"the caller's time ends", context.DeadlineExceeded, true},
		{"the caller cancels", context.Canceled, false},
		{"a real deadline ends", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			fake := kmstest.New()
			fake.AddRootKey("alias/session/docs/root")
			flaky := &flakyKeys{KeyStoreServiceClient: keysUnderRoot(t,
				atoomx.KeyOptions{KMS: func() (awskms.API, error) { return fake, nil }}, atoomx.KeyChoice{Driver: atoomx.DriverAWSKMS}, "")}
			items, stop := storetest.New(nil).Client()
			t.Cleanup(stop)
			b, err := sealer.Open(context.Background(), sealer.Options{Keys: flaky, Items: items, Installation: "session/docs", Site: "docs",
				DataKeys: underRoot, RootInstallation: sealertest.RootInstallation})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Stop)
			sealer.SealAnswersAfterItsKeyCalls(b)
			flaky.state.Store(keysHang)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if c.end != nil {
				ctx = endedAtTheKeyStore(&flaky.makes, c.end)
			}
			_, err = b.Seal(ctx, core.PurposeSignInRecord, []byte("s/c"), []byte("v"))
			if err == nil || flaky.makes.Load() == 0 {
				t.Fatalf("the call did not fail at the key store: %v", err)
			}
			if errors.Is(err, core.ErrKeyStore) != c.marked {
				t.Fatalf("marked as the key store's: %v, want %v: %v", !c.marked, c.marked, err)
			}
		})
	}
}

// The same under the root (decision 0073), where the calls for a data key are Decrypt and GenerateDataKey.
func TestAKeyStoreThatDoesNotAnswerIsMarkedUnderTheRoot(t *testing.T) {
	ctx := context.Background()
	fake := kmstest.New()
	fake.AddRootKey("alias/session/docs/root")
	flaky := &flakyKeys{KeyStoreServiceClient: keysUnderRoot(t,
		atoomx.KeyOptions{KMS: func() (awskms.API, error) { return fake, nil }}, atoomx.KeyChoice{Driver: atoomx.DriverAWSKMS}, "")}
	open := func(t *testing.T, items storev1alpha1connect.ItemServiceClient) *sealer.Block {
		t.Helper()
		b, err := sealer.Open(ctx, sealer.Options{Keys: flaky, Items: items, Installation: "session/docs", Site: "docs",
			DataKeys: underRoot, RootInstallation: sealertest.RootInstallation})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Stop)
		return b
	}
	// A store with the data key of the session records and no other, and a value sealed under it.
	store := func(t *testing.T) (storev1alpha1connect.ItemServiceClient, func(), []byte) {
		t.Helper()
		items, stop := storetest.New(nil).Client()
		t.Cleanup(stop)
		sealed, err := open(t, items).Seal(ctx, core.PurposeSessionRecord, []byte("s/a"), []byte("v"))
		if err != nil {
			t.Fatal(err)
		}
		return items, stop, sealed
	}
	operations := []struct {
		name string
		// calls is the count of the calls that the operation must reach.
		calls *atomic.Int32
		run   func(ctx context.Context, b *sealer.Block, sealed []byte) error
	}{
		{"open", &flaky.decrypts, func(ctx context.Context, b *sealer.Block, sealed []byte) error {
			_, err := b.Open(ctx, core.PurposeSessionRecord, []byte("s/a"), sealed)
			return err
		}},
		{"seal", &flaky.decrypts, func(ctx context.Context, b *sealer.Block, _ []byte) error {
			_, err := b.Seal(ctx, core.PurposeSessionRecord, []byte("s/b"), []byte("v"))
			return err
		}},
		{"a new key", &flaky.makes, func(ctx context.Context, b *sealer.Block, _ []byte) error {
			_, err := b.Seal(ctx, core.PurposeSignInRecord, []byte("s/c"), []byte("v"))
			return err
		}},
	}
	for _, op := range operations {
		for name, state := range map[string]int32{"hangs": keysHang, "refuses": keysRefuse, "is busy": keysBusy} {
			t.Run(op.name+", the key store "+name, func(t *testing.T) {
				items, _, sealed := store(t)
				// A block that has no data key in memory yet, so that the operation needs the key store.
				b := open(t, items)
				flaky.state.Store(state)
				defer flaky.state.Store(keysUp)
				before := op.calls.Load()
				within := ctx
				if state == keysHang {
					within = endedAtTheKeyStore(op.calls, context.DeadlineExceeded)
				}
				err := op.run(within, b, sealed)
				if !errors.Is(err, core.ErrKeyStore) || core.FailedStore(err) != "key_store" {
					t.Fatalf("not marked as the key store's: %v", err)
				}
				if op.calls.Load() == before {
					t.Fatal("the key store did not get the call that the case is about")
				}
			})
		}
		t.Run(op.name+", the session store fails", func(t *testing.T) {
			items, stop, sealed := store(t)
			b := open(t, items)
			stop()
			within, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if err := op.run(within, b, sealed); err == nil || errors.Is(err, core.ErrKeyStore) {
				t.Fatalf("want an error that is not the key store's: %v", err)
			}
		})
	}
}
