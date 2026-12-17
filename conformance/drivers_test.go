package conformance_test

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/refusal"
	"github.com/truvity/atoom/key/awskms"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	storev1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/storetest"
)

// The drivers of a stand (decision 0044). By default the store is the in-process double and the keys are atoom's key/software in a
// temporary directory. With SESSION_TEST_STORE_SOCKET and SESSION_TEST_KEY_SOCKET (`just test-socket-drivers`) the same scenarios
// run on drivers that are processes of their own, reached over UNIX sockets as `session serve --store-socket --key-socket` reaches
// them: atoom's rqlite store thin main over rqlite, and atoom's key/software thin main, which declares the purposes of
// `session purposes --installation test --site docs --site wiki`, with the wrapping key of the sealertest installation (and the binary's,
// `bench`, beside it). Nothing else of a stand changes.
type drivers struct {
	items    storev1alpha1connect.ItemServiceClient
	keys     *atoomx.KeySet
	wrapping keyv1alpha1connect.KeyStoreServiceClient
	// root is the installation's root of the wrapped rings (decision 0052): the double of AWS KMS, in the process. The sockets hold the
	// wrapping key only; the root is a KMS key, and the key driver over a socket that holds one is a deployment's.
	root *sealertest.Root
	// mem is the double, nil on a socket.
	mem  *storetest.Store
	down *atomic.Bool // makes the store's calls fail unavailable: the store double's Down, or the client's interceptor on a socket
}

// socketDrivers are the sockets the run was given, both or neither.
func socketDrivers(t testing.TB) (store, keys string, on bool) {
	t.Helper()
	store, keys = os.Getenv("SESSION_TEST_STORE_SOCKET"), os.Getenv("SESSION_TEST_KEY_SOCKET")
	if (store == "") != (keys == "") {
		t.Fatal("SESSION_TEST_STORE_SOCKET and SESSION_TEST_KEY_SOCKET go together")
	}
	return store, keys, store != ""
}

// openDrivers makes the drivers of a stand for the sites' signing keys; the installation is for the aliases of a KMS key only.
func openDrivers(t *testing.T, installation string, sites ...string) *drivers {
	t.Helper()
	slots := siteSlots(sites)
	if storeSock, keySock, on := socketDrivers(t); on {
		d := &drivers{down: &atomic.Bool{}, root: sealertest.NewRoot(t)}
		hold := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				if d.down.Load() {
					return nil, refusal.New(connect.CodeUnavailable, "engine", "")
				}
				return next(ctx, req)
			}
		})
		st := atoomx.StoreSocket(storeSock, connect.WithInterceptors(hold))
		d.items = st.Items
		// Each stand starts from an empty store: the drivers outlive the stand, and a rotation moves the rings' clock ahead of the wall
		// clock, which a later stand must not read.
		emptyStore(t, d.items)
		d.keys = atoomx.SocketKeys(keySock, append(sealer.KeySlots(sealertest.Installation), slots...))
		d.wrapping = d.keys.For(sealer.WrappingPurpose(sealertest.Installation))
		return d
	}
	d := &drivers{mem: storetest.New(nil), root: sealertest.NewRoot(t)}
	items, stop := d.mem.Client()
	t.Cleanup(stop)
	d.items, d.down = items, &d.mem.Down
	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	choices, err := atoomx.ParseKeyChoices(nil, slots)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: slots, Choices: choices, StateDir: keyDir, Installation: installation,
		KMS: func() (awskms.API, error) { return nil, fmt.Errorf("the conformance suite runs without AWS") }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	d.keys, d.wrapping = keys, sealertest.Wrapping(t)
	return d
}

// emptyStore deletes every item of the store, a page at a time.
func emptyStore(t *testing.T, items storev1alpha1connect.ItemServiceClient) {
	t.Helper()
	ctx := t.Context()
	for {
		r, err := items.Query(ctx, connect.NewRequest(&storev1.QueryRequest{Prefix: []byte{}, PageSize: 200, Linearizable: true}))
		if err != nil {
			t.Fatalf("list the store: %v", err)
		}
		if len(r.Msg.GetItems()) == 0 {
			return
		}
		var del []*storev1.Delete
		for _, it := range r.Msg.GetItems() {
			del = append(del, &storev1.Delete{Key: it.GetKey()})
		}
		if _, err := items.Transact(ctx, connect.NewRequest(&storev1.TransactRequest{Deletes: del})); err != nil {
			t.Fatalf("empty the store: %v", err)
		}
	}
}

// siteSlots are the key slots of the sites' own keys: none. The sites of the suite are on wrapped rings, which hold no key of the key
// port (decision 0052); only the anchor client-assertion key of a site that is on one would be a slot.
func siteSlots(_ []string) []atoomx.KeySlot { return nil }
