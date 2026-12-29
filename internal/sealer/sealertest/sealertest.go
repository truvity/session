// Package sealertest runs the seal block for tests: the wrapping key on atoom's key/software in a temporary directory, and the
// wraps in a store double of their own (New), so that a test that counts the items or the calls of session's store sees only
// the core's, or in the given store (On), as a deployment keeps them under the prefix <site>/seal/. Tokens runs it with the token
// block over it, the signing keys on the drivers a test chose.
package sealertest

import (
	"context"
	"os"
	"testing"
	"time"

	"atoom.id/blocks/seal"
	"atoom.id/blocks/token"
	"atoom.id/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	"atoom.id/key/route"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Site is the site of the blocks of this package: the seal scope of their calls and the start of their keys.
const Site = "test"

// Installation is the installation of the blocks of this package: the wrapping key's purpose is sealer.WrappingPurpose(Installation).
const Installation = "test"

// New returns a sealer over a fresh wrapping key, with its wraps in a store double of their own.
func New(t testing.TB) core.Sealer {
	t.Helper()
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	return On(t, items)
}

// On returns a sealer over a fresh wrapping key, with its wraps in the given store, as a deployment keeps them.
func On(t testing.TB, items storev1alpha1connect.ItemServiceClient) core.Sealer {
	t.Helper()
	b, err := sealer.Open(context.Background(), sealer.Options{Keys: wrapping(t), Items: items, Installation: sealer.InstallationPrefix + Installation, Site: Site,
		Wraps: seal.WrapsProven})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	return b.Sealer
}

// wrapping is a fresh wrapping key on key/software in a temporary directory.
func wrapping(t testing.TB) keyv1alpha1connect.KeyStoreServiceClient {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := atoomx.SoftwareKeys(dir, sealer.KeyPurposes(Installation))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	return keys.Keys
}

// RootInstallation is the installation of the root's encryption context in these tests, as the platform would pin it.
const RootInstallation = "test/shared-session-test"

// Root is the installation's root key in tests: a symmetric key in the in-process KMS double, behind two key drivers that declare it as
// session's two processes do, the minter's with the one operation encrypt and the server's with the one operation decrypt.
type Root struct {
	// KMS is the double, so that a test reads the calls of the root layer (kmstest.KMS.RootCalls).
	KMS    *kmstest.KMS
	minter keyv1alpha1connect.KeyStoreServiceClient
	server keyv1alpha1connect.KeyStoreServiceClient
}

// NewRoot makes a root and the two drivers over it.
func NewRoot(t testing.TB) *Root {
	t.Helper()
	fake := kmstest.New()
	arn := fake.AddRootKey("alias/session/" + Installation + "/root")
	open := func(op purpose.Operation) keyv1alpha1connect.KeyStoreServiceClient {
		d := sealer.RootDeclaration(Installation, op)
		k, err := atoomx.AWSKMSKeys(fake, []purpose.Declaration{d}, "session", map[string]string{d.Name: arn})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Stop)
		return k.Keys
	}
	return &Root{KMS: fake, minter: open(purpose.Encrypt), server: open(purpose.Decrypt)}
}

// MinterKeys is the key driver of the minter's root, declared with the one operation encrypt, routed with a fresh wrapping key so
// that it can stand where a server's keys do (a server over it must be refused: it could encrypt under the root).
func (r *Root) MinterKeys(t testing.TB) keyv1alpha1connect.KeyStoreServiceClient {
	t.Helper()
	return r.with(t, r.minter)
}

// ServerKeys is the key driver of the server's root, declared with the one operation decrypt, routed with a fresh wrapping key.
func (r *Root) ServerKeys(t testing.TB) keyv1alpha1connect.KeyStoreServiceClient {
	t.Helper()
	return r.with(t, r.server)
}

func (r *Root) with(t testing.TB, root keyv1alpha1connect.KeyStoreServiceClient) keyv1alpha1connect.KeyStoreServiceClient {
	t.Helper()
	c, err := route.New(map[string]keyv1alpha1connect.KeyStoreServiceClient{sealer.WrappingPurpose(Installation): wrapping(t), sealer.RootPurpose(Installation): root})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Purposes are the wrapped token purposes of a site that has a login issuer (login) or not, over the root of these tests; the client
// assertion's is left out for a site on an anchor key (anchor).
func Purposes(site string, login, anchor bool) []token.Purpose {
	return signin.WrappedPurposes(site, sealer.RootPurpose(Installation), login, anchor)
}

// Mint makes the generations that are missing for the purposes, as `session mint` does, in the given store.
func (r *Root) Mint(t testing.TB, site string, items storev1alpha1connect.ItemServiceClient, purposes []token.Purpose, clock func() time.Time) {
	t.Helper()
	keys, err := route.New(map[string]keyv1alpha1connect.KeyStoreServiceClient{sealer.RootPurpose(Installation): r.minter})
	if err != nil {
		t.Fatal(err)
	}
	m, err := sealer.OpenMinter(context.Background(), sealer.MinterOptions{Keys: keys, Items: items, Site: site, Installation: RootInstallation, Purposes: purposes,
		Clock: clock, Entries: token.EntriesProven})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
}

// KeyClients gives the client of the key driver that holds a purpose (atoomx.KeySet).
type KeyClients interface {
	For(purpose string) keyv1alpha1connect.KeyStoreServiceClient
}

// Tokens runs the seal block over a fresh wrapping key, with its wraps in a store double of their own, and the token block
// over it, as session serve does. The purposes are wrapped (Purposes): a minter makes their first generations and the server signs.
// keys holds the keys of an anchor purpose, if the purposes name one, and may be nil otherwise. The error is the start's.
func Tokens(t testing.TB, keys KeyClients, purposes []token.Purpose) (*sealer.Block, error) {
	t.Helper()
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	return TokensOn(t, Options{Keys: keys, Purposes: purposes, Items: items, Wrapping: wrapping(t)})
}

// Options are what TokensOn needs: a test that runs two instances of one node gives both the same store, root and wrapping key.
type Options struct {
	// Keys holds the keys of the anchor purposes' slots; nil when every purpose is wrapped.
	Keys     KeyClients
	Purposes []token.Purpose
	Items    storev1alpha1connect.ItemServiceClient
	// Wrapping is the client of the wrapping key's driver (Wrapping); a fresh one when nil.
	Wrapping keyv1alpha1connect.KeyStoreServiceClient
	// Root is the installation's root; a fresh one when nil. A test that runs two instances gives both the same.
	Root    *Root
	Observe func(context.Context, token.Event)
	Clock   func() time.Time
	// NoMint starts the server without the minter's run first: the generations are the ones the store already holds (a test that runs
	// the minter itself, as `session mint` runs it, with Root.Mint).
	NoMint bool
	// Site is the site of the blocks: the seal scope and the start of the rings' keys in the store. Site (the constant) when empty;
	// a test of an installation of several sites gives each its own over one store.
	Site string
	// Wraps, Entries and Revoked are the stage (--wraps, --entries, --revoked-kid); the zero values are the defaults, proven.
	Wraps   seal.WrapForm
	Entries token.Entries
	Revoked []string
}

// Wrapping is a fresh wrapping key on key/software in a temporary directory, for TokensOn.
func Wrapping(t testing.TB) keyv1alpha1connect.KeyStoreServiceClient { return wrapping(t) }

// TokensOn runs the seal and token blocks as Tokens does, on the given store, root, wrapping key, observer and clock: the wrapped
// rings are in that store, under test/token-ring-wrapped/, for the node session/test. The block's Tokens is the token server of the
// wrapped purposes when there are any, else the anchor purposes' token block.
func TokensOn(t testing.TB, o Options) (*sealer.Block, error) {
	t.Helper()
	b, wrapped, err := Both(t, o)
	if err == nil && wrapped != nil {
		b.Tokens = wrapped
	}
	return b, err
}

// Both is TokensOn for a test that has an anchor purpose and wrapped purposes at once: the block's Tokens is the anchor purposes'
// token block (nil without any), and the second result the wrapped purposes' (nil without any).
func Both(t testing.TB, o Options) (*sealer.Block, tokenv1alpha1connect.TokenServiceClient, error) {
	t.Helper()
	w := o.Wrapping
	if w == nil {
		w = wrapping(t)
	}
	root := o.Root
	if root == nil {
		root = NewRoot(t)
	}
	if o.Items == nil {
		items, stop := storetest.New(nil).Client()
		t.Cleanup(stop)
		o.Items = items
	}
	site := o.Site
	if site == "" {
		site = Site
	}
	var wrapped, anchors []token.Purpose
	for _, p := range o.Purposes {
		if p.Ring != nil && p.Ring.Wrapped != nil {
			wrapped = append(wrapped, p)
		} else {
			anchors = append(anchors, p)
		}
	}
	byPurpose := map[string]keyv1alpha1connect.KeyStoreServiceClient{sealer.WrappingPurpose(Installation): w}
	sp, err := token.SealPurposes(anchors)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range sp {
		if p.Use == seal.UseSign {
			byPurpose[p.Name] = o.Keys.For(p.Name)
		}
	}
	routed, err := route.New(byPurpose)
	if err != nil {
		return nil, nil, err
	}
	if o.Wraps == 0 {
		o.Wraps = seal.WrapsProven
	}
	if o.Entries == "" {
		o.Entries = token.EntriesProven
	}
	b, err := sealer.Open(context.Background(), sealer.Options{Keys: routed, Items: o.Items, Installation: sealer.InstallationPrefix + Installation, Site: site,
		Tokens: anchors, Observe: o.Observe, Clock: o.Clock, Wraps: o.Wraps, Entries: o.Entries, Revoked: o.Revoked})
	if err != nil {
		return nil, nil, err
	}
	t.Cleanup(b.Stop)
	if len(wrapped) == 0 {
		return b, nil, nil
	}
	if !o.NoMint {
		root.Mint(t, site, o.Items, wrapped, o.Clock)
	}
	serve, err := route.New(map[string]keyv1alpha1connect.KeyStoreServiceClient{sealer.WrappingPurpose(Installation): w, sealer.RootPurpose(Installation): root.server})
	if err != nil {
		return nil, nil, err
	}
	wb, err := sealer.OpenWrapped(context.Background(), sealer.WrappedOptions{Keys: serve, Items: o.Items, Site: site, LocalInstallation: Installation,
		Installation: RootInstallation, Purposes: wrapped, Observe: o.Observe, Clock: o.Clock, Entries: o.Entries, Revoked: o.Revoked})
	if err != nil {
		return nil, nil, err
	}
	t.Cleanup(wb.Stop)
	return b, wb.Tokens, nil
}
