package sealer_test

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	sealv1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/blocks/token"

	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0052: the encryption context of every call to the root is exactly the five keys atoom builds (domain, installation, scope,
// purpose, generation), the installation is the operator's string used as it is, and the purpose is one of the two ring purposes. The
// test builds the token block the way `session mint` and `session serve` do (OpenMinter, OpenWrapped) and reads what reached the
// root.
func TestTheRootSeesTheFiveKeyContext(t *testing.T) {
	ctx := context.Background()
	root := sealertest.NewRoot(t)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	_, wrapped, err := sealertest.Both(t, sealertest.Options{Purposes: sealertest.Purposes("docs", true, false), Items: items, Root: root, Site: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	client, identity, err := signin.Signers(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []signin.Signer{client, identity} {
		if _, err := s.Sign(ctx, map[string]any{"sub": "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	calls := root.KMS.RootCalls()
	var generates, decrypts int
	for _, c := range calls {
		keys := make([]string, 0, len(c.Context))
		for k := range c.Context {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if want := []string{"domain", "generation", "installation", "purpose", "scope"}; !slices.Equal(keys, want) {
			t.Fatalf("%s: the context has the keys %v, want exactly %v", c.Op, keys, want)
		}
		if c.Context["domain"] != "token" {
			t.Errorf("%s: domain %q", c.Op, c.Context["domain"])
		}
		if c.Context["installation"] != sealertest.RootInstallation {
			t.Errorf("%s: installation %q, configured %q", c.Op, c.Context["installation"], sealertest.RootInstallation)
		}
		if p := c.Context["purpose"]; p != signin.PurposeClientAssertion && p != signin.PurposeIdentityHeader {
			t.Errorf("%s: purpose %q", c.Op, p)
		}
		if c.Context["scope"] != "docs" {
			t.Errorf("%s: scope %q is not the site", c.Op, c.Context["scope"])
		}
		if c.Context["generation"] == "" {
			t.Errorf("%s: no generation", c.Op)
		}
		switch c.Op {
		case kmstest.OpGenerateDataKeyPairWithoutPlaintext:
			generates++
		case kmstest.OpDecrypt:
			decrypts++
		default:
			t.Errorf("a call to the root that is neither a pair's generation nor a decrypt: %s", c.Op)
		}
	}
	// The minter only generates pairs; the server only decrypts.
	if generates == 0 || decrypts == 0 {
		t.Fatalf("%d generations and %d decrypts in %d calls", generates, decrypts, len(calls))
	}
}

// The minter's driver is declared encrypt only and the server's decrypt only: the one that makes pairs cannot open one, and the one
// that signs cannot make one.
func TestTheRootIsDeclaredToEachProcessWithItsOneOperation(t *testing.T) {
	ctx := context.Background()
	root := sealertest.NewRoot(t)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	_, wrapped, err := sealertest.Both(t, sealertest.Options{Purposes: sealertest.Purposes("docs", true, false), Items: items, Root: root, Site: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	before := len(root.KMS.RootCalls())
	_, ih, err := signin.Signers(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ih.Sign(ctx, map[string]any{"sub": "x"}); err != nil {
		t.Fatal(err)
	}
	// The server decrypted at most once for that signature (it keeps an opened pair), and made nothing.
	for _, c := range root.KMS.RootCalls()[before:] {
		if c.Op != kmstest.OpDecrypt {
			t.Fatalf("the signing server did %s at the root", c.Op)
		}
	}
	// A server whose root purpose is the minter's declaration is refused by the seal block (it must not be able to encrypt under it).
	items2, stop2 := storetest.New(nil).Client()
	t.Cleanup(stop2)
	_, err = sealer.OpenWrapped(ctx, sealer.WrappedOptions{Keys: root.MinterKeys(t), Items: items2, Site: "docs", LocalInstallation: sealertest.Installation,
		Installation: sealertest.RootInstallation, Purposes: sealertest.Purposes("docs", true, false), Entries: token.EntriesProven})
	if err == nil {
		t.Fatal("a server started over a root it could encrypt under")
	}
}

// Decision 0052, D4: the seal block of the data keys refuses sign_wrapped and revoke_wrapped, and the block of the wrapped pairs
// admits only those two, for the site's scope and its ring purposes: so the token server over the one is the only caller that can sign
// with a pair, and no other call reaches the root through either.
func TestOnlyTheTokenServerCanSignWithAWrappedPair(t *testing.T) {
	ctx := context.Background()
	for _, op := range []seal.Op{seal.OpSignWrapped, seal.OpRevokeWrapped} {
		if _, err := sealer.Rules("docs", nil, "client-assertion").Decide(ctx, seal.Request{Op: op, Purpose: "client-assertion", Scope: "docs"}); err == nil {
			t.Errorf("the data keys' block admitted %s", op)
		}
		r := sealer.WrappedRules("docs", nil, "client-assertion", "identity-header")
		if _, err := r.Decide(ctx, seal.Request{Op: op, Purpose: "identity-header", Scope: "docs"}); err != nil {
			t.Errorf("the wrapped block refused %s of a ring purpose: %v", op, err)
		}
		for _, bad := range []seal.Request{
			{Op: op, Purpose: "identity-header", Scope: "wiki"},
			{Op: op, Purpose: "identity-header", Scope: ""},
			{Op: op, Purpose: "session-record", Scope: "docs"},
		} {
			if _, err := r.Decide(ctx, bad); err == nil {
				t.Errorf("the wrapped block admitted %+v", bad)
			}
		}
	}
	for _, op := range []seal.Op{seal.OpSeal, seal.OpOpen, seal.OpMac, seal.OpSign, seal.OpPublicKey, seal.OpRotate, seal.OpErase} {
		if _, err := sealer.WrappedRules("docs", nil, "client-assertion").Decide(ctx, seal.Request{Op: op, Purpose: "client-assertion", Scope: "docs"}); err == nil {
			t.Errorf("the wrapped block admitted %s", op)
		}
	}
	// Through the running block: a call other than the token server's own is refused at the client of the wrapped block.
	root := sealertest.NewRoot(t)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	root.Mint(t, "docs", items, sealertest.Purposes("docs", true, false), nil)
	w, err := sealer.OpenWrapped(ctx, sealer.WrappedOptions{Keys: root.ServerKeys(t), Items: items, Site: "docs", LocalInstallation: sealertest.Installation,
		Installation: sealertest.RootInstallation, Purposes: sealertest.Purposes("docs", true, false), Entries: token.EntriesProven})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Stop)
	if _, err = w.Seal.Seal(ctx, connect.NewRequest(&sealv1.SealRequest{Purpose: "client-assertion", Scope: "docs", Address: []string{"a"},
		Plaintext: []byte("p")})); err == nil {
		t.Fatal("a seal on the wrapped pairs' block")
	}
	if _, err = w.Seal.SignWrapped(ctx, connect.NewRequest(&sealv1.SignWrappedRequest{Purpose: "client-assertion", Scope: "wiki",
		Domain: "token", Installation: sealertest.RootInstallation, Generation: 1, Blob: []byte("x"), Algorithm: "ES256", Content: []byte("c")})); err == nil {
		t.Fatal("a sign_wrapped of another scope")
	}
}
