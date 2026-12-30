package sealer_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	"atoom.id/key/awskms"
	keyv1 "atoom.id/key/gen/atoom/key/v1alpha1"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/storetest"
)

func TestSealOpenMac(t *testing.T) {
	ctx := context.Background()
	s := sealertest.New(t)
	a, b := core.PurposeSessionRecord, core.PurposeSignInRecord
	sealed, err := s.Seal(ctx, a, []byte("s/addr-1"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("secret")) {
		t.Fatal("the plaintext is visible")
	}
	if got, err := s.Open(ctx, a, []byte("s/addr-1"), sealed); err != nil || string(got) != "secret" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := s.Open(ctx, a, []byte("s/addr-2"), sealed); err == nil {
		t.Fatal("a value opened under another address")
	}
	if _, err := s.Open(ctx, b, []byte("s/addr-1"), sealed); err == nil {
		t.Fatal("a value opened under another purpose")
	}
	if _, err := s.Seal(ctx, core.PurposeSessionKey, nil, nil); err == nil {
		t.Fatal("a mac purpose sealed")
	}
	if _, err := s.Seal(ctx, "other", []byte("x"), nil); err == nil {
		t.Fatal("an undeclared purpose sealed")
	}
	if _, err := s.Seal(ctx, a, []byte("s/addr-1"), make([]byte, 1<<20+1)); err == nil {
		t.Fatal("an oversized value was sealed")
	}
	if _, err := s.Seal(ctx, a, []byte{0xff}, []byte("x")); err == nil {
		t.Fatal("an address that is not UTF-8 was taken")
	}
	ma, _ := s.Mac(ctx, core.PurposeSessionKey, []byte("x"))
	mb, _ := s.Mac(ctx, core.PurposeLookupKey, []byte("x"))
	ma2, _ := s.Mac(ctx, core.PurposeSessionKey, []byte("x"))
	if bytes.Equal(ma, mb) || !bytes.Equal(ma, ma2) || len(ma) != 48 {
		t.Fatal("the MAC is not per purpose and stable")
	}
	other := sealertest.New(t)
	if _, err := other.Open(ctx, a, []byte("s/addr-1"), sealed); err == nil {
		t.Fatal("a value opened under another wrapping key")
	}
}

// The wraps live in session's own store under <site>/seal/, beside the core's items, and a second instance with the same wrapping key
// opens what the first sealed (two replicas of one installation).
func TestTheWrapsLiveInSessionsStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	open := func() *sealer.Block {
		keys, err := atoomx.SoftwareKeys(dir, sealer.KeyPurposes("docs"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(keys.Stop)
		b, err := sealer.Open(ctx, sealer.Options{Keys: keys.Keys, Items: items, Installation: "session/docs", Site: "docs", Wraps: seal.WrapsProven})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Stop)
		return b
	}
	one := open()
	sealed, err := one.Seal(ctx, core.PurposeSessionRecord, []byte("s/a"), []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range mem.Keys() {
		if !strings.HasPrefix(k, "docs/seal/") {
			t.Fatalf("an item of the block outside docs/seal/: %s", k)
		}
	}
	if mem.Len() == 0 {
		t.Fatal("no wrap in the store")
	}
	if got, err := open().Open(ctx, core.PurposeSessionRecord, []byte("s/a"), sealed); err != nil || string(got) != "v" {
		t.Fatalf("a second instance: %q %v", got, err)
	}
}

// The block needs the wrapping key from the key driver: a driver started without the block's declaration fails the start.
func TestAKeyDriverWithoutTheWrappingPurposeIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := atoomx.SoftwareKeys(dir, nil)
	if err == nil {
		t.Cleanup(keys.Stop)
		items, stop := storetest.New(nil).Client()
		t.Cleanup(stop)
		if _, err := sealer.Open(context.Background(), sealer.Options{Keys: keys.Keys, Items: items, Installation: "session/docs", Site: "docs", Wraps: seal.WrapsProven}); err == nil {
			t.Fatal("the block started without its wrapping key")
		}
	}
}

// With the wrapping key on AWS KMS (key/awskms over the in-process double), KMS is asked once for each data key an instance opens
// again, not for each value: a second instance opens a hundred values with one DeriveSharedSecret.
func TestTheWrappingKeyOnAWSKMS(t *testing.T) {
	ctx := context.Background()
	fake := kmstest.New()
	fake.AddAgreementKey("alias/session/docs/wrapping")
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	open := func() *sealer.Block {
		choices, err := atoomx.ParseKeyChoices([]string{"wrapping=awskms"}, sealer.KeySlots("docs"))
		if err != nil {
			t.Fatal(err)
		}
		ks, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: sealer.KeySlots("docs"), Choices: choices, AliasPrefix: "session", Installation: "docs",
			KMS: func() (awskms.API, error) { return fake, nil }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ks.Stop)
		b, err := sealer.Open(ctx, sealer.Options{Keys: ks.For(sealer.WrappingPurpose("docs")), Items: items, Installation: "session/docs", Site: "docs", Wraps: seal.WrapsProven})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Stop)
		return b
	}
	one := open()
	var sealed [][]byte
	for i := range 100 {
		v, err := one.Seal(ctx, core.PurposeSessionRecord, []byte(fmt.Sprintf("s/%d", i)), []byte("v"))
		if err != nil {
			t.Fatal(err)
		}
		sealed = append(sealed, v)
	}
	two := open()
	before := fake.Derives.Load()
	for i, v := range sealed {
		if got, err := two.Open(ctx, core.PurposeSessionRecord, []byte(fmt.Sprintf("s/%d", i)), v); err != nil || string(got) != "v" {
			t.Fatalf("open %d: %q %v", i, got, err)
		}
	}
	// Opening one data key takes two KMS calls.
	if n := fake.Derives.Load() - before; n != 2 {
		t.Fatalf("%d KMS calls for 100 opens", n)
	}
	// A KMS key that is not a key-agreement key fails the start.
	other := kmstest.New()
	other.AddKeyP384("alias/session/docs/wrapping")
	choices, _ := atoomx.ParseKeyChoices([]string{"wrapping=awskms"}, sealer.KeySlots("docs"))
	ks, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: sealer.KeySlots("docs"), Choices: choices, AliasPrefix: "session", Installation: "docs",
		KMS: func() (awskms.API, error) { return other, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ks.Stop)
	if _, err := sealer.Open(ctx, sealer.Options{Keys: ks.For(sealer.WrappingPurpose("docs")), Items: items, Installation: "session/docs", Site: "docs", Wraps: seal.WrapsProven}); err == nil {
		t.Fatal("a signing key served as the wrapping key")
	}
}

// The seal block's rules allow Sign and PublicKey only under the token purposes they name: the token block's.
func TestTheRulesAllowSigningOnlyUnderTheTokenPurposes(t *testing.T) {
	ctx := context.Background()
	r := sealer.Rules("docs", nil, "client-assertion")
	for _, op := range []seal.Op{seal.OpSign, seal.OpPublicKey} {
		if _, err := r.Decide(ctx, seal.Request{Op: op, Purpose: "client-assertion"}); err != nil {
			t.Fatalf("%s under a token purpose: %v", op, err)
		}
		if _, err := r.Decide(ctx, seal.Request{Op: op, Purpose: "identity-header"}); err == nil {
			t.Fatalf("%s under a purpose not named", op)
		}
		if _, err := sealer.Rules("docs", nil).Decide(ctx, seal.Request{Op: op, Purpose: "client-assertion"}); err == nil {
			t.Fatalf("%s with no token purpose", op)
		}
	}
	if _, err := r.Decide(ctx, seal.Request{Op: seal.OpRotate, Purpose: "client-assertion"}); err == nil {
		t.Fatal("a rotation was allowed")
	}
}

func TestThePseudonymKeyIsTheEpochsOwn(t *testing.T) {
	ctx := context.Background()
	s := sealertest.New(t).(*sealer.Sealer)
	one, err := s.Pseudonym(ctx, "session-pseudonym-v1", []byte("input"), 202611)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := s.Pseudonym(ctx, "session-pseudonym-v1", []byte("input"), 202611)
	next, _ := s.Pseudonym(ctx, "session-pseudonym-v1", []byte("input"), 202612)
	label, _ := s.Pseudonym(ctx, "another-label", []byte("input"), 202611)
	if len(one) != 48 || !bytes.Equal(one, again) || bytes.Equal(one, next) || bytes.Equal(one, label) {
		t.Fatalf("pseudonyms %x %x %x %x", one, again, next, label)
	}
	if _, err := s.Pseudonym(ctx, "session-pseudonym-v1", []byte("input"), 0); err == nil {
		t.Fatal("a pseudonym without an epoch")
	}
}

// Decision 0039, D6: the rules of a site's block allow its own scope and no other, and not the installation's own (empty) scope.
func TestTheRulesAllowTheSitesScopeOnly(t *testing.T) {
	ctx := context.Background()
	r := sealer.Rules("docs", nil)
	for _, op := range []seal.Op{seal.OpSeal, seal.OpOpen, seal.OpMac} {
		if _, err := r.Decide(ctx, seal.Request{Op: op, Purpose: core.PurposeSessionRecord, Scope: "docs"}); err != nil {
			t.Fatalf("%s in the site's scope: %v", op, err)
		}
		for _, scope := range []string{"", "wiki", "docs-2"} {
			if _, err := r.Decide(ctx, seal.Request{Op: op, Purpose: core.PurposeSessionRecord, Scope: scope}); err == nil {
				t.Fatalf("%s in the scope %q", op, scope)
			}
		}
	}
	if _, err := r.Decide(ctx, seal.Request{Op: seal.OpErase, Scope: "docs"}); err == nil {
		t.Fatal("an erase was allowed")
	}
}

// Decision 0039, D6: two sites of one installation share the wrapping key and the store, and each has its own data keys: a value
// sealed at one site does not open at the other, even at the same address, and every item of a block is under its site.
func TestTwoSitesShareTheWrappingKeyAndNothingElse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := atoomx.SoftwareKeys(dir, sealer.KeyPurposes("vendor"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	open := func(site string) *sealer.Block {
		b, err := sealer.Open(ctx, sealer.Options{Keys: keys.Keys, Items: items, Installation: "session/vendor", Site: site, Wraps: seal.WrapsProven})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Stop)
		return b
	}
	a, b := open("alpha"), open("beta")
	sealed, err := a.Seal(ctx, core.PurposeSessionRecord, []byte("alpha/s/x"), []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.Open(ctx, core.PurposeSessionRecord, []byte("alpha/s/x"), sealed); err != nil || string(got) != "v" {
		t.Fatalf("at its own site: %q %v", got, err)
	}
	if _, err := b.Open(ctx, core.PurposeSessionRecord, []byte("alpha/s/x"), sealed); err == nil {
		t.Fatal("a value of one site opened at another")
	}
	if _, err := b.Seal(ctx, core.PurposeSessionRecord, []byte("beta/s/x"), []byte("w")); err != nil {
		t.Fatal(err)
	}
	// The same input has another keyed hash, and another pseudonym, at another site.
	ma, _ := a.Mac(ctx, core.PurposeSessionKey, []byte("x"))
	mb, _ := b.Mac(ctx, core.PurposeSessionKey, []byte("x"))
	if bytes.Equal(ma, mb) {
		t.Fatal("two sites hash alike")
	}
	pa, _ := a.Pseudonym(ctx, "session-pseudonym-v1", []byte("person"), 202612)
	pb, _ := b.Pseudonym(ctx, "session-pseudonym-v1", []byte("person"), 202612)
	if bytes.Equal(pa, pb) {
		t.Fatal("one person has one pseudonym at two sites")
	}
	for _, k := range mem.Keys() {
		if !strings.HasPrefix(k, "alpha/seal/") && !strings.HasPrefix(k, "beta/seal/") {
			t.Fatalf("an item of a block outside its site: %s", k)
		}
	}
	// A wrap copied under another site's prefix does not open there: the scope is in the derivation.
	for _, k := range mem.Keys() {
		if rest, ok := strings.CutPrefix(k, "alpha/seal/"); ok {
			it := mem.Item(k)
			it.Key = []byte("beta/seal/" + rest)
			mem.SetItem(it)
		}
	}
	other := open("beta")
	if _, err := other.Open(ctx, core.PurposeSessionRecord, []byte("alpha/s/x"), sealed); err == nil {
		t.Fatal("a wrap copied under another site's prefix opened a value")
	}
	if _, err := sealer.Open(ctx, sealer.Options{Keys: keys.Keys, Items: items, Installation: "session/vendor", Site: "Bad_Site", Wraps: seal.WrapsProven}); err == nil {
		t.Fatal("a site name that is not one")
	}
}

// Decision 0039, D9: the rules of the offboarding allow Erase of the one site's scope, and nothing else.
func TestTheEraseRulesAllowTheOneSitesEraseOnly(t *testing.T) {
	ctx := context.Background()
	r := sealer.EraseRules("docs")
	if _, err := r.Decide(ctx, seal.Request{Op: seal.OpErase, Purpose: core.PurposeSessionRecord, Scope: "docs"}); err != nil {
		t.Fatalf("erase of the site: %v", err)
	}
	for _, scope := range []string{"", "wiki", "docs-2"} {
		if _, err := r.Decide(ctx, seal.Request{Op: seal.OpErase, Purpose: core.PurposeSessionRecord, Scope: scope}); err == nil {
			t.Fatalf("erase of the scope %q", scope)
		}
	}
	for _, op := range []seal.Op{seal.OpSeal, seal.OpOpen, seal.OpMac, seal.OpSign, seal.OpRotate, seal.OpMark} {
		if _, err := r.Decide(ctx, seal.Request{Op: op, Purpose: core.PurposeSessionRecord, Scope: "docs"}); err == nil {
			t.Fatalf("%s was allowed", op)
		}
	}
	if _, err := sealer.Erase(ctx, sealer.SiteOptions{Site: "Docs"}); err == nil {
		t.Fatal("a site name that is not one")
	}
}

// Decision 0077: the block of `session data-keys rotate` rotates the sealing purposes of its site, and nothing else. The server's own
// rules refuse Rotate.
func TestTheRotateRulesAllowTheOneSitesRotationOnly(t *testing.T) {
	ctx := context.Background()
	r := sealer.RotateRules("docs")
	for _, purpose := range sealer.RotatedPurposes() {
		rotate := seal.Request{Op: seal.OpRotate, Purpose: purpose, Scope: "docs"}
		if _, err := r.Decide(ctx, rotate); err != nil {
			t.Fatalf("rotate %s of the site: %v", purpose, err)
		}
		if _, err := sealer.Rules("docs", nil).Decide(ctx, rotate); err == nil {
			t.Fatalf("the server's rules allow to rotate %s", purpose)
		}
		for _, scope := range []string{"", "wiki", "docs-2"} {
			if _, err := r.Decide(ctx, seal.Request{Op: seal.OpRotate, Purpose: purpose, Scope: scope}); err == nil {
				t.Fatalf("rotate %s of the scope %q", purpose, scope)
			}
		}
		for _, op := range []seal.Op{seal.OpSeal, seal.OpOpen, seal.OpMac, seal.OpSign, seal.OpErase, seal.OpMark} {
			if _, err := r.Decide(ctx, seal.Request{Op: op, Purpose: purpose, Scope: "docs"}); err == nil {
				t.Fatalf("%s was allowed", op)
			}
		}
	}
	for _, purpose := range sealer.KeptPurposes() {
		if _, err := r.Decide(ctx, seal.Request{Op: seal.OpRotate, Purpose: purpose, Scope: "docs"}); err == nil {
			t.Fatalf("rotate %s, whose keys must stay", purpose)
		}
	}
}

// Decision 0044: the wrapping key's purpose is the installation's, wrapping-<installation>, so two installations (or session and
// another client) on one key driver do not share a key; a block whose installation the driver did not declare is refused.
func TestTwoInstallationsOnOneKeyDriverHaveTheirOwnWrappingKeys(t *testing.T) {
	ctx := context.Background()
	if got := sealer.WrappingPurpose("vendor"); got != "wrapping-vendor" {
		t.Fatalf("the purpose %q", got)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := atoomx.SoftwareKeys(dir, append(sealer.KeyPurposes("one"), sealer.KeyPurposes("two")...))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	for _, inst := range []string{"one", "two"} {
		b, err := sealer.Open(ctx, sealer.Options{Keys: keys.Keys, Items: items, Installation: sealer.InstallationPrefix + inst, Site: "docs", Wraps: seal.WrapsProven})
		if err != nil {
			t.Fatalf("installation %s: %v", inst, err)
		}
		t.Cleanup(b.Stop)
	}
	pub := func(inst string) []byte {
		r, err := keys.Keys.PublicKey(ctx, connect.NewRequest(&keyv1.PublicKeyRequest{Purpose: sealer.WrappingPurpose(inst)}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetSpkiDer()
	}
	if bytes.Equal(pub("one"), pub("two")) {
		t.Fatal("two installations share one wrapping key")
	}
	// A driver that declared only another installation's wrapping key does not serve this one's block.
	only, err := atoomx.SoftwareKeys(t.TempDir(), sealer.KeyPurposes("other"))
	if err == nil {
		t.Cleanup(only.Stop)
		if _, err := sealer.Open(ctx, sealer.Options{Keys: only.Keys, Items: items, Installation: sealer.InstallationPrefix + "one", Site: "docs", Wraps: seal.WrapsProven}); err == nil {
			t.Fatal("the block of one started on the wrapping key of other")
		}
	}
}
