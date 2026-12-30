package sealer_test

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	"atoom.id/blocks/token"
	"atoom.id/key/awskms"
	keyv1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0073: data keys under the root.

const underRoot = seal.DataKeysUnderRoot

// keysUnderRoot opens the keys of one process under the root: the root with its one operation, and, for a server or the
// offboarding, the data root, which takes the root's choice. On the lab root (the software driver) the minter declares the data
// root too, because the driver refuses a state directory with a file of a purpose it was not declared.
func keysUnderRoot(t *testing.T, o atoomx.KeyOptions, root atoomx.KeyChoice, op purpose.Operation) keyv1alpha1connect.KeyStoreServiceClient {
	t.Helper()
	o.Slots = sealer.KeySlotsFor(underRoot, "docs")
	if op != "" {
		o.Slots = append(o.Slots, sealer.RootKeySlot("docs", op))
	}
	o.Choices = map[string]atoomx.KeyChoice{sealer.RootPurpose("docs"): root}
	o.AliasPrefix, o.Installation = "session", "docs"
	ks, err := atoomx.OpenKeys(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ks.Stop)
	routed, err := ks.Route()
	if err != nil {
		t.Fatal(err)
	}
	return routed
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	return dir
}

// Seal, open, hash, the signature over a wrapped ring and the erasure under the root, on the software driver (the lab root) and on
// the KMS double.
func TestUnderTheRoot(t *testing.T) {
	for _, driver := range []string{atoomx.DriverLab, atoomx.DriverAWSKMS} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			fake := kmstest.New()
			fake.AddRootKey("alias/session/docs/root")
			dir := privateDir(t)
			process := func(op purpose.Operation) keyv1alpha1connect.KeyStoreServiceClient {
				o := atoomx.KeyOptions{KMS: func() (awskms.API, error) { return fake, nil }}
				if driver == atoomx.DriverLab {
					o.StateDir, o.MakeLabRoot = dir, true
				}
				return keysUnderRoot(t, o, atoomx.KeyChoice{Driver: driver}, op)
			}
			minter, server := process(purpose.Encrypt), process(purpose.Decrypt)
			mem := storetest.New(nil)
			items, stop := mem.Client()
			t.Cleanup(stop)
			purposes := signin.WrappedPurposes("docs", sealer.RootPurpose("docs"), true, false)
			m, err := sealer.OpenMinter(ctx, sealer.MinterOptions{Keys: minter, Items: items, Site: "docs",
				Installation: sealertest.RootInstallation, Purposes: purposes, Entries: token.EntriesProven})
			if err != nil {
				t.Fatal(err)
			}
			m.Stop()

			open := func() *sealer.Block {
				b, err := sealer.Open(ctx, sealer.Options{Keys: server, Items: items, Installation: "session/docs", Site: "docs",
					DataKeys: underRoot, RootInstallation: sealertest.RootInstallation})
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
			mac, err := one.Mac(ctx, core.PurposeSessionKey, []byte("x"))
			if err != nil {
				t.Fatal(err)
			}
			pseudonym, err := one.Pseudonym(ctx, "session-pseudonym-v1", []byte("input"), 202612)
			if err != nil {
				t.Fatal(err)
			}
			two := open()
			if got, err := two.Open(ctx, core.PurposeSessionRecord, []byte("s/a"), sealed); err != nil || string(got) != "v" {
				t.Fatalf("a second instance: %q %v", got, err)
			}
			if again, err := two.Mac(ctx, core.PurposeSessionKey, []byte("x")); err != nil || !slices.Equal(mac, again) {
				t.Fatalf("the hash of a second instance: %v", err)
			}
			if again, err := two.Pseudonym(ctx, "session-pseudonym-v1", []byte("input"), 202612); err != nil || !slices.Equal(pseudonym, again) {
				t.Fatalf("the pseudonym of a second instance: %v", err)
			}

			w, err := sealer.OpenWrapped(ctx, sealer.WrappedOptions{Keys: server, Items: items, Site: "docs", LocalInstallation: "docs",
				Installation: sealertest.RootInstallation, Purposes: purposes, Entries: token.EntriesProven, DataKeys: underRoot})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(w.Stop)
			client, identity, err := signin.Signers(w.Tokens)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []signin.Signer{client, identity} {
				if _, err := s.Sign(ctx, map[string]any{"sub": "alice"}); err != nil {
					t.Fatal(err)
				}
			}
			// Every data key is a rootkey item of one of the two blocks, and there is no wrap.
			var data, proofs int
			for _, k := range mem.Keys() {
				switch {
				case strings.HasPrefix(k, "docs/seal/rootkey/"):
					data++
				case strings.HasPrefix(k, "docs/seal-wrapped/rootkey/"):
					proofs++
				case strings.Contains(k, "/wrap/"), strings.Contains(k, "/wrap2/"):
					t.Errorf("a wrap: %s", k)
				}
			}
			if data != 3 || proofs == 0 {
				t.Errorf("%d data keys and %d keys of proofs", data, proofs)
			}

			derives := fake.Derives.Load()
			calls, described := len(fake.RootCalls()), fake.Calls(kmstest.OpDescribeKey)
			// The offboarding declares the data root alone. The lab root is for `session serve` only, and its state directory holds the
			// pairs' root too, so there the server's keys stand in.
			eraser := server
			if driver == atoomx.DriverAWSKMS {
				eraser = process("")
			}
			n, err := sealer.Erase(ctx, sealer.EraseOptions{Keys: eraser, Items: items, Installation: "session/docs", Site: "docs",
				DataKeys: underRoot, RootInstallation: sealertest.RootInstallation})
			if err != nil || n != 3 {
				t.Fatalf("erase: %d %v", n, err)
			}
			if len(fake.RootCalls()) != calls || !mapsEqual(fake.Calls(kmstest.OpDescribeKey), described) || fake.Derives.Load() != derives {
				t.Error("the erasure called the key store")
			}
			if _, err := open().Open(ctx, core.PurposeSessionRecord, []byte("s/a"), sealed); err == nil {
				t.Fatal("a value opened after the erasure")
			}
		})
	}
}

func mapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// The calls of the root of each operation under the root, with the encryption context of each, and no other call of KMS that uses a
// key: no DeriveSharedSecret and no Encrypt.
func TestTheCallsOfTheRootUnderTheRoot(t *testing.T) {
	ctx := context.Background()
	fake := kmstest.New()
	arn := fake.AddRootKey("alias/session/docs/root")
	process := func(op purpose.Operation) keyv1alpha1connect.KeyStoreServiceClient {
		return keysUnderRoot(t, atoomx.KeyOptions{KMS: func() (awskms.API, error) { return fake, nil }},
			atoomx.KeyChoice{Driver: atoomx.DriverAWSKMS}, op)
	}
	minter, server := process(purpose.Encrypt), process(purpose.Decrypt)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)

	seen := 0
	// since are the calls after the last look, each as "Op domain/scope/purpose/generation".
	since := func() []string {
		t.Helper()
		calls := fake.RootCalls()
		var out []string
		for _, c := range calls[seen:] {
			keys := make([]string, 0, len(c.Context))
			for k := range c.Context {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			if want := []string{"domain", "generation", "installation", "purpose", "scope"}; !slices.Equal(keys, want) {
				t.Fatalf("%s: the context has the keys %v", c.Op, keys)
			}
			if c.Context["installation"] != sealertest.RootInstallation {
				t.Errorf("%s: installation %q", c.Op, c.Context["installation"])
			}
			// One key: the root's, found once by its alias and named by its ARN.
			if c.Key != arn {
				t.Errorf("%s: the key %q, not the root's", c.Op, c.Key)
			}
			scope := c.Context["scope"]
			if strings.HasPrefix(scope, "docs.ring-") {
				scope = "docs.ring"
			}
			out = append(out, c.Op+" "+c.Context["domain"]+"/"+scope+"/"+c.Context["purpose"]+"/"+c.Context["generation"])
		}
		seen = len(calls)
		return out
	}
	expect := func(what string, want ...string) {
		t.Helper()
		if got := since(); !slices.Equal(got, want) {
			t.Errorf("%s: the calls %q, want %q", what, got, want)
		}
	}
	made := func(purpose string, generation int) []string {
		c := " seal/docs/" + purpose + "/" + strconv.Itoa(generation)
		return []string{"GenerateDataKey" + c, "Decrypt" + c}
	}

	purposes := signin.WrappedPurposes("docs", sealer.RootPurpose("docs"), false, false) // the identity header's ring alone
	m, err := sealer.OpenMinter(ctx, sealer.MinterOptions{Keys: minter, Items: items, Site: "docs", Installation: sealertest.RootInstallation,
		Purposes: purposes, Entries: token.EntriesProven})
	if err != nil {
		t.Fatal(err)
	}
	m.Stop()
	for _, c := range since() {
		if !strings.HasPrefix(c, "GenerateDataKeyPairWithoutPlaintext token/docs/identity-header/") {
			t.Errorf("mint: %s", c)
		}
	}

	open := func() *sealer.Block {
		b, err := sealer.Open(ctx, sealer.Options{Keys: server, Items: items, Installation: "session/docs", Site: "docs",
			DataKeys: underRoot, RootInstallation: sealertest.RootInstallation})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Stop)
		return b
	}
	one := open()
	expect("the start of the data block")
	sealed, err := one.Seal(ctx, core.PurposeSessionRecord, []byte("s/a"), []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	expect("the first seal", made(core.PurposeSessionRecord, 1)...)
	if _, err := one.Seal(ctx, core.PurposeSessionRecord, []byte("s/b"), []byte("v")); err != nil {
		t.Fatal(err)
	}
	if _, err := one.Open(ctx, core.PurposeSessionRecord, []byte("s/a"), sealed); err != nil {
		t.Fatal(err)
	}
	expect("a key that is held")
	if _, err := one.Mac(ctx, core.PurposeSessionKey, []byte("x")); err != nil {
		t.Fatal(err)
	}
	expect("the first hash", made(core.PurposeSessionKey, 1)...)
	if _, err := one.Pseudonym(ctx, "session-pseudonym-v1", []byte("input"), 202612); err != nil {
		t.Fatal(err)
	}
	expect("the first pseudonym", made(sealer.PseudonymPurpose, 202612)...)
	two := open()
	if _, err := two.Open(ctx, core.PurposeSessionRecord, []byte("s/a"), sealed); err != nil {
		t.Fatal(err)
	}
	expect("the first open of a second instance", "Decrypt seal/docs/session-record/1")

	w, err := sealer.OpenWrapped(ctx, sealer.WrappedOptions{Keys: server, Items: items, Site: "docs", LocalInstallation: "docs",
		Installation: sealertest.RootInstallation, Purposes: purposes, Entries: token.EntriesProven, DataKeys: underRoot})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Stop)
	_, identity, err := signin.Signers(w.Tokens)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Sign(ctx, map[string]any{"sub": "alice"}); err != nil {
		t.Fatal(err)
	}
	// The pair is opened, and the data key of the ring's proofs is made and opened.
	got := since()
	var pairs, made1, opened int
	for _, c := range got {
		switch {
		case strings.HasPrefix(c, "Decrypt token/docs/identity-header/"):
			pairs++
		case c == "GenerateDataKey seal/docs.ring/ring-entry/1":
			made1++
		case c == "Decrypt seal/docs.ring/ring-entry/1":
			opened++
		default:
			t.Errorf("the first signature: %s", c)
		}
	}
	if pairs == 0 || made1 != 1 || opened != 1 {
		t.Errorf("the first signature: %q", got)
	}
	if fake.Derives.Load() != 0 || len(fake.Calls(kmstest.OpDeriveSharedSecret)) != 0 {
		t.Error("a DeriveSharedSecret under the root")
	}
	for _, c := range fake.RootCalls() {
		if c.Op == kmstest.OpEncrypt {
			t.Errorf("an Encrypt under the root: %v", c.Context)
		}
	}
}

// The server makes data keys and no signing pair: its declarations have no encrypt, the driver refuses a pair from it under either
// name, and the blocks refuse a root or a data root that they could encrypt under.
func TestAServerUnderTheRootMakesNoPair(t *testing.T) {
	ctx := context.Background()
	fake := kmstest.New()
	fake.AddRootKey("alias/session/docs/root")
	process := func(op purpose.Operation) keyv1alpha1connect.KeyStoreServiceClient {
		return keysUnderRoot(t, atoomx.KeyOptions{KMS: func() (awskms.API, error) { return fake, nil }},
			atoomx.KeyChoice{Driver: atoomx.DriverAWSKMS}, op)
	}
	server := process(purpose.Decrypt)
	for _, name := range []string{sealer.RootPurpose("docs"), sealer.DataRootPurpose("docs")} {
		_, err := server.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1.GenerateDataKeyPairWithoutPlaintextRequest{
			Purpose: name, Spec: "P-256",
			Context: &keyv1.EncryptionContext{Domain: "token", Installation: "i", Scope: "docs", Purpose: "identity-header", Generation: 1}}))
		if err == nil {
			t.Errorf("the server made a pair under %s", name)
		}
	}
	if n := len(fake.RootCalls()); n != 0 {
		t.Errorf("%d calls reached KMS", n)
	}
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	// A root declared with decrypt and encrypt: the block refuses it for the encrypt.
	wideRoot := sealer.RootDeclaration("docs", purpose.Decrypt)
	wideRoot.Operations = append(slices.Clone(wideRoot.Operations), purpose.Encrypt)
	both, err := atoomx.AWSKMSKeys(fake, append(sealer.KeyPurposesFor(underRoot, "docs"), wideRoot), "session",
		map[string]string{wideRoot.Name: "alias/session/docs/root", sealer.DataRootPurpose("docs"): "alias/session/docs/root"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(both.Stop)
	if _, err := sealer.OpenWrapped(ctx, sealer.WrappedOptions{Keys: both.Keys, Items: items, Site: "docs", LocalInstallation: "docs",
		Installation: sealertest.RootInstallation, Purposes: signin.WrappedPurposes("docs", sealer.RootPurpose("docs"), true, false),
		Entries: token.EntriesProven, DataKeys: underRoot}); err == nil || !strings.Contains(err.Error(), "encrypt") {
		t.Errorf("a server started over a root it could encrypt under: %v", err)
	}
	d := sealer.KeyPurposesFor(underRoot, "docs")[0]
	d.Operations = append(slices.Clone(d.Operations), purpose.Encrypt)
	wide, err := atoomx.AWSKMSKeys(fake, []purpose.Declaration{d}, "session", map[string]string{d.Name: "alias/session/docs/root"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wide.Stop)
	if _, err := sealer.Open(ctx, sealer.Options{Keys: wide.Keys, Items: items, Installation: "session/docs", Site: "docs",
		DataKeys: underRoot, RootInstallation: sealertest.RootInstallation}); err == nil {
		t.Error("a block started over a data root it could encrypt under")
	}
}

// The declaration of each mode, and the data root's slot: the root's driver and key, which --key cannot name.
func TestTheSlotsOfEachMode(t *testing.T) {
	wrapped := sealer.KeySlotsFor(seal.DataKeysWrapped, "docs")
	if len(wrapped) != 1 || wrapped[0].Declaration.Name != "wrapping-docs" || wrapped[0].Slot != "wrapping" || wrapped[0].SameAs != "" {
		t.Errorf("wrapped: %+v", wrapped)
	}
	under := sealer.KeySlotsFor(underRoot, "docs")
	if len(under) != 1 {
		t.Fatalf("under the root: %+v", under)
	}
	d := under[0].Declaration
	if d.Name != "data-root-docs" || d.Algorithm != purpose.ROOT || !slices.Equal(d.Operations, []purpose.Operation{purpose.DataKey, purpose.Decrypt}) ||
		under[0].Slot != sealer.RootSlot || under[0].ChoiceName() != "root-docs" {
		t.Errorf("under the root: %+v", under[0])
	}
	choices, err := atoomx.ParseKeyChoices(nil, under)
	if err != nil || len(choices) != 0 {
		t.Errorf("choices: %v %v", choices, err)
	}
	if _, err := atoomx.ParseKeyChoices([]string{"root=awskms"}, under); err == nil {
		t.Error("--key named the data root")
	}
	// Without a choice for the root there is no driver for the data root, and none is assumed.
	if _, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: under, StateDir: privateDir(t)}); err == nil {
		t.Error("the data root opened with no choice for the root")
	}
}

// A block under the root needs the installation of the root's encryption context.
func TestUnderTheRootNeedsTheRootsInstallation(t *testing.T) {
	ctx := context.Background()
	fake := kmstest.New()
	fake.AddRootKey("alias/session/docs/root")
	keys := keysUnderRoot(t, atoomx.KeyOptions{KMS: func() (awskms.API, error) { return fake, nil }},
		atoomx.KeyChoice{Driver: atoomx.DriverAWSKMS}, purpose.Decrypt)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	const says = "need the installation of the root's encryption context"
	if _, err := sealer.Open(ctx, sealer.Options{Keys: keys, Items: items, Installation: "session/docs", Site: "docs",
		DataKeys: underRoot}); err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("a block without the root's installation: %v", err)
	}
	if _, err := sealer.Erase(ctx, sealer.EraseOptions{Keys: keys, Items: items, Installation: "session/docs", Site: "docs",
		DataKeys: underRoot}); err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("an erasure without the root's installation: %v", err)
	}
}

// The mode wrapped, the zero value: the data keys are wraps, the root sees signing pairs only and never makes a data key.
func TestWrappedIsTheZeroValueAndMakesNoRootDataKey(t *testing.T) {
	ctx := context.Background()
	root := sealertest.NewRoot(t)
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	data, wrapped, err := sealertest.Both(t, sealertest.Options{Purposes: sealertest.Purposes("docs", true, false), Items: items, Root: root, Site: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := data.Seal(ctx, core.PurposeSessionRecord, []byte("s/a"), []byte("v")); err != nil {
		t.Fatal(err)
	}
	_, identity, err := signin.Signers(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Sign(ctx, map[string]any{"sub": "alice"}); err != nil {
		t.Fatal(err)
	}
	var wraps int
	for _, k := range mem.Keys() {
		if strings.Contains(k, "rootkey/") {
			t.Errorf("a data key under the root: %s", k)
		}
		if strings.HasPrefix(k, "docs/seal/wrap2/") {
			wraps++
		}
	}
	if wraps == 0 {
		t.Error("no wrap")
	}
	for _, c := range root.KMS.RootCalls() {
		if c.Context["domain"] != "token" || c.Op == kmstest.OpGenerateDataKey {
			t.Errorf("%s with the domain %q", c.Op, c.Context["domain"])
		}
	}
}
