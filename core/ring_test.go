package core_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0038: the identity header is signed on its ring, which is read at every signature. A ring that cannot be read fails
// the signature closed, so a check that needs a new header is a 503, like a store that cannot be read.
func TestARingThatCannotBeReadIsA503OnTheIdentityHeader(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	ks, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: signin.KeySlots("docs"), StateDir: dir, AliasPrefix: "session", Installation: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ks.Stop)
	// The rings in a store of their own here, so that the core's sessions stay readable while the rings cannot be read.
	rings := storetest.New(nil)
	items, stop := rings.Client()
	t.Cleanup(stop)
	b, err := sealertest.TokensOn(t, sealertest.Options{Keys: ks, Purposes: signin.TokenPurposes("docs", nil), Items: items})
	if err != nil {
		t.Fatal(err)
	}
	_, identity, err := signin.Signers(b.Tokens)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, "storetest", func(o *core.Options) {
		o.Rules = exchangeRules()
		o.Issuers = map[string]core.Issuer{"https://issuer.example.test": &fakeIssuer{}}
		o.Identity = identity
	})
	id := e.signInWith(t, time.Time{}, "")
	ctx := context.Background()
	if d := e.core.Check(ctx, req("GET", "/api/legacy/x", "Cookie", e.cookie(id))); d.Outcome != core.Allow || d.Set[core.IdentityHeader] == "" {
		t.Fatalf("ring readable: %+v", d)
	}
	rings.Down.Store(true)
	e.clock.Add(core.DefaultIdentityLifetime) // past the header's reuse
	if d := e.core.Check(ctx, req("GET", "/api/legacy/x", "Cookie", e.cookie(id))); d.Outcome != core.Unavailable || d.Reason != "identity" {
		t.Fatalf("ring unreadable: %+v", d)
	}
}
