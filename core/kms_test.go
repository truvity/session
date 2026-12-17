package core_test

import (
	"context"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// With the identity key on a wrapped ring (decision 0052) the reuse of decision 0016 holds: a header is signed once for each session
// and audience in half its life, not on every check, and verifies with the published key. The pair is opened by the root once, not
// on every signature: a check never calls KMS, so a KMS that cannot be reached does not stop a header that is already being served.
func TestTheIdentityHeaderOnAWrappedRingIsReusedAndCallsTheRootRarely(t *testing.T) {
	root := sealertest.NewRoot(t)
	fake := root.KMS
	ctx := context.Background()
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	_, wrapped, err := sealertest.Both(t, sealertest.Options{Purposes: sealertest.Purposes("docs", true, false), Items: items, Root: root, Site: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	_, identity, err := signin.Signers(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := identity.JWK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, "storetest", func(o *core.Options) {
		o.Rules = exchangeRules()
		o.Issuers = map[string]core.Issuer{"https://issuer.example.test": &fakeIssuer{}}
		o.Identity = identity
	})
	id := e.signInWith(t, time.Time{}, "")
	header := func() string {
		t.Helper()
		d := e.core.Check(ctx, req("GET", "/api/legacy/x", "Cookie", e.cookie(id)))
		if d.Outcome != core.Allow || d.Set[core.IdentityHeader] == "" {
			t.Fatalf("outcome %v reason %q", d.Outcome, d.Reason)
		}
		return d.Set[core.IdentityHeader]
	}
	first := header()
	calls := len(fake.RootCalls()) // the pair was opened for the first signature
	sig, err := jose.ParseSignedCompact(first, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if sig.Signatures[0].Protected.KeyID != jwk.KeyID || sig.Signatures[0].Protected.ExtraHeaders["typ"] != core.IdentityType {
		t.Fatalf("protected header %+v", sig.Signatures[0].Protected)
	}
	if _, err := sig.Verify(jwk); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		e.clock.Add(250 * time.Millisecond) // 25 seconds in all
		if header() != first {
			t.Fatal("a new header within half its life")
		}
	}
	// A minute of checks, one a second: a new header about twice, and no call to the root for any of them.
	changed := 0
	prev := first
	e.clock.Add(5 * time.Second)
	for range 60 {
		if h := header(); h != prev {
			changed++
			prev = h
		}
		e.clock.Add(time.Second)
	}
	if changed < 1 || changed > 3 {
		t.Fatalf("%d new headers in a minute", changed)
	}
	if n := len(fake.RootCalls()) - calls; n != 0 {
		t.Fatalf("%d calls to the root for the checks of a minute", n)
	}
	// The root cannot be reached: the pair is already open, so the next header is signed all the same.
	fake.Down.Store(true)
	e.clock.Add(31 * time.Second)
	if d := e.core.Check(ctx, req("GET", "/api/legacy/x", "Cookie", e.cookie(id))); d.Outcome != core.Allow || d.Set[core.IdentityHeader] == "" {
		t.Fatalf("KMS down: %+v", d)
	}
}
