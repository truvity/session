package signin_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/atoom/blocks/token"
	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
	keyv1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0038, R3: the figures are constants, held here to their inputs: CacheMaxAge at least the JWKS's max-age and the skew
// (and an edge copy for the identity header), TokenLifetime at least the longest lifetime and the skew, Lead at least
// CacheMaxAge, Retain at least TokenLifetime. R4: Bootstrap 0, Overlap 10 minutes, AtOnce and Confirm off.
func TestTheFiguresHoldTheirInputs(t *testing.T) {
	lifetime := map[string]time.Duration{signin.PurposeClientAssertion: signin.ClientAssertionLifetime, signin.PurposeIdentityHeader: core.DefaultIdentityLifetime}
	cache := map[string]time.Duration{signin.PurposeClientAssertion: signin.JWKSMaxAge + signin.ClockSkew,
		signin.PurposeIdentityHeader: signin.JWKSMaxAge + signin.EdgeCopy + signin.ClockSkew}
	want := map[string]signin.Figures{
		signin.PurposeClientAssertion: {TokenLifetime: 2 * time.Minute, CacheMaxAge: 6 * time.Minute, Lead: 10 * time.Minute, Retain: 10 * time.Minute, Overlap: 10 * time.Minute},
		signin.PurposeIdentityHeader:  {TokenLifetime: 2 * time.Minute, CacheMaxAge: 11 * time.Minute, Lead: 15 * time.Minute, Retain: 10 * time.Minute, Overlap: 10 * time.Minute},
	}
	for _, p := range signin.RingPurposes {
		f := signin.FiguresOf(p)
		if f != want[p] {
			t.Errorf("%s: %+v, the record's table says %+v", p, f, want[p])
		}
		if f.TokenLifetime < lifetime[p]+signin.ClockSkew || f.CacheMaxAge < cache[p] || f.Lead < f.CacheMaxAge || f.Retain < f.TokenLifetime {
			t.Errorf("%s: %+v does not hold its inputs", p, f)
		}
	}
	if signin.JWKSMaxAge != 300*time.Second {
		t.Fatalf("the JWKS's max-age changed (%v): change the figures with it", signin.JWKSMaxAge)
	}
	ps := signin.TokenPurposes("docs", signin.CurrentSlots{signin.PurposeIdentityHeader: signin.SlotB})
	if len(ps) != 2 || ps[0].Name != signin.PurposeClientAssertion || ps[1].Name != signin.PurposeIdentityHeader {
		t.Fatalf("purposes %+v", ps)
	}
	for _, p := range ps {
		r := p.Ring
		if r == nil || !slices.Equal(r.Slots, []string{p.Name + "-docs-a", p.Name + "-docs-b"}) || r.Bootstrap != 0 || r.Overlap != 10*time.Minute || r.AtOnce || r.Confirm {
			t.Fatalf("%s: ring %+v", p.Name, r)
		}
	}
	if ps[0].Ring.Current != "client-assertion-docs-a" || ps[1].Ring.Current != "identity-header-docs-b" {
		t.Fatalf("current %s %s", ps[0].Ring.Current, ps[1].Ring.Current)
	}
	var names []string
	for _, d := range signin.Purposes("docs") {
		names = append(names, d.Name)
	}
	if strings.Join(names, " ") != "client-assertion-docs-a client-assertion-docs-b identity-header-docs-a identity-header-docs-b" {
		t.Fatalf("key purposes %v", names)
	}
}

func TestTheSigningSlotAndKeyFlags(t *testing.T) {
	one := []string{"docs"}
	got, err := signin.ParseSigningSlots([]string{"client-assertion=b", "identity-header=a"}, one)
	if err != nil || got["docs"][signin.PurposeClientAssertion] != "b" || got["docs"][signin.PurposeIdentityHeader] != "a" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range [][]string{{"client-assertion"}, {"client-assertion=c"}, {"wrapping=a"}, {"client-assertion-a=a"},
		{"client-assertion=a", "client-assertion=b"}, {"wiki/client-assertion=a"}, {"docs/client-assertion=a", "docs/client-assertion=b"}} {
		if _, err := signin.ParseSigningSlots(bad, one); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	// Decision 0039, D5: without SITE/ a value is every site's, with it one site's, and the site's own wins.
	two, err := signin.ParseSigningSlots([]string{"client-assertion=b", "wiki/client-assertion=a", "wiki/identity-header=b"}, []string{"docs", "wiki"})
	if err != nil {
		t.Fatal(err)
	}
	if two["docs"][signin.PurposeClientAssertion] != "b" || two["wiki"][signin.PurposeClientAssertion] != "a" ||
		two["wiki"][signin.PurposeIdentityHeader] != "b" || two["docs"][signin.PurposeIdentityHeader] != "" {
		t.Fatalf("the slots of two sites: %v", two)
	}
	if err := signin.CheckKeyFlags([]string{"client-assertion-a=awskms", "identity-header-b=awskms:alias/x", "wrapping=awskms", "docs/identity-header-a=awskms"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"identity-header=awskms", "docs/identity-header=awskms"} {
		err = signin.CheckKeyFlags([]string{bad})
		if err == nil || !strings.Contains(err.Error(), "identity-header-a and identity-header-b") || !strings.Contains(err.Error(), "0038") {
			t.Fatalf("a bare purpose %q: %v", bad, err)
		}
	}
}

// Decision 0039, D6: the key port's names of the slots carry the site, with a dash, never a dot; the longest, at a site of 32
// characters, is 51 characters; and no name belongs to two sites.
func TestTheSlotNamesCarryTheSite(t *testing.T) {
	long := strings.Repeat("a", 32)
	if n := signin.Slot(signin.PurposeClientAssertion, long, signin.SlotB); len(n) != 51 || strings.Contains(n, ".") {
		t.Fatalf("the longest slot name %q (%d)", n, len(n))
	}
	seen := map[string]string{}
	for _, site := range []string{"a", "a-a", "a-b", "b", "client-assertion", "docs"} {
		for _, d := range signin.Purposes(site) {
			if other, dup := seen[d.Name]; dup {
				t.Fatalf("the name %q is the slot of %q and of %q", d.Name, other, site)
			}
			seen[d.Name] = site
		}
	}
}

// ringStand is one site's keys and store, and a clock the test moves; each instance is a replica of the node session/test,
// started with the current slots it is given, as a restart with --signing-slot would.
type ringStand struct {
	t        *testing.T
	keys     *atoomx.KeySet
	mem      *storetest.Store
	wrapping keyv1alpha1connect.KeyStoreServiceClient
	at       atomic.Int64 // the clock, Unix nanoseconds
	mu       sync.Mutex
	facts    []token.Event
}

func newRingStand(t *testing.T) *ringStand {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: signin.KeySlots("docs"), StateDir: dir, AliasPrefix: "session", Installation: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	r := &ringStand{t: t, keys: keys, mem: storetest.New(nil), wrapping: sealertest.Wrapping(t)}
	r.at.Store(time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC).UnixNano())
	return r
}

func (r *ringStand) now() time.Time          { return time.Unix(0, r.at.Load()).UTC() }
func (r *ringStand) advance(d time.Duration) { r.at.Add(int64(d)) }
func (r *ringStand) observe(_ context.Context, e token.Event) {
	if e.Action != token.EventRing {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.facts = append(r.facts, e)
}

// changes are the ring changes reported so far for a purpose, as "change:state[:reason]".
func (r *ringStand) changes(p string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.facts {
		if e.Purpose == p {
			s := e.Change + ":" + e.State
			if e.Reason != "" {
				s += ":" + e.Reason
			}
			out = append(out, s)
		}
	}
	return out
}

// replica is one instance of the node.
type replica struct {
	blocks   *sealer.Block
	client   signin.Signer
	identity signin.Signer
}

func (r *ringStand) start(current signin.CurrentSlots) *replica {
	r.t.Helper()
	items, stop := r.mem.Client()
	r.t.Cleanup(stop)
	b, err := sealertest.TokensOn(r.t, sealertest.Options{Keys: r.keys, Purposes: signin.TokenPurposes("docs", current), Items: items, Wrapping: r.wrapping,
		Observe: r.observe, Clock: r.now})
	if err != nil {
		r.t.Fatal(err)
	}
	c, i, err := signin.Signers(b.Tokens)
	if err != nil {
		r.t.Fatal(err)
	}
	return &replica{blocks: b, client: c, identity: i}
}

// slotKid is the kid of the key a slot holds: the key port's key_id.
func (r *ringStand) slotKid(p, letter string) string {
	r.t.Helper()
	sp := signin.Slot(p, "docs", letter)
	res, err := r.keys.For(sp).PublicKey(context.Background(), connect.NewRequest(&keyv1.PublicKeyRequest{Purpose: sp}))
	if err != nil {
		r.t.Fatal(err)
	}
	return res.Msg.GetKeyId()
}

// slotJWK is the public key a slot holds, as a JWK with its kid: what a deployment registers at an inline-key issuer.
func (r *ringStand) slotJWK(p, letter string) jose.JSONWebKey {
	r.t.Helper()
	sp := signin.Slot(p, "docs", letter)
	res, err := r.keys.For(sp).PublicKey(context.Background(), connect.NewRequest(&keyv1.PublicKeyRequest{Purpose: sp}))
	if err != nil {
		r.t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(res.Msg.GetSpkiDer())
	if err != nil {
		r.t.Fatal(err)
	}
	return jose.JSONWebKey{Key: pub, KeyID: res.Msg.GetKeyId(), Algorithm: "ES256", Use: "sig"}
}

// signedKid signs with the signer and answers the kid of the header.
func signedKid(t *testing.T, s signin.Signer) string {
	t.Helper()
	jws, err := s.Sign(context.Background(), map[string]any{"sub": "alice"})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := jose.ParseSignedCompact(jws, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	return sig.Signatures[0].Protected.KeyID
}

// keySet is the JWKS of both rings, as /_session/jwks serves it.
func keySet(t *testing.T, r *replica) jose.JSONWebKeySet {
	t.Helper()
	res, err := r.client.Tokens.KeySet(context.Background(), connect.NewRequest(&tokenv1.KeySetRequest{Purposes: signin.RingPurposes}))
	if err != nil {
		t.Fatal(err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(res.Msg.GetJwksJson(), &set); err != nil {
		t.Fatal(err)
	}
	return set
}

func kids(set jose.JSONWebKeySet) []string {
	var out []string
	for _, k := range set.Keys {
		out = append(out, k.KeyID)
	}
	return out
}

func reconcile(t *testing.T, r *replica) {
	t.Helper()
	if _, err := r.client.Tokens.Reconcile(context.Background(), connect.NewRequest(&tokenv1.ReconcileRequest{})); err != nil {
		t.Fatal(err)
	}
}

// The migration (decision 0038): the first start on a store with no ring makes the current slot's key active by the shortcut,
// with the kid it had before, and publishes no key of the spare slot until its slot is current.
func TestAMigrationOntoAnEmptyRingKeepsTheKid(t *testing.T) {
	r := newRingStand(t)
	a := r.start(nil)
	for _, p := range signin.RingPurposes {
		if got := r.changes(p); !slices.Equal(got, []string{"joined:active:shortcut"}) {
			t.Fatalf("%s: %v", p, got)
		}
	}
	ca, ia := r.slotKid(signin.PurposeClientAssertion, "a"), r.slotKid(signin.PurposeIdentityHeader, "a")
	if got := kids(keySet(t, a)); !slices.Equal(got, []string{ca, ia}) {
		t.Fatalf("JWKS %v, want the a slots' keys %s %s", got, ca, ia)
	}
	if signedKid(t, a.client) != ca || signedKid(t, a.identity) != ia {
		t.Fatal("the migration changed a kid")
	}
	if jwk, err := a.identity.JWK(context.Background()); err != nil || jwk.KeyID != ia {
		t.Fatalf("JWK %v %v", jwk.KeyID, err)
	}
	// A restart with no key change finds the keys active: nothing changes.
	r.start(nil)
	if got := r.changes(signin.PurposeIdentityHeader); len(got) != 1 {
		t.Fatalf("a restart changed the ring: %v", got)
	}
	if !slices.Contains(r.mem.Keys(), "test/token-ring/client-assertion") || !slices.Contains(r.mem.Keys(), "test/token-ring/identity-header") {
		t.Fatalf("the rings are not in the store under test/token-ring/: %v", r.mem.Keys())
	}
}

// A scheduled rotation (R2 B): a restart with the spare slot current publishes the new key for Lead while the old key signs, then
// signs with the new key; the old key stays in the JWKS for Overlap and Retain, then leaves it. A header signed by the old key
// verifies against the JWKS until it expires; the Reconcile loop moves an idle ring.
func TestARotationToTheSpareSlot(t *testing.T) {
	for _, p := range signin.RingPurposes {
		t.Run(p, func(t *testing.T) {
			r := newRingStand(t)
			old := r.start(nil)
			signer := func(rp *replica) signin.Signer {
				if p == signin.PurposeClientAssertion {
					return rp.client
				}
				return rp.identity
			}
			ka, kb := r.slotKid(p, "a"), r.slotKid(p, "b")
			oldToken, err := signer(old).Sign(context.Background(), map[string]any{"sub": "alice"})
			if err != nil {
				t.Fatal(err)
			}
			f := signin.FiguresOf(p)
			// The rolling restart onto b: both replicas run, one of each release.
			r.advance(time.Minute)
			next := r.start(signin.CurrentSlots{p: signin.SlotB})
			published := func(rp *replica) []string {
				var out []string
				for _, k := range kids(keySet(t, rp)) {
					if k == ka || k == kb {
						out = append(out, k)
					}
				}
				return out
			}
			if got := published(next); !slices.Equal(got, []string{ka, kb}) {
				t.Fatalf("after the restart: JWKS %v", got)
			}
			if signedKid(t, signer(next)) != ka || signedKid(t, signer(old)) != ka {
				t.Fatal("the new key signs before its lead")
			}
			r.advance(f.Lead - time.Second)
			if signedKid(t, signer(next)) != ka {
				t.Fatal("the new key signs before its lead")
			}
			r.advance(time.Second)
			reconcile(t, next) // the loop of an idle site
			if signedKid(t, signer(next)) != kb {
				t.Fatal("the new key does not sign after its lead")
			}
			// The old replica still signs with the old key during the overlap: its current slot is a.
			if signedKid(t, signer(old)) != ka {
				t.Fatal("the old replica stopped signing with its key inside the overlap")
			}
			r.advance(f.Overlap)
			reconcile(t, next)
			if got := published(next); !slices.Equal(got, []string{ka, kb}) {
				t.Fatalf("retiring: JWKS %v", got)
			}
			// After the overlap the old replica signs with the node's active key, b, until it is replaced.
			if signedKid(t, signer(old)) != kb {
				t.Fatal("the old replica signs with a retired key")
			}
			// The header the old key signed verifies against the JWKS fetched now (an app's view), until it expires.
			if p == signin.PurposeIdentityHeader {
				set := keySet(t, next)
				sig, err := jose.ParseSignedCompact(oldToken, []jose.SignatureAlgorithm{jose.ES256})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := sig.Verify(set.Key(ka)[0]); err != nil {
					t.Fatalf("the old header does not verify against the JWKS: %v", err)
				}
			}
			r.advance(f.Retain)
			reconcile(t, next)
			if got := published(next); !slices.Equal(got, []string{kb}) {
				t.Fatalf("after Retain: JWKS %v", got)
			}
			want := []string{"joined:active:shortcut", "joined:pre_published", "activated:active", "retired:retiring", "dropped:dropped"}
			if got := r.changes(p); !slices.Equal(got, want) {
				t.Fatalf("changes %v, want %v (one fact for each change, whichever replica made it)", got, want)
			}
			// The dropped key never joins again, whatever a replica's slots hold.
			r.start(nil)
			if signedKid(t, signer(next)) != kb || slices.Contains(published(next), ka) {
				t.Fatal("a dropped key came back")
			}
		})
	}
}

// A compromise (R2 B): restart onto the spare slot, then revoke the compromised kid. The revocation leaves no key active, so the
// new key becomes active by the shortcut at the next call: no gap, no wait for Lead. The revoked key signs no more, at once, on
// every replica.
func TestACompromiseIsSwitchThenRevokeWithNoGap(t *testing.T) {
	r := newRingStand(t)
	old := r.start(nil)
	p := signin.PurposeIdentityHeader
	ka, kb := r.slotKid(p, "a"), r.slotKid(p, "b")
	next := r.start(signin.CurrentSlots{p: signin.SlotB})
	if signedKid(t, next.identity) != ka {
		t.Fatal("the spare key signs before its lead")
	}
	res, err := next.identity.Tokens.Revoke(context.Background(), connect.NewRequest(&tokenv1.RevokeRequest{Purpose: p, Kid: ka}))
	if err != nil || !res.Msg.GetChanged() {
		t.Fatalf("revoke: %v", err)
	}
	if signedKid(t, next.identity) != kb || signedKid(t, old.identity) != kb {
		t.Fatal("a gap after the revocation, or the revoked key still signs")
	}
	if got := kids(keySet(t, next)); slices.Contains(got, ka) {
		t.Fatalf("the revoked key is published: %v", got)
	}
	if got := r.changes(p); !slices.Contains(got, "revoked:revoked") || !slices.Contains(got, "activated:active:shortcut") {
		t.Fatalf("changes %v", got)
	}
	// A revoke of a kid the ring does not hold is recorded, so that the key never joins; a second revoke changes nothing.
	res, err = next.identity.Tokens.Revoke(context.Background(), connect.NewRequest(&tokenv1.RevokeRequest{Purpose: p, Kid: "kid-not-yet-seen"}))
	if err != nil || !res.Msg.GetChanged() {
		t.Fatalf("revoke of an unknown kid: %v", err)
	}
	if res, err = next.identity.Tokens.Revoke(context.Background(), connect.NewRequest(&tokenv1.RevokeRequest{Purpose: p, Kid: ka})); err != nil || res.Msg.GetChanged() {
		t.Fatalf("a second revoke: %v", err)
	}
	// Revoking first and restarting second also works, with a gap: nothing signs until the restart.
	r2 := newRingStand(t)
	only := r2.start(nil)
	if _, err := only.client.Tokens.Revoke(context.Background(), connect.NewRequest(&tokenv1.RevokeRequest{Purpose: signin.PurposeClientAssertion,
		Kid: r2.slotKid(signin.PurposeClientAssertion, "a")})); err != nil {
		t.Fatal(err)
	}
	_, err = only.client.Sign(context.Background(), map[string]any{"sub": "x"})
	if reason, _ := refusal.Reason(err); connect.CodeOf(err) != connect.CodeUnavailable || reason != token.ReasonNotActive {
		t.Fatalf("a revoked key with no other: %v", err)
	}
	r2.start(signin.CurrentSlots{signin.PurposeClientAssertion: signin.SlotB})
	if signedKid(t, only.client) != r2.slotKid(signin.PurposeClientAssertion, "b") {
		t.Fatal("the restart onto the spare slot does not sign")
	}
}

// A ring that cannot be read fails every signature and key set closed: unavailable, reason ring.
func TestARingThatCannotBeReadFailsClosed(t *testing.T) {
	r := newRingStand(t)
	a := r.start(nil)
	r.mem.Down.Store(true)
	for _, s := range []signin.Signer{a.client, a.identity} {
		_, err := s.Sign(context.Background(), map[string]any{"sub": "alice"})
		if reason, _ := refusal.Reason(err); connect.CodeOf(err) != connect.CodeUnavailable || reason != token.ReasonRing {
			t.Fatalf("%s: %v", s.Purpose, err)
		}
	}
	if _, err := a.client.Tokens.KeySet(context.Background(), connect.NewRequest(&tokenv1.KeySetRequest{})); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("key set: %v", err)
	}
}

// R6 A: /_session/jwks is served from a copy at most JWKSCopyAge old. A revocation leaves the served JWKS within that time; a key
// set that cannot be read is a 503, never an older copy.
func TestTheJWKSCopyIsAtMostTenSecondsOld(t *testing.T) {
	r := newRingStand(t)
	a := r.start(nil)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	c, err := core.New(core.Options{Items: items, Seal: a.blocks.Sealer, Audit: &events{}, Rules: core.Rules{Site: "docs", Host: "docs.example.test",
		Issuers: []core.SiteIssuer{{ID: "corp", Identifier: "x"}}, Routes: []core.Route{{Prefix: "/", Mode: core.ModeSession}}}})
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeIssuer(t, false, http.StatusOK)
	h, err := signin.New(context.Background(), signin.Options{Core: c, Issuers: []signin.Issuer{{ID: "corp", Label: "Corp", URL: fake.srv.URL,
		ClientID: "session-docs"}}, Signer: a.client, Identity: &a.identity, Now: r.now})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	served := func() (int, []string, string) {
		reads := r.mem.LinearGets.Load()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://docs.example.test"+core.PathJWKS, nil))
		var set jose.JSONWebKeySet
		_ = json.Unmarshal(w.Body.Bytes(), &set)
		read := "copy"
		if r.mem.LinearGets.Load() != reads {
			read = "ring"
		}
		return w.Code, kids(set), read
	}
	ia := r.slotKid(signin.PurposeIdentityHeader, "a")
	code, got, read := served()
	if code != http.StatusOK || !slices.Contains(got, ia) || read != "ring" {
		t.Fatalf("%d %v %s", code, got, read)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://docs.example.test"+core.PathJWKS, nil))
	if w.Header().Get("Cache-Control") != "max-age=300" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", w.Header())
	}
	if _, err := a.identity.Tokens.Revoke(context.Background(), connect.NewRequest(&tokenv1.RevokeRequest{Purpose: signin.PurposeIdentityHeader, Kid: ia})); err != nil {
		t.Fatal(err)
	}
	r.advance(signin.JWKSCopyAge - time.Millisecond)
	if _, got, read = served(); !slices.Contains(got, ia) || read != "copy" {
		t.Fatalf("inside the copy's age: %v %s", got, read)
	}
	r.advance(time.Millisecond)
	if _, got, read = served(); slices.Contains(got, ia) || read != "ring" {
		t.Fatalf("the revoked key is served after %v: %v %s", signin.JWKSCopyAge, got, read)
	}
	// A copy is never served past its age, even when the key set cannot be read.
	r.advance(signin.JWKSCopyAge)
	r.mem.Down.Store(true)
	if code, _, _ = served(); code != http.StatusServiceUnavailable {
		t.Fatalf("a ring that cannot be read: %d", code)
	}
}
