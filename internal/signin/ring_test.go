package signin_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0038, R3, as decision 0052 keeps it: the figures are constants, held here to their inputs: CacheMaxAge at least the JWKS's
// max-age and the skew (and an edge copy for the identity header), TokenLifetime at least the longest lifetime and the skew, Lead at
// least CacheMaxAge, Retain at least TokenLifetime. Overlap is atoom's default for a wrapped ring: none.
func TestTheFiguresHoldTheirInputs(t *testing.T) {
	lifetime := map[string]time.Duration{signin.PurposeClientAssertion: signin.ClientAssertionLifetime, signin.PurposeIdentityHeader: core.DefaultIdentityLifetime}
	cache := map[string]time.Duration{signin.PurposeClientAssertion: signin.JWKSMaxAge + signin.ClockSkew,
		signin.PurposeIdentityHeader: signin.JWKSMaxAge + signin.EdgeCopy + signin.ClockSkew}
	want := map[string]signin.Figures{
		signin.PurposeClientAssertion: {TokenLifetime: 2 * time.Minute, CacheMaxAge: 6 * time.Minute, Lead: 10 * time.Minute, Retain: 10 * time.Minute},
		signin.PurposeIdentityHeader:  {TokenLifetime: 2 * time.Minute, CacheMaxAge: 11 * time.Minute, Lead: 15 * time.Minute, Retain: 10 * time.Minute},
	}
	for _, p := range signin.RingPurposes {
		f := signin.FiguresOf(p)
		if f != want[p] {
			t.Errorf("%s: %+v, the record's table says %+v", p, f, want[p])
		}
		if f.TokenLifetime < lifetime[p]+signin.ClockSkew || f.CacheMaxAge < cache[p] || f.Lead < f.CacheMaxAge || f.Retain < f.TokenLifetime {
			t.Errorf("%s: %+v does not hold its inputs", p, f)
		}
		if f.Lead > signin.MintAhead || f.TokenLifetime >= signin.Interval {
			t.Errorf("%s: %+v does not fit the interval %v and the mint-ahead %v", p, f, signin.Interval, signin.MintAhead)
		}
	}
	if signin.JWKSMaxAge != 300*time.Second {
		t.Fatalf("the JWKS's max-age changed (%v): change the figures with it", signin.JWKSMaxAge)
	}
	// Decision 0052: a generation lasts a day; the next is made just under a day ahead (atoom wants the mint-ahead below the interval).
	if signin.Interval != 24*time.Hour || signin.MintAhead != 23*time.Hour {
		t.Fatalf("interval %v mint-ahead %v", signin.Interval, signin.MintAhead)
	}
	ps := signin.WrappedPurposes("docs", "root-docs", true, false)
	if len(ps) != 2 || ps[0].Name != signin.PurposeClientAssertion || ps[1].Name != signin.PurposeIdentityHeader {
		t.Fatalf("purposes %+v", ps)
	}
	for _, p := range ps {
		r := p.Ring
		if r == nil || len(r.Slots) != 0 || r.Current != "" || r.Bootstrap != 0 || r.Overlap != 0 || r.AtOnce || r.Confirm || r.Wrapped == nil || p.Class != token.ClassWorking {
			t.Fatalf("%s: ring %+v", p.Name, r)
		}
	}
}

// Decision 0039, D6: the key port's name of an anchor key carries the site, with a dash, never a dot; the longest, at a site of 32
// characters, is 51 characters; and no name belongs to two sites.
func TestTheAnchorNamesCarryTheSite(t *testing.T) {
	long := strings.Repeat("a", 32)
	if n := signin.AnchorPurpose(long); len(n) != 51 || strings.Contains(n, ".") {
		t.Fatalf("the longest anchor name %q (%d)", n, len(n))
	}
	seen := map[string]string{}
	for _, site := range []string{"a", "a-a", "a-b", "b", "client-assertion", "docs"} {
		for _, d := range signin.Purposes(site) {
			if other, dup := seen[d.Name]; dup {
				t.Fatalf("the name %q is the key of %q and of %q", d.Name, other, site)
			}
			seen[d.Name] = site
		}
	}
}

// ringStand is one site's root, store and wrapping key, and a clock the test moves. The minter runs when the test says (mint, as
// `session mint` does); each replica is a server of the node session/test.
type ringStand struct {
	t        *testing.T
	root     *sealertest.Root
	mem      *storetest.Store
	wrapping keyv1alpha1connect.KeyStoreServiceClient
	at       atomic.Int64 // the clock, Unix nanoseconds
	mu       sync.Mutex
	facts    []token.Event
}

func newRingStand(t *testing.T) *ringStand {
	t.Helper()
	r := &ringStand{t: t, root: sealertest.NewRoot(t), mem: storetest.New(nil), wrapping: sealertest.Wrapping(t)}
	// Generations are the days of the clock (atoom's interval is aligned to it), and the next one is made from an hour into the day (the
	// mint-ahead is 23 hours): half past midnight is a time with the one generation, so that a test sees the next one made.
	r.at.Store(day0.Add(30 * time.Minute).UnixNano())
	return r
}

// day0 is the midnight that starts the first generation of the tests.
var day0 = time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

func (r *ringStand) now() time.Time          { return time.Unix(0, r.at.Load()).UTC() }
func (r *ringStand) advance(d time.Duration) { r.at.Add(int64(d)) }

// goTo moves the clock to a time of the nth day after day0.
func (r *ringStand) goTo(day int, d time.Duration) {
	r.at.Store(day0.AddDate(0, 0, day).Add(d).UnixNano())
}

func (r *ringStand) observe(_ context.Context, e token.Event) {
	if e.Action != token.EventRing {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.facts = append(r.facts, e)
}

// changes are the ring changes the servers reported so far for a purpose, as "change:state[:reason]".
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

// mint is one run of `session mint` at the clock: the generations that are due are made.
func (r *ringStand) mint() {
	r.t.Helper()
	items, stop := r.mem.Client()
	r.t.Cleanup(stop)
	r.root.Mint(r.t, sealertest.Site, items, sealertest.Purposes(sealertest.Site, true, false), r.now)
}

// replica is one server of the node.
type replica struct {
	blocks   *sealer.Block
	client   signin.Signer
	identity signin.Signer
}

func (r *ringStand) start() *replica {
	r.t.Helper()
	items, stop := r.mem.Client()
	r.t.Cleanup(stop)
	b, wrapped, err := sealertest.Both(r.t, sealertest.Options{Purposes: sealertest.Purposes(sealertest.Site, true, false), Items: items, Wrapping: r.wrapping,
		Root: r.root, Observe: r.observe, Clock: r.now, NoMint: true})
	if err != nil {
		r.t.Fatal(err)
	}
	c, i, err := signin.Signers(wrapped)
	if err != nil {
		r.t.Fatal(err)
	}
	return &replica{blocks: b, client: c, identity: i}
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

// ringKids are the kids a purpose's ring holds, in the ring's order.
func ringKids(t *testing.T, r *replica, p string) []string {
	t.Helper()
	res, err := r.client.Tokens.Ring(context.Background(), connect.NewRequest(&tokenv1.RingRequest{Purposes: []string{p}}))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range res.Msg.GetRings()[0].GetKeys() {
		out = append(out, k.GetKid())
	}
	return out
}

// The first run of the minter makes the first generation of each ring; a server then signs with it at once, and the key set holds
// one key for each purpose. A second run changes nothing.
func TestTheMinterMakesTheFirstGenerationAndARunIsIdempotent(t *testing.T) {
	r := newRingStand(t)
	r.mint()
	a := r.start()
	set := keySet(t, a)
	if len(set.Keys) != 2 {
		t.Fatalf("JWKS %v", kids(set))
	}
	ca, ia := signedKid(t, a.client), signedKid(t, a.identity)
	if ca == ia || !slices.Contains(kids(set), ca) || !slices.Contains(kids(set), ia) {
		t.Fatalf("signed with %s %s, JWKS %v", ca, ia, kids(set))
	}
	r.mint()
	if got := kids(keySet(t, a)); !slices.Equal(got, kids(set)) {
		t.Fatalf("a second run of the minter changed the key set: %v then %v", kids(set), got)
	}
	b := r.start()
	if signedKid(t, b.client) != ca || signedKid(t, b.identity) != ia {
		t.Fatal("a restart changed a kid")
	}
	if !slices.Contains(r.mem.Keys(), "test/token-ring-wrapped/client-assertion") || !slices.Contains(r.mem.Keys(), "test/token-ring-wrapped/identity-header") {
		t.Fatalf("the rings are not in the store under test/token-ring-wrapped/: %v", r.mem.Keys())
	}
}

// A server with no generation to sign with refuses, and does not make one: it holds no right to.
func TestAServerDoesNotMakeAGeneration(t *testing.T) {
	r := newRingStand(t)
	a := r.start()
	_, err := a.identity.Sign(context.Background(), map[string]any{"sub": "alice"})
	if connect.CodeOf(err) == 0 || err == nil {
		t.Fatalf("a server with no generation signed: %v", err)
	}
	if len(r.root.KMS.RootCalls()) != 0 {
		t.Fatalf("a server called the root: %+v", r.root.KMS.RootCalls())
	}
}

// The rotation is a day: a minter run mint-ahead before the next generation starts publishes its key, the old key signs until the
// day ends, then the new one signs, the old stays in the key set for Retain, and then leaves it. A header signed by the old key
// verifies against the key set fetched after the rotation.
func TestARotationIsADayWithTheNextKeyPublishedAhead(t *testing.T) {
	for _, p := range signin.RingPurposes {
		t.Run(p, func(t *testing.T) {
			r := newRingStand(t)
			r.mint()
			a := r.start()
			signer := func(rp *replica) signin.Signer {
				if p == signin.PurposeClientAssertion {
					return rp.client
				}
				return rp.identity
			}
			f := signin.FiguresOf(p)
			oldToken, err := signer(a).Sign(context.Background(), map[string]any{"sub": "alice"})
			if err != nil {
				t.Fatal(err)
			}
			first := signedKid(t, signer(a))
			if got := ringKids(t, a, p); !slices.Equal(got, []string{first}) {
				t.Fatalf("one generation: %v", got)
			}
			// An hour into the day, a mint-ahead before it ends: the minter makes the next generation, and its key is published, not signing.
			r.goTo(0, signin.Interval-signin.MintAhead+time.Minute)
			r.mint()
			got := ringKids(t, a, p)
			if len(got) != 2 || got[0] != first {
				t.Fatalf("after the minter's run: %v", got)
			}
			second := got[1]
			if signedKid(t, signer(a)) != first {
				t.Fatal("the next key signs before its generation starts")
			}
			if set := kids(keySet(t, a)); !slices.Contains(set, first) || !slices.Contains(set, second) {
				t.Fatalf("JWKS %v lacks a key of the ring %v", set, got)
			}
			// The day ends: the new key signs, the old one stays published for Retain.
			r.goTo(1, 5*time.Minute)
			if signedKid(t, signer(a)) != second {
				t.Fatal("the next generation does not sign after its start")
			}
			if set := kids(keySet(t, a)); !slices.Contains(set, first) || !slices.Contains(set, second) {
				t.Fatalf("JWKS after the switch %v", set)
			}
			if p == signin.PurposeIdentityHeader {
				sig, err := jose.ParseSignedCompact(oldToken, []jose.SignatureAlgorithm{jose.ES256})
				if err != nil {
					t.Fatal(err)
				}
				set := keySet(t, a)
				if keys := set.Key(first); len(keys) != 1 {
					t.Fatalf("the old key is not published: %v", kids(set))
				} else if _, err := sig.Verify(keys[0]); err != nil {
					t.Fatalf("the old header does not verify against the JWKS: %v", err)
				}
			}
			r.goTo(1, f.Retain+5*time.Minute)
			if set := kids(keySet(t, a)); slices.Contains(set, first) {
				t.Fatalf("after Retain the old key is still published: %v", set)
			}
		})
	}
}

// A compromise: revoke the compromised kid (`session ring revoke`), then run the minter (`session mint`) again. The revoked key leaves
// the key set and signs no more, at once, on every replica; the next generation is published but has not started, so nothing signs
// until the minter replaces the revoked pair under the same generation, which then signs at once (atoom's shortcut): a gap of the
// time between the two commands, not of a day. The revocation goes through the seal block of the wrapped pairs, which the token
// server alone calls.
func TestACompromiseIsRevokedThenReplacedByTheMinter(t *testing.T) {
	r := newRingStand(t)
	r.mint()
	one, two := r.start(), r.start()
	p := signin.PurposeIdentityHeader
	first := signedKid(t, one.identity)
	res, err := one.identity.Tokens.Revoke(context.Background(), connect.NewRequest(&tokenv1.RevokeRequest{Purpose: p, Kid: first}))
	if err != nil || !res.Msg.GetChanged() {
		t.Fatalf("revoke: %v", err)
	}
	for _, rp := range []*replica{one, two} {
		_, err := rp.identity.Sign(context.Background(), map[string]any{"sub": "alice"})
		if connect.CodeOf(err) != connect.CodeUnavailable {
			t.Fatalf("the revoked key, or no refusal, after the revocation: %v", err)
		}
	}
	if set := kids(keySet(t, one)); slices.Contains(set, first) {
		t.Fatalf("the revoked key is published: %v", set)
	}
	if got := r.changes(p); !slices.Contains(got, "revoked:revoked") {
		t.Fatalf("changes %v", got)
	}
	// The minter makes the replacement pair under the same generation: every replica signs with it at once, and the other purpose's
	// key did not change.
	other := signedKid(t, one.client)
	r.mint()
	for _, rp := range []*replica{one, two} {
		if k := signedKid(t, rp.identity); k == first {
			t.Fatal("the revoked key signs again")
		}
	}
	if signedKid(t, one.client) != other {
		t.Fatal("a revocation of one purpose changed the other's key")
	}
	if set := kids(keySet(t, one)); slices.Contains(set, first) {
		t.Fatalf("the revoked key is published again: %v", set)
	}
	// A second revoke changes nothing.
	if res, err = one.identity.Tokens.Revoke(context.Background(), connect.NewRequest(&tokenv1.RevokeRequest{Purpose: p, Kid: first})); err != nil || res.Msg.GetChanged() {
		t.Fatalf("a second revoke: %v", err)
	}
}

// A ring that cannot be read fails every signature and key set closed: unavailable, reason ring.
func TestARingThatCannotBeReadFailsClosed(t *testing.T) {
	r := newRingStand(t)
	r.mint()
	a := r.start()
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

// jwksHandler is the sign-in handler of a replica, with the signers it is given.
func jwksHandler(t *testing.T, r *ringStand, a *replica, client, identity signin.Signer) *http.ServeMux {
	t.Helper()
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	c, err := core.New(core.Options{Items: items, Seal: a.blocks.Sealer, Audit: &events{}, Rules: core.Rules{Site: "docs", Host: "docs.example.test",
		Issuers: []core.SiteIssuer{{ID: "corp", Identifier: "x"}}, Routes: []core.Route{{Prefix: "/", Mode: core.ModeSession}}}})
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeIssuer(t, false, http.StatusOK)
	h, err := signin.New(context.Background(), signin.Options{Core: c, Issuers: []signin.Issuer{{ID: "corp", Label: "Corp", URL: fake.srv.URL,
		ClientID: "session-docs"}}, Signer: client, Identity: &identity, Now: r.now})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

// R6 A: /_session/jwks is served from a copy at most JWKSCopyAge old. A revocation leaves the served JWKS within that time; a key
// set that cannot be read is a 503, never an older copy.
func TestTheJWKSCopyIsAtMostTenSecondsOld(t *testing.T) {
	r := newRingStand(t)
	r.mint()
	a := r.start()
	mux := jwksHandler(t, r, a, a.client, a.identity)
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
	// A next generation is published, so that revoking the signing key leaves another to sign: the served copy then differs.
	r.advance(signin.Interval - signin.MintAhead + time.Minute)
	r.mint()
	ia := signedKid(t, a.identity)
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

// Decision 0052, "the switch": the keys of the retired slots are published for one release as host keys, beside the ring's, so that an
// issuer that read the old key set still verifies. They sign nothing, and a kid that is both is published once.
func TestTheKeysOfTheRetiredSlotsArePublishedBesideTheRing(t *testing.T) {
	r := newRingStand(t)
	r.mint()
	a := r.start()
	pub, err := a.identity.JWK(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	retired, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // any P-256 key stands for the key a retired slot held
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&retired.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	host := []*tokenv1.HostKey{{Kid: "retired-slot-key", Algorithm: "ES256", SpkiDer: spki}}
	client, identity := a.client, a.identity
	client.HostKeys, identity.HostKeys = host, host
	mux := jwksHandler(t, r, a, client, identity)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://docs.example.test"+core.PathJWKS, nil))
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(w.Body.Bytes(), &set); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%d %v", w.Code, err)
	}
	got := kids(set)
	if !slices.Contains(got, "retired-slot-key") || !slices.Contains(got, pub.KeyID) {
		t.Fatalf("JWKS %v lacks the retired key or the ring's", got)
	}
	seen := map[string]int{}
	for _, k := range got {
		seen[k]++
		if seen[k] > 1 {
			t.Fatalf("the kid %s is published twice: %v", k, got)
		}
	}
	if kid := signedKid(t, identity); kid == "retired-slot-key" {
		t.Fatal("a host key signed")
	}
}
