package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/signin"
)

// Decision 0050's interim (`--key SLOT=none`, a ring with no spare slot) is retired by decision 0052, and its flags are refused
// (TestTheRetiredSlotFlagsAreRefused). What stays true of a ring with one key is tested here: a site started on wrapped rings signs
// with one key of each purpose, publishes it, and a revocation of the only key stops the purpose until the minter replaces it.

func startOneSite(t *testing.T) *app {
	t.Helper()
	issuer := discovery(t)
	a, err := installation(t, map[string]string{"site-docs": siteFile("docs", "docs.example.test", issuer, "")}, "--site", "docs", "--installation", "vendor")
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 || len(a.sites) != 1 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	return a
}

// A site on wrapped rings starts, signs, and publishes the keys of the two rings; each ring's key is a generation of the minter.
func TestASiteOnWrappedRingsSignsAndPublishesItsKeys(t *testing.T) {
	a := startOneSite(t)
	s := a.sites[0]
	ctx := context.Background()

	res, err := s.ident.Tokens.Ring(ctx, connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	rings := res.Msg.GetRings()
	if len(rings) != 2 {
		t.Fatalf("%d rings", len(rings))
	}
	for i, want := range []string{signin.PurposeClientAssertion, signin.PurposeIdentityHeader} {
		r := rings[i]
		if r.GetPurpose() != want || len(r.GetKeys()) == 0 || r.GetSigningKid() == "" || r.GetKeys()[0].GetSource() != tokenv1.KeySource_KEY_SOURCE_WRAPPED_PAIR ||
			r.GetKeys()[0].GetState() != tokenv1.KeyState_KEY_STATE_ACTIVE {
			t.Fatalf("ring %s: %v", r.GetPurpose(), r.GetKeys())
		}
	}

	// The JWKS lists the keys of both rings.
	rec := httptest.NewRecorder()
	s.handler(true).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, core.PathJWKS, nil))
	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &jwks) != nil || len(jwks.Keys) < 2 {
		t.Fatalf("jwks %d: %s", rec.Code, rec.Body.String())
	}

	// Both purposes sign, and the signature verifies under the key the ring signs with.
	for _, sg := range []signin.Signer{s.signer, s.ident} {
		tok, err := sg.Sign(ctx, map[string]any{"sub": "x"})
		if err != nil {
			t.Fatalf("sign %s: %v", sg.Purpose, err)
		}
		jwk, err := sg.JWK(ctx)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parsed.Verify(jwk.Public()); err != nil || parsed.Signatures[0].Header.KeyID != jwk.KeyID {
			t.Fatalf("%s: verify: %v", sg.Purpose, err)
		}
	}
}

// Revoking the key a purpose signs with leaves it with no signing key until `session mint` replaces the pair: the site stops signing
// the purpose, and the other purpose's ring is another.
func TestRevokingTheKeyOfAPurposeStopsItSigningUntilTheMinterReplacesIt(t *testing.T) {
	a := startOneSite(t)
	s := a.sites[0]
	ctx := context.Background()
	jwk, err := s.ident.JWK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := ringRevoke(ctx, s.ident.Tokens, signin.PurposeIdentityHeader, jwk.KeyID, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ident.Sign(ctx, map[string]any{"sub": "x"}); err == nil {
		t.Fatal("the identity header is signed with no key")
	}
	if _, err := s.signer.Sign(ctx, map[string]any{"sub": "x"}); err != nil {
		t.Fatalf("the client assertion's ring is another: %v", err)
	}
}
