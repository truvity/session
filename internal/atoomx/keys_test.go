package atoomx_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/atoom/key/awskms"
	keyv1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/keyid"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// The one key purpose of the key port that carries a signing key is the anchor client assertion of a site (decision 0052): the
// wrapped rings hold their keys in the store, wrapped under the root.
var caSlot = signin.AnchorPurpose("docs")

func TestKeyChoicesNameADriverForTheAnchorKey(t *testing.T) {
	got, err := atoomx.ParseKeyChoices([]string{
		"client-assertion-a=awskms:arn:aws:kms:eu-west-1:111122223333:key/00000001-0000-4000-8000-000000000000",
	}, signin.KeySlots("docs"))
	if err != nil {
		t.Fatal(err)
	}
	if c := got[caSlot]; c.Driver != atoomx.DriverAWSKMS || c.Key != "arn:aws:kms:eu-west-1:111122223333:key/00000001-0000-4000-8000-000000000000" {
		t.Fatalf("client-assertion %+v", c)
	}
	// A purpose no value names is on the software driver.
	got, err = atoomx.ParseKeyChoices(nil, signin.KeySlots("docs"))
	if err != nil {
		t.Fatal(err)
	}
	if got[caSlot].Driver != atoomx.DriverSoftware {
		t.Fatalf("choices %+v", got)
	}
	for _, bad := range [][]string{
		{"client-assertion"},
		{"=awskms"},
		{"client-assertion-a="},
		{"session-record=awskms"},
		{"client-assertion-a=vault"},
		{"client-assertion-a=software:x"},
		{"client-assertion-a=awskms:"},
		{"client-assertion-a=awskms", "client-assertion-a=software"},
		{"client-assertion=awskms"},  // a ring purpose: wrapped, no key of the key port
		{"identity-header-a=awskms"}, // retired by decision 0052
		{"client-assertion-b=awskms"},
		{"client-assertion-a=none"}, // --key SLOT=none is gone with the spare slot
	} {
		if _, err := atoomx.ParseKeyChoices(bad, signin.KeySlots("docs")); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func keyDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // G302: a directory needs its x bit; the key driver wants it private
		t.Fatal(err)
	}
	return d
}

func open(t *testing.T, fake *kmstest.KMS, values []string, stateDir string) (*atoomx.KeySet, error) {
	t.Helper()
	choices, err := atoomx.ParseKeyChoices(values, signin.KeySlots("docs"))
	if err != nil {
		t.Fatal(err)
	}
	ks, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: signin.KeySlots("docs"), Choices: choices, StateDir: stateDir,
		AliasPrefix: "session", Installation: "docs", KMS: func() (awskms.API, error) {
			if fake == nil {
				t.Fatal("the KMS client was asked for, with no purpose on AWS KMS")
			}
			return fake, nil
		}})
	if err == nil {
		t.Cleanup(ks.Stop)
	}
	return ks, err
}

// signers starts the seal and token blocks over the key set, as session serve does for a site on an anchor client-assertion key: the
// client assertion on the anchor key, the identity header on a wrapped ring. It returns the two signers. The error is the start's.
func signers(t *testing.T, ks *atoomx.KeySet) (client, identity signin.Signer, err error) {
	t.Helper()
	purposes := append(signin.AnchorPurposes("docs", true, true), sealertest.Purposes("docs", true, true)...)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	b, wrapped, err := sealertest.Both(t, sealertest.Options{Keys: ks, Purposes: purposes, Items: items, Site: "docs"})
	if err != nil {
		return signin.Signer{}, signin.Signer{}, err
	}
	return signin.SignersOf(b.Tokens, wrapped)
}

// verify checks a compact JWS against a JWK, as the issuer and the apps do.
func verify(t *testing.T, jws string, jwk jose.JSONWebKey) {
	t.Helper()
	sig, err := jose.ParseSignedCompact(jws, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if sig.Signatures[0].Protected.KeyID != jwk.KeyID {
		t.Fatalf("kid %q, the JWKS has %q", sig.Signatures[0].Protected.KeyID, jwk.KeyID)
	}
	if _, err := sig.Verify(jwk); err != nil {
		t.Fatal(err)
	}
}

// The anchor key on AWS KMS, found by the alias of its purpose under the prefix. The kid is the key port's key_id, the key ARN and the
// fingerprint of its public key; the JWS verifies with the JWK; the digest is signed in KMS (one Sign call), and the key never leaves it.
func TestTheAnchorKeyOnAWSKMS(t *testing.T) {
	fake := kmstest.New()
	clientARN := fake.AddKey("alias/session/docs/client-assertion-a")
	ks, err := open(t, fake, []string{"client-assertion-a=awskms"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if ks.Driver(caSlot) != atoomx.DriverAWSKMS {
		t.Fatal("not on AWS KMS")
	}
	ctx := context.Background()
	client, _, err := signers(t, ks)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := client.JWK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(jwk.Key)
	if err != nil {
		t.Fatal(err)
	}
	if jwk.KeyID != keyid.KMS(clientARN, spki) || !strings.HasPrefix(jwk.KeyID, clientARN+"#") {
		t.Fatalf("kid %q for %s", jwk.KeyID, clientARN)
	}
	if _, ok := jwk.Key.(*ecdsa.PublicKey); !ok || jwk.Algorithm != "ES256" {
		t.Fatalf("jwk %+v", jwk)
	}
	before := fake.Signs.Load()
	jws, err := client.Sign(ctx, map[string]any{"sub": "alice"})
	if err != nil {
		t.Fatal(err)
	}
	verify(t, jws, jwk)
	if fake.Signs.Load() != before+1 {
		t.Fatalf("%d KMS Sign calls for one JWS", fake.Signs.Load()-before)
	}
	// The digest goes to KMS, never the message, and the port refuses a digest of another length (atoom record 0016).
	_, err = ks.For(caSlot).Sign(ctx, connect.NewRequest(&keyv1.SignRequest{
		Purpose: caSlot, Algorithm: "ES256", Digest: []byte("not a digest")}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("a short digest: %v", err)
	}
	d := sha256.Sum256([]byte("x"))
	if _, err := ks.For(caSlot).Sign(ctx, connect.NewRequest(&keyv1.SignRequest{
		Purpose: caSlot, Algorithm: "ES256", Digest: d[:]})); err != nil {
		t.Fatal(err)
	}
	// The KMS driver serves only the purposes it holds.
	if _, err := ks.For(caSlot).PublicKey(ctx, connect.NewRequest(&keyv1.PublicKeyRequest{Purpose: "session-record"})); err == nil {
		t.Fatal("an undeclared purpose was served")
	}
}

// The anchor key in a key file and the identity header on a wrapped ring: the identity header signs in the process (with the pair the
// root opened), so no KMS Sign call is made for it, and no signing key of the key port is held for it.
func TestTheWrappedRingSignsInTheProcess(t *testing.T) {
	fake := kmstest.New()
	ks, err := open(t, fake, nil, keyDir(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	client, identity, err := signers(t, ks)
	if err != nil {
		t.Fatal(err)
	}
	cj, err := client.JWK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ij, err := identity.JWK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cj.KeyID, "#") || strings.Contains(ij.KeyID, "#") || cj.KeyID == ij.KeyID {
		t.Fatalf("kids %q (anchor) and %q (wrapped)", cj.KeyID, ij.KeyID)
	}
	before := fake.Signs.Load()
	for _, s := range []signin.Signer{client, identity} {
		j, err := s.JWK(ctx)
		if err != nil {
			t.Fatal(err)
		}
		jws, err := s.Sign(ctx, map[string]any{"sub": "session-docs"})
		if err != nil {
			t.Fatal(err)
		}
		verify(t, jws, j)
	}
	if fake.Signs.Load() != before {
		t.Fatal("a purpose signed on KMS")
	}
	// The key driver serves only the anchor purpose, not the identity header's.
	if _, err := ks.For(caSlot).PublicKey(ctx, connect.NewRequest(&keyv1.PublicKeyRequest{Purpose: "identity-header-docs-a"})); err == nil {
		t.Error("the driver served a purpose of the wrapped ring")
	}
}

// The start fails when the anchor's KMS key is missing, of another spec or disabled: the driver never makes or replaces a key. The anchor
// key on the software driver needs --key-dir; an install with the anchor key on software never asks for a KMS client.
func TestTheStartRefusesAKMSKeyItCannotUse(t *testing.T) {
	start := func(fake *kmstest.KMS, values ...string) error {
		ks, err := open(t, fake, values, keyDir(t))
		if err != nil {
			return err
		}
		_, _, err = signers(t, ks)
		return err
	}
	fake := kmstest.New()
	if err := start(fake, "client-assertion-a=awskms"); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("no key under the alias: %v", err)
	}
	if err := start(fake, "client-assertion-a=awskms:alias/nowhere"); err == nil {
		t.Fatal("started without the named key")
	}
	fake.AddKeyP384("alias/session/docs/client-assertion-a")
	if err := start(fake, "client-assertion-a=awskms"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("a P-384 key for an ES256 purpose: %v", err)
	}
	arn := fake.AddKey("")
	fake.Disable(arn)
	if err := start(fake, "client-assertion-a=awskms:"+arn); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("a disabled key: %v", err)
	}
	fake.Down.Store(true)
	if err := start(fake, "client-assertion-a=awskms:"+fake.AddKey("")); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("KMS down: %v", err)
	}
	if _, err := open(t, kmstest.New(), []string{"client-assertion-a=awskms"}, ""); err != nil {
		t.Fatalf("the anchor key on KMS needs no --key-dir: %v", err)
	}
	if _, err := open(t, nil, nil, ""); err == nil || !strings.Contains(err.Error(), "--key-dir") {
		t.Fatalf("software without --key-dir: %v", err)
	}
	if err := start(nil); err != nil {
		t.Fatalf("all on software: %v", err)
	}
}

// A JWS of the KMS signer is ES256 in the raw r||s form of RFC 7518, not KMS's DER.
func TestTheKMSSignatureIsRawRS(t *testing.T) {
	fake := kmstest.New()
	fake.AddKey("alias/session/docs/client-assertion-a")
	ks, err := open(t, fake, []string{"client-assertion-a=awskms"}, keyDir(t))
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := signers(t, ks)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := client.Sign(context.Background(), map[string]any{"sub": "alice"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(jws[strings.LastIndex(jws, ".")+1:])
	if err != nil || len(raw) != 64 {
		t.Fatalf("signature of %d octets: %v", len(raw), err)
	}
}

// The token block's header is the one session made before it (decision 0022): exactly alg, kid and typ, in that order, with the
// key's kid; the payload is the claims with their names in order.
func TestTheHeadersAreAlgKidTyp(t *testing.T) {
	ks, err := open(t, nil, nil, keyDir(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	client, identity, err := signers(t, ks)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		s   signin.Signer
		typ string
	}{{client, "JWT"}, {identity, "session-identity+jwt"}} {
		jwk, err := c.s.JWK(ctx)
		if err != nil {
			t.Fatal(err)
		}
		jws, err := c.s.Sign(ctx, map[string]any{"sub": "alice", "aud": "x", "iat": 1})
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(jws, ".")
		h, _ := base64.RawURLEncoding.DecodeString(parts[0])
		p, _ := base64.RawURLEncoding.DecodeString(parts[1])
		if want := `{"alg":"ES256","kid":"` + jwk.KeyID + `","typ":"` + c.typ + `"}`; string(h) != want {
			t.Fatalf("header %s, want %s", h, want)
		}
		if string(p) != `{"aud":"x","iat":1,"sub":"alice"}` {
			t.Fatalf("payload %s", p)
		}
		verify(t, jws, jwk)
	}
}
