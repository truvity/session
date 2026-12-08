// Package bearertest makes access tokens for the tests of the adapters (decision 0040): a key, the verifier of the check core's
// bearer path over it, and tokens signed with it. The issuer's own key set is internal/signin's, and has its own tests; the
// adapters only carry what the core decides, so their tests need a verifier and a token, not an issuer.
package bearertest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
)

const (
	// Issuer is the identifier of the test issuer: its access tokens have the typ at+jwt, the default.
	Issuer = "https://issuer.example.test"
	// Audience is the bearer.audience of the test routes: an exact resource URL.
	Audience = "https://api.example.test/"
)

// Kit is one signing key and its verifier.
type Kit struct {
	key *ecdsa.PrivateKey
}

// New makes a key.
func New(t *testing.T) *Kit {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Kit{key: k}
}

type verifier struct{ pub *ecdsa.PublicKey }

func (v verifier) Verify(_ context.Context, raw string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, err
	}
	return jws.Verify(v.pub)
}

// Verifier is the core's BearerVerifier over the key: the signature and nothing else, as internal/signin's is.
func (k *Kit) Verifier() core.BearerVerifier { return verifier{&k.key.PublicKey} }

// Verifiers is the verifier by issuer identifier, as core.Options.Bearer takes it.
func (k *Kit) Verifiers() map[string]core.BearerVerifier {
	return map[string]core.BearerVerifier{Issuer: k.Verifier()}
}

// Token signs a good access token of the test issuer for the subject, valid now for ten minutes, with the audience Audience and
// the group "staff". change may edit the claims before they are signed.
func (k *Kit) Token(t *testing.T, sub string, change func(claims map[string]any)) string {
	t.Helper()
	now := time.Now()
	claims := map[string]any{"iss": Issuer, "sub": sub, "aud": []string{Audience}, "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"client_id": "robot-1", "jti": "tok-1", "groups": []string{"staff"}}
	if change != nil {
		change(claims)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(core.BearerTypATJWT)).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := s.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
