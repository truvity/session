package exchange_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/internal/exchange"
)

func signedJWT(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "k1"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := sig.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A refresh says whether its ID token passes the verifier that the client makes from the issuer's discovery: signature, iss,
// aud for the client and exp (decision 0055).
func TestTheRefreshedIDTokenIsVerifiedWithTheIssuersKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var idToken string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "token_endpoint": srv.URL + "/token",
				"authorization_endpoint": srv.URL + "/auth", "jwks_uri": srv.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"ES256"}})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": idToken})
		}
	}))
	t.Cleanup(srv.Close)
	c, err := exchange.New(context.Background(), exchange.Options{Issuer: srv.URL, ClientID: "session-docs", Asserter: &asserter{}})
	if err != nil {
		t.Fatal(err)
	}
	claims := func(k string, v any) map[string]any {
		m := map[string]any{"iss": srv.URL, "sub": "alice", "aud": "session-docs", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
		if k != "" {
			m[k] = v
		}
		return m
	}
	for name, tc := range map[string]struct {
		token    string
		verified bool
	}{
		"good":        {signedJWT(t, key, claims("", nil)), true},
		"another key": {signedJWT(t, other, claims("", nil)), false},
		"another iss": {signedJWT(t, key, claims("iss", "https://other.example.test")), false},
		"another aud": {signedJWT(t, key, claims("aud", "another-client")), false},
		"expired":     {signedJWT(t, key, claims("exp", time.Now().Add(-time.Minute).Unix())), false},
		"not a JWT":   {"idt", false},
		"no ID token": {"", false},
	} {
		idToken = tc.token
		r, err := c.Refresh(context.Background(), "rt")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.IDToken != tc.token || r.IDTokenVerified != tc.verified {
			t.Errorf("%s: verified %v, want %v", name, r.IDTokenVerified, tc.verified)
		}
	}
}
