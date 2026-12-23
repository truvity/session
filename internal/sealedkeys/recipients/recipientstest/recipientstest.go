// Package recipientstest makes keys and signed recipients lists for tests. Every key is generated when the test runs; nothing here is
// key material kept in the tree.
package recipientstest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"testing"

	"github.com/gowebpki/jcs"

	"github.com/truvity/session/internal/sealedkeys/recipients"
)

// Operator is an operator key: the signer of lists.
type Operator struct {
	Key *ecdsa.PrivateKey
}

// NewOperator makes a P-384 operator key.
func NewOperator(t testing.TB) *Operator {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Operator{Key: k}
}

// SPKI is the operator's public key as the verifier pins it.
func (o *Operator) SPKI(t testing.TB) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&o.Key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Fingerprint is the operator key's fingerprint, for Signed.Signer.
func (o *Operator) Fingerprint(t testing.TB) string { return recipients.Fingerprint(o.SPKI(t)) }

// Sign canonicalises the document and signs SHA-384 of it: the detached DER signature of record 0046.
func (o *Operator) Sign(t testing.TB, doc []byte) []byte {
	t.Helper()
	canon, err := jcs.Transform(doc)
	if err != nil {
		t.Fatal(err)
	}
	d := sha512.Sum384(canon)
	sig, err := ecdsa.SignASN1(rand.Reader, o.Key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// Card makes a recipient with a fresh P-384 key.
func Card(t testing.TB, node string) recipients.Recipient {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return FromSPKI(node, der)
}

// CardP256 makes a recipient whose key is on P-256, with a correct fingerprint.
func CardP256(t testing.TB, node string) recipients.Recipient {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return FromSPKI(node, der)
}

// CardEd25519 makes a recipient whose key is not an EC key at all, with a correct fingerprint.
func CardEd25519(t testing.TB, node string) recipients.Recipient {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return FromSPKI(node, der)
}

// FromSPKI makes a recipient for a key, with its fingerprint.
func FromSPKI(node string, spki []byte) recipients.Recipient {
	return recipients.Recipient{Node: node, CardSerial: "serial-" + node, Slot: "9d", PublicKey: recipients.EncodeKey(spki), Fingerprint: recipients.Fingerprint(spki)}
}

// List is a list of the version for the installation, with the recipients and a fixed issue time.
func List(installation string, version uint64, rs ...recipients.Recipient) recipients.List {
	return recipients.List{Installation: installation, Version: version, IssuedAt: "2026-12-09T08:00:00Z", Recipients: rs}
}

// Sign marshals a list and signs it.
func Sign(t testing.TB, o *Operator, l recipients.List) recipients.Signed {
	t.Helper()
	doc, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	return recipients.Signed{Document: doc, Signature: o.Sign(t, doc)}
}
