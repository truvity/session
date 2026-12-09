package recipients_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/truvity/session/internal/sealedkeys/recipients"
	"github.com/truvity/session/internal/sealedkeys/recipients/recipientstest"
)

const inst = "example"

type fixture struct {
	main, backup *recipientstest.Operator
	v            *recipients.Verifier
	a, b         recipients.Recipient
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{main: recipientstest.NewOperator(t), backup: recipientstest.NewOperator(t)}
	v, err := recipients.NewVerifier(inst, f.main.SPKI(t), f.backup.SPKI(t))
	if err != nil {
		t.Fatal(err)
	}
	f.v = v
	f.a, f.b = recipientstest.Card(t, "node-a"), recipientstest.Card(t, "node-b")
	return f
}

func TestVerifyAccepts(t *testing.T) {
	f := newFixture(t)
	l := recipientstest.List(inst, 3, f.a, f.b)
	for name, signer := range map[string]*recipientstest.Operator{"main": f.main, "backup": f.backup} {
		t.Run(name, func(t *testing.T) {
			v, err := f.v.Verify(recipientstest.Sign(t, signer, l), nil)
			if err != nil {
				t.Fatal(err)
			}
			if v.List.Version != 3 || len(v.List.Recipients) != 2 || v.Same {
				t.Fatalf("got %+v", v)
			}
		})
	}
	t.Run("with the signer named", func(t *testing.T) {
		s := recipientstest.Sign(t, f.backup, l)
		s.Signer = strings.ToUpper(f.backup.Fingerprint(t))
		if _, err := f.v.Verify(s, nil); err != nil {
			t.Fatal(err)
		}
	})
}

// The signature is over the canonical bytes, so the document may arrive in any member order and with any white space, and the digest
// is the same.
func TestCanonicalFormDecidesTheDigest(t *testing.T) {
	f := newFixture(t)
	l := recipientstest.List(inst, 1, f.a)
	compact, _ := json.Marshal(l)
	var m map[string]any
	if err := json.Unmarshal(compact, &m); err != nil {
		t.Fatal(err)
	}
	pretty, _ := json.MarshalIndent(m, "\n\n", "     ")
	sig := f.main.Sign(t, compact)
	v1, err := f.v.Verify(recipients.Signed{Document: compact, Signature: sig}, nil)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := f.v.Verify(recipients.Signed{Document: pretty, Signature: sig}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v1.Digest != v2.Digest || !bytes.Equal(v1.Canonical, v2.Canonical) {
		t.Fatal("the same list in two layouts has two digests")
	}
	if bytes.ContainsAny(v1.Canonical, " \n") {
		t.Fatalf("not canonical: %s", v1.Canonical)
	}
	want := `{"installation":"example","issued_at":"2026-12-09T08:00:00Z","recipients":[{"card_serial":"serial-node-a","fingerprint":"` +
		f.a.Fingerprint + `","node":"node-a","public_key":"` + f.a.PublicKey + `","slot":"9d"}],"version":1}`
	if string(v1.Canonical) != want {
		t.Fatalf("canonical bytes\n got %s\nwant %s", v1.Canonical, want)
	}
}

func TestVerifyRefuses(t *testing.T) {
	f := newFixture(t)
	stranger := recipientstest.NewOperator(t)
	good := recipientstest.List(inst, 5, f.a, f.b)
	sign := func(o *recipientstest.Operator, l recipients.List) recipients.Signed {
		return recipientstest.Sign(t, o, l)
	}

	mut := func(edit func(l *recipients.List)) recipients.Signed {
		l := good
		l.Recipients = append([]recipients.Recipient(nil), good.Recipients...)
		edit(&l)
		return sign(f.main, l)
	}
	raw := func(doc string) recipients.Signed {
		return recipients.Signed{Document: []byte(doc), Signature: f.main.Sign(t, []byte(doc))}
	}
	unsigned := func(doc string) recipients.Signed {
		return recipients.Signed{Document: []byte(doc), Signature: []byte{1}}
	}
	tampered := sign(f.main, good)
	tampered.Document = bytes.Replace(tampered.Document, []byte(`"version":5`), []byte(`"version":6`), 1)
	foreign := sign(stranger, good)
	namedStranger := sign(stranger, good)
	namedStranger.Signer = stranger.Fingerprint(t)
	namedMain := sign(stranger, good)
	namedMain.Signer = f.main.Fingerprint(t)
	garbage := sign(f.main, good)
	garbage.Signature = []byte("not der")
	empty := sign(f.main, good)
	empty.Signature = nil
	notJSON := recipients.Signed{Document: []byte("{"), Signature: []byte{1}}

	badFP := f.a
	badFP.Fingerprint = f.b.Fingerprint
	notHexFP := f.a
	notHexFP.Fingerprint = "zz"
	p256 := recipientstest.CardP256(t, "node-p256")
	ed := recipientstest.CardEd25519(t, "node-ed")
	notB64 := f.a
	notB64.PublicKey = "!!!"
	notSPKI := recipientstest.FromSPKI("node-junk", []byte("junk"))

	cases := []struct {
		name string
		in   recipients.Signed
		last *recipients.Last
		want error
	}{
		{"another installation", mut(func(l *recipients.List) { l.Installation = "other" }), nil, recipients.ErrWrongInstallation},
		{"a lower version", sign(f.main, good), &recipients.Last{Version: 6}, recipients.ErrVersionRollback},
		{"the same version, other bytes", sign(f.main, good), &recipients.Last{Version: 5, Digest: sha256.Sum256([]byte("x"))}, recipients.ErrSameVersionOtherBytes},
		{"a signer that is not pinned, named", namedStranger, nil, recipients.ErrUnknownSigner},
		{"a signature that does not verify, signer named", namedMain, nil, recipients.ErrBadSignature},
		{"a signer that is not pinned, not named", foreign, nil, recipients.ErrBadSignature},
		{"a document changed after signing", tampered, nil, recipients.ErrBadSignature},
		{"a signature that is not DER", garbage, nil, recipients.ErrBadSignature},
		{"no signature", empty, nil, recipients.ErrBadSignature},
		{"a fingerprint of another key", mut(func(l *recipients.List) { l.Recipients[0] = badFP }), nil, recipients.ErrFingerprintMismatch},
		{"a fingerprint that is not hex", mut(func(l *recipients.List) { l.Recipients[0] = notHexFP }), nil, recipients.ErrFingerprintMismatch},
		{"a recipient key on P-256", mut(func(l *recipients.List) { l.Recipients[0] = p256 }), nil, recipients.ErrNotP384},
		{"a recipient key that is not EC", mut(func(l *recipients.List) { l.Recipients[0] = ed }), nil, recipients.ErrNotP384},
		{"a recipient key that is not SPKI", mut(func(l *recipients.List) { l.Recipients[0] = notSPKI }), nil, recipients.ErrNotP384},
		{"a recipient key that is not base64", mut(func(l *recipients.List) { l.Recipients[0] = notB64 }), nil, recipients.ErrMalformed},
		{"no recipient", mut(func(l *recipients.List) { l.Recipients = nil }), nil, recipients.ErrMalformed},
		{"a node twice", mut(func(l *recipients.List) { l.Recipients[1].Node = l.Recipients[0].Node }), nil, recipients.ErrMalformed},
		{"a key twice", mut(func(l *recipients.List) { l.Recipients[1].PublicKey = l.Recipients[0].PublicKey }), nil, recipients.ErrMalformed},
		{"an empty field", mut(func(l *recipients.List) { l.Recipients[0].Slot = "" }), nil, recipients.ErrMalformed},
		{"version 0", mut(func(l *recipients.List) { l.Version = 0 }), nil, recipients.ErrMalformed},
		{"a version that a double cannot hold", mut(func(l *recipients.List) { l.Version = recipients.MaxVersion + 1 }), nil, recipients.ErrMalformed},
		{"issued_at not RFC 3339", mut(func(l *recipients.List) { l.IssuedAt = "yesterday" }), nil, recipients.ErrMalformed},
		{"issued_at not UTC", mut(func(l *recipients.List) { l.IssuedAt = "2026-12-09T08:00:00+01:00" }), nil, recipients.ErrMalformed},
		{"an unknown member", raw(`{"installation":"example","version":1,"issued_at":"2026-12-09T08:00:00Z","recipients":[],"extra":1}`), nil, recipients.ErrMalformed},
		{"a member twice", unsigned(`{"version":1,"version":2}`), nil, recipients.ErrMalformed},
		{"not JSON", notJSON, nil, recipients.ErrMalformed},
		{"not an object", raw(`[1]`), nil, recipients.ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := f.v.Verify(c.in, c.last)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if v != nil {
				t.Fatal("a list came back with an error")
			}
		})
	}
}

// The checks run in the order of record 0046: a list that fails two of them is refused for the first.
func TestVerifyOrder(t *testing.T) {
	f := newFixture(t)
	stranger := recipientstest.NewOperator(t)
	l := recipientstest.List("other", 1, recipientstest.CardP256(t, "x"))
	l.Recipients[0].Fingerprint = "00"
	if _, err := f.v.Verify(recipientstest.Sign(t, stranger, l), &recipients.Last{Version: 9}); !errors.Is(err, recipients.ErrBadSignature) {
		t.Fatalf("signature first: %v", err)
	}
	if _, err := f.v.Verify(recipientstest.Sign(t, f.main, l), &recipients.Last{Version: 9}); !errors.Is(err, recipients.ErrWrongInstallation) {
		t.Fatalf("installation second: %v", err)
	}
	l.Installation = inst
	if _, err := f.v.Verify(recipientstest.Sign(t, f.main, l), &recipients.Last{Version: 9}); !errors.Is(err, recipients.ErrFingerprintMismatch) {
		t.Fatalf("fingerprint third: %v", err)
	}
	l.Recipients[0].Fingerprint = recipients.Fingerprint(mustDecode(t, l.Recipients[0].PublicKey))
	if _, err := f.v.Verify(recipientstest.Sign(t, f.main, l), &recipients.Last{Version: 9}); !errors.Is(err, recipients.ErrNotP384) {
		t.Fatalf("curve fourth: %v", err)
	}
	l.Recipients[0] = f.a
	if _, err := f.v.Verify(recipientstest.Sign(t, f.main, l), &recipients.Last{Version: 9}); !errors.Is(err, recipients.ErrVersionRollback) {
		t.Fatalf("version last: %v", err)
	}
}

func TestSameVersionSameBytesIsTheSameList(t *testing.T) {
	f := newFixture(t)
	s := recipientstest.Sign(t, f.main, recipientstest.List(inst, 4, f.a))
	first, err := f.v.Verify(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.v.Verify(s, &recipients.Last{Version: 4, Digest: first.Digest})
	if err != nil || !again.Same {
		t.Fatalf("got %+v, %v", again, err)
	}
	newer, err := f.v.Verify(s, &recipients.Last{Version: 3, Digest: first.Digest})
	if err != nil || newer.Same {
		t.Fatalf("got %+v, %v", newer, err)
	}
}

func TestNewVerifier(t *testing.T) {
	op := recipientstest.NewOperator(t)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256DER, _ := x509.MarshalPKIXPublicKey(&p256.PublicKey)
	cases := []struct {
		name string
		inst string
		keys [][]byte
		want error // nil: any error
	}{
		{"no key", inst, nil, recipients.ErrNoPinnedKey},
		{"a key on P-256", inst, [][]byte{p256DER}, recipients.ErrNotP384},
		{"junk", inst, [][]byte{[]byte("junk")}, recipients.ErrNotP384},
		{"the same key twice", inst, [][]byte{op.SPKI(t), op.SPKI(t)}, nil},
		{"no installation", "", [][]byte{op.SPKI(t)}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := recipients.NewVerifier(c.inst, c.keys...)
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if _, err := recipients.NewVerifier(inst, op.SPKI(t)); err != nil {
		t.Fatalf("one key is enough: %v", err)
	}
}

func mustDecode(t *testing.T, b64 string) []byte {
	t.Helper()
	var s struct{ K []byte }
	if err := json.Unmarshal([]byte(`{"K":"`+b64+`"}`), &s); err != nil {
		t.Fatal(err)
	}
	return s.K
}
