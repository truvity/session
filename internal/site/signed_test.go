package site_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/truvity/session/internal/policy/policytest"
	"github.com/truvity/session/internal/site"
)

// Decision 0039, T3 B: the site file is a signed document of the kind SessionSite, verified under the keys the installation pins.

func pins(t *testing.T, ps ...*policytest.Publisher) []site.Pin {
	t.Helper()
	var out []site.Pin
	for _, p := range ps {
		pin, err := site.ParsePin(p.KID+"="+"key.pem", func(string) ([]byte, error) { return []byte(p.PEM(t)), nil })
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pin)
	}
	return out
}

func publishers(t *testing.T, ps ...*policytest.Publisher) *site.Publishers {
	t.Helper()
	p, err := site.NewPublishers(pins(t, ps...), nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestASignedSiteFileIsAcceptedUnderAPinnedKey(t *testing.T) {
	pub := policytest.NewPublisher(t, "ops-1")
	doc := pub.SignKind(t, site.Kind, 7, []byte(good))
	got, err := site.Open(doc, "docs", publishers(t, pub))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Signed || string(got.Text) != good || got.Seq != 7 || len(got.KIDs) != 1 || got.KIDs[0] != "ops-1" || len(got.Digest) != 96 {
		t.Fatalf("%+v", got)
	}
	if _, err := site.Parse(got.Text); err != nil {
		t.Fatal(err)
	}
}

func TestASiteFileThatIsNotSignedByAPinnedPublisherIsRefused(t *testing.T) {
	pub := policytest.NewPublisher(t, "ops-1")
	other := policytest.NewPublisher(t, "ops-1") // the same kid, another key
	good64 := pub.SignKind(t, site.Kind, 1, []byte(good))

	// Tampered: a byte of the payload changed after the signature.
	var doc struct {
		Payload    string            `json:"payload"`
		Signatures []json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(good64, &doc); err != nil {
		t.Fatal(err)
	}
	text, _ := base64.RawURLEncoding.DecodeString(doc.Payload)
	doc.Payload = base64.RawURLEncoding.EncodeToString(bytes.Replace(text, []byte("docs.example.test"), []byte("evil.example.test"), 1))
	tampered, _ := json.Marshal(doc)

	for name, c := range map[string]struct {
		doc  []byte
		want string
	}{
		"tampered":       {tampered, "signature"},
		"wrong key":      {other.SignKind(t, site.Kind, 1, []byte(good)), "signature"},
		"unsigned yaml":  {[]byte(good), "not signed"},
		"a bundle kind":  {pub.Sign(t, 1, []byte(good)), "kind"},
		"another kid":    {policytest.NewPublisher(t, "ops-2").SignKind(t, site.Kind, 1, []byte(good)), ""},
		"not even YAML":  {[]byte("\x00\x01"), ""},
		"empty document": {nil, ""},
	} {
		got, err := site.Open(c.doc, "docs", publishers(t, pub))
		if err == nil {
			t.Errorf("%s: accepted: %+v", name, got)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if len(got.Text) != 0 {
			t.Errorf("%s: the text of a refused file is handed back", name)
		}
	}
}

func TestWithNoPublisherPinnedASiteFileIsTheYAMLAsBefore(t *testing.T) {
	got, err := site.Open([]byte(good), "docs", nil)
	if err != nil || got.Signed || string(got.Text) != good {
		t.Fatalf("%+v, %v", got, err)
	}
	if got, err = site.Open([]byte(good), "docs", &site.Publishers{}); err != nil || got.Signed {
		t.Fatalf("%+v, %v", got, err)
	}
	// A signed document with nothing to verify it is not read as YAML: the refusal says why.
	pub := policytest.NewPublisher(t, "ops-1")
	_, err = site.Open(pub.SignKind(t, site.Kind, 1, []byte(good)), "docs", nil)
	if err == nil || !strings.Contains(err.Error(), "--site-publisher") {
		t.Fatalf("%v", err)
	}
}

func TestPublishersOfOneSiteAreNotThoseOfAnother(t *testing.T) {
	a, b, global := policytest.NewPublisher(t, "pub-a"), policytest.NewPublisher(t, "pub-b"), policytest.NewPublisher(t, "pub-all")
	pin := func(site_ string, pub *policytest.Publisher) site.Pin {
		name := pub.KID
		if site_ != "" {
			name = site_ + "/" + name
		}
		pin, err := site.ParsePin(name+"=k", func(string) ([]byte, error) { return []byte(pub.PEM(t)), nil })
		if err != nil {
			t.Fatal(err)
		}
		return pin
	}
	ps := []site.Pin{pin("docs", a), pin("wiki", b), pin("", global)}
	p, err := site.NewPublishers(ps, []string{"docs", "wiki", "blog"})
	if err != nil {
		t.Fatal(err)
	}
	signed := func(pub *policytest.Publisher) []byte { return pub.SignKind(t, site.Kind, 1, []byte(good)) }
	for _, c := range []struct {
		name string
		site string
		doc  []byte
		ok   bool
	}{
		{"docs under its own key", "docs", signed(a), true},
		{"docs under wiki's key", "docs", signed(b), false},
		{"docs under the global key, which a site with a key of its own does not take", "docs", signed(global), false},
		{"wiki under its own key", "wiki", signed(b), true},
		{"blog under the global key", "blog", signed(global), true},
		{"blog under docs' key", "blog", signed(a), false},
	} {
		_, err := site.Open(c.doc, c.site, p)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestOnePinnedSiteLeavesNoOtherSiteUnsigned(t *testing.T) {
	a := policytest.NewPublisher(t, "pub-a")
	pin, err := site.ParsePin("docs/pub-a=k", func(string) ([]byte, error) { return []byte(a.PEM(t)), nil })
	if err != nil {
		t.Fatal(err)
	}
	p, err := site.NewPublishers([]site.Pin{pin}, []string{"docs", "wiki"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := site.Open([]byte(good), "wiki", p); err == nil || !strings.Contains(err.Error(), "no publisher key is pinned for this site") {
		t.Fatalf("an unsigned file of a site with no key, beside a pinned one: %v", err)
	}
	if _, err := site.Open(a.SignKind(t, site.Kind, 1, []byte(good)), "docs", p); err != nil {
		t.Fatal(err)
	}
}

func TestThePinsAreChecked(t *testing.T) {
	a := policytest.NewPublisher(t, "pub-a")
	read := func(string) ([]byte, error) { return []byte(a.PEM(t)), nil }
	for _, v := range []string{"", "no-equals", "=file", "kid=", "Bad/kid=f", "docs/=f", "docs/a b=f", "a/b/c=f"} {
		if _, err := site.ParsePin(v, read); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	if _, err := site.ParsePin("k=f", func(string) ([]byte, error) { return nil, errors.New("no such file") }); err == nil ||
		!strings.Contains(err.Error(), "no such file") {
		t.Errorf("a missing file: %v", err)
	}
	if _, err := site.ParsePin("k=f", func(string) ([]byte, error) { return []byte("not pem"), nil }); err == nil {
		t.Error("a file that is not PEM")
	}
	// Not a P-384 key: a P-256 key is refused.
	k256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k256.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := site.ParsePin("k=f", func(string) ([]byte, error) {
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
	}); err == nil {
		t.Error("a P-256 key accepted")
	}
	pa, _ := site.ParsePin("docs/k=f", read)
	pb, _ := site.ParsePin("docs/k=f", read)
	if _, err := site.NewPublishers([]site.Pin{pa, pb}, []string{"docs"}); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("a kid twice for one site: %v", err)
	}
	if _, err := site.NewPublishers([]site.Pin{pa}, []string{"wiki"}); err == nil || !strings.Contains(err.Error(), "not a site") {
		t.Errorf("a key for a site the installation does not serve: %v", err)
	}
	if _, err := site.NewPublishers([]site.Pin{pa}, nil); err == nil || !strings.Contains(err.Error(), "needs --site") {
		t.Errorf("a key of one site without --site: %v", err)
	}
}

func TestSiteOfReadsTheNameOfASignedOrUnsignedFile(t *testing.T) {
	pub := policytest.NewPublisher(t, "ops-1")
	if site.NameOf([]byte(good)) != "docs" || site.NameOf(pub.SignKind(t, site.Kind, 1, []byte(good))) != "docs" || site.NameOf([]byte("{")) != "" {
		t.Fatal("NameOf")
	}
}
