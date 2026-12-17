package site_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/truvity/session/internal/site"
)

// Decision 0051: no configuration is signed. A site file is plain YAML, and its policy names a plain document.

func TestThePolicyNamesAPlainDocument(t *testing.T) {
	f, err := site.Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if f.Policy == nil || f.Policy.Document != "policy-bundle" {
		t.Fatalf("%+v", f.Policy)
	}
}

// A site file that still pins a key or names a bundle is refused, and the message says the policy is unsigned now and names the new
// field.
func TestTheSignedPolicyKeysAreRefused(t *testing.T) {
	const verifyKey = "  verify_key:\n    kid: publisher-1\n    public_key: |\n      -----BEGIN PUBLIC KEY-----\n      AAAA\n      -----END PUBLIC KEY-----\n"
	for name, text := range map[string]string{
		"the old pair":         strings.Replace(good, "  document: policy-bundle\n", "  bundle: policy-bundle\n"+verifyKey, 1),
		"the bundle alone":     strings.Replace(good, "  document: policy-bundle\n", "  bundle: policy-bundle\n", 1),
		"the key beside it":    strings.Replace(good, "  document: policy-bundle\n", "  document: policy-bundle\n"+verifyKey, 1),
		"the bundle beside it": strings.Replace(good, "  document: policy-bundle\n", "  document: policy-bundle\n  bundle: policy-bundle\n", 1),
		"an empty key":         strings.Replace(good, "  document: policy-bundle\n", "  document: policy-bundle\n  verify_key:\n", 1),
	} {
		_, err := site.Parse([]byte(text))
		if err == nil || !strings.Contains(err.Error(), "policy.verify_key") || !strings.Contains(err.Error(), "unsigned") ||
			!strings.Contains(err.Error(), "policy.document") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestASignedSiteFileIsRefused(t *testing.T) {
	// The document of atoom's signed format: a JSON object of a payload and signatures, whoever signed it.
	signed := `{"payload":"` + "c2l0ZTogZG9jcw" + `","signatures":[{"protected":"e30","signature":"AAAA"}]}`
	_, err := site.Plain([]byte(signed))
	if !errors.Is(err, site.ErrSigned) || !strings.Contains(err.Error(), "site files are plain YAML") ||
		!strings.Contains(err.Error(), "signed site files were removed") {
		t.Fatalf("%v", err)
	}
	got, err := site.Plain([]byte(good))
	if err != nil || string(got) != good {
		t.Fatalf("a plain file: %v", err)
	}
	// JSON that is not a signed document is not taken for one; the YAML parser has its say.
	if _, err := site.Plain([]byte(`{"site":"docs"}`)); err != nil {
		t.Fatalf("%v", err)
	}
}

// The example site file (examples/site.yaml) is a valid plain site file with a policy document.
func TestTheExampleSiteFile(t *testing.T) {
	b, err := os.ReadFile("../../examples/site.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := site.Plain(b)
	if err != nil {
		t.Fatal(err)
	}
	f, err := site.Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	if f.Policy == nil || f.Policy.Document != "policy-bundle" {
		t.Fatalf("%+v", f.Policy)
	}
}

func TestSiteOfReadsTheNameOfAFile(t *testing.T) {
	if site.NameOf([]byte(good)) != "docs" || site.NameOf([]byte("{")) != "" || site.NameOf(nil) != "" {
		t.Fatal("NameOf")
	}
}
