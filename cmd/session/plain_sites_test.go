package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/policy/policytest"
)

// Decision 0051: no configuration is signed. A site file is plain YAML, its policy is a plain document, and nothing is verified.

// jws is a signed document of atoom's format around text, as a signed site file was: a JSON object of a payload and signatures. Its
// signature is not checked by anything any more, so it is not a real one.
func jws(text string) string {
	return `{"payload":"` + base64.RawURLEncoding.EncodeToString([]byte(text)) +
		`","signatures":[{"protected":"e30","signature":"AAAA"}]}`
}

func writeFile(t *testing.T, name, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestASitePolicyIsAPlainDocument(t *testing.T) {
	issuer := discovery(t)
	doc := "policy:\n  document: policy-bundle\n"
	a, err := installation(t, map[string]string{
		"site-docs":     siteFile("docs", "docs.example.test", issuer, doc),
		"policy-bundle": string(policytest.Payload(t, map[string]string{"all": `permit (principal, action, resource);`})),
	}, "--site", "docs")
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 || a.sites[0].file.Policy == nil || a.sites[0].file.Policy.Document != "policy-bundle" {
		t.Fatalf("%d served", a.table.Served())
	}
	// The policy loader's refresh and the rings' Reconcile loop run beside the servers.
	if len(a.sites[0].runners) != 2 {
		t.Fatalf("%d runners", len(a.sites[0].runners))
	}
}

// A policy document that does not fit its schema, one that is not a Cedar bundle and one that is a signed bundle leave the site
// unserved (503 site_unavailable), and the reason says which.
func TestASitePolicyThatIsNotAValidPlainDocumentLeavesTheSiteUnserved(t *testing.T) {
	issuer := discovery(t)
	doc := "policy:\n  document: policy-bundle\n"
	for name, tc := range map[string]struct{ doc, want string }{
		"schema-invalid": {string(policytest.Payload(t, map[string]string{"bad": `permit (principal, action, resource) when { principal.age > 3 };`})), "bad"},
		"not a bundle":   {"permit (principal, action, resource);", "policy document"},
		"a signed one":   {jws(string(policytest.Payload(t, map[string]string{"all": `permit (principal, action, resource);`}))), "signed bundle"},
	} {
		_, err := installation(t, map[string]string{
			"site-docs":     siteFile("docs", "docs.example.test", issuer, doc),
			"policy-bundle": tc.doc,
		}, "--site", "docs")
		if err == nil || !strings.Contains(err.Error(), "policy document") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a refusal that names %q", name, err, tc.want)
		}
	}
}

// A site file that still pins a key or names a bundle is not served; the others serve.
func TestASiteFileWithTheSignedPolicyKeysIsNotServed(t *testing.T) {
	issuer := discovery(t)
	old := "policy:\n  bundle: policy-bundle\n  verify_key:\n    kid: publisher-1\n    public_key: |\n      -----BEGIN PUBLIC KEY-----\n      AAAA\n      -----END PUBLIC KEY-----\n"
	a, err := installation(t, map[string]string{
		"site-docs": siteFile("docs", "docs.example.test", issuer, ""),
		"site-old":  siteFile("old", "old.example.test", issuer, old),
	}, "--site", "docs", "--site", "old", "--installation", "vendor")
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 {
		t.Fatalf("%d served", a.table.Served())
	}
	for _, s := range a.table.Sites() {
		if s.Name == "old" && (s.Err == nil || !strings.Contains(s.Err.Error(), "the policy is unsigned now") || !strings.Contains(s.Err.Error(), "policy.document")) {
			t.Fatalf("old: %v", s.Err)
		}
	}
	if d := checkAt(a, "old.example.test", "/assets/x"); d.Status != http.StatusServiceUnavailable || d.Reason != "site_unavailable" {
		t.Fatalf("%+v", d)
	}
}

// A site file that is a signed document is refused for its site, whoever signed it; the others serve, and a host nobody serves is a
// 404 like any host no site has. An installation without --site refuses to start on one.
func TestASignedSiteFileIsRefusedAndTheOtherSitesServe(t *testing.T) {
	issuer := discovery(t)
	a, err := installation(t, map[string]string{
		"site-docs":   siteFile("docs", "docs.example.test", issuer, ""),
		"site-signed": jws(siteFile("signed", "signed.example.test", issuer, "")),
	}, "--site", "docs", "--site", "signed", "--installation", "vendor")
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 {
		t.Fatalf("%d served", a.table.Served())
	}
	if d := checkAt(a, "docs.example.test", "/assets/x"); d.Outcome != core.Allow {
		t.Fatalf("%+v", d)
	}
	if d := checkAt(a, "signed.example.test", "/assets/x"); d.Status != http.StatusNotFound || d.Reason != "no_site" || d.Outcome == core.Allow {
		t.Fatalf("%+v", d)
	}
	for _, s := range a.table.Sites() {
		if s.Name == "signed" && (s.Err == nil || !strings.Contains(s.Err.Error(), "site files are plain YAML; signed site files were removed")) {
			t.Fatalf("signed: %v", s.Err)
		}
	}
	_, err = installation(t, map[string]string{"site": jws(siteFile("docs", "docs.example.test", issuer, ""))})
	if err == nil || !strings.Contains(err.Error(), "signed site files were removed") {
		t.Fatalf("an installation without --site, one signed file: %v", err)
	}
}

// --site-publisher is gone from serve and authorizer (the flags are the same set) and from purposes.
func TestSitePublisherIsGone(t *testing.T) {
	var f serveFlags
	fs := newFlagSet("serve")
	fs.SetOutput(io.Discard)
	commonFlags(fs, &f)
	if err := fs.Parse([]string{"--site-publisher", "k=f"}); err == nil {
		t.Fatal("serve takes --site-publisher")
	}
	if err := purposesCmd([]string{"--site", "docs", "--site-publisher", "k=f"}, io.Discard); err == nil {
		t.Fatal("purposes takes --site-publisher")
	}
}

func TestSessionCheckReadsPlainSiteFilesOnly(t *testing.T) {
	issuer := discovery(t)
	docs := writeFile(t, "docs", siteFile("docs", "docs.example.test", issuer, ""))
	wiki := writeFile(t, "wiki", siteFile("wiki", "wiki.example.test", issuer, ""))
	signed := writeFile(t, "signed", jws(siteFile("signed", "signed.example.test", issuer, "")))
	if err := check([]string{"--site", docs, "--site", wiki}); err != nil {
		t.Fatal(err)
	}
	if err := check([]string{"--site", docs, "--site", signed}); err == nil || !strings.Contains(err.Error(), "site files are plain YAML; signed site files were removed") {
		t.Fatalf("a signed file: %v", err)
	}
	old := writeFile(t, "old", siteFile("old", "old.example.test", issuer,
		"policy:\n  bundle: b\n  verify_key: {kid: k, public_key: x}\n"))
	if err := check([]string{"--site", old}); err == nil || !strings.Contains(err.Error(), "policy.document") {
		t.Fatalf("a file with the signed policy keys: %v", err)
	}
}

func TestPurposesReadsPlainSiteFilesOnly(t *testing.T) {
	issuer := discovery(t)
	var out bytes.Buffer
	plain := writeFile(t, "docs", siteFile("docs", "docs.example.test", issuer, ""))
	if err := purposesCmd([]string{"--site", "docs", "--site-file", plain}, &out); err != nil {
		t.Fatal(err)
	}
	signed := writeFile(t, "docs", jws(siteFile("docs", "docs.example.test", issuer, "")))
	err := purposesCmd([]string{"--site", "docs", "--site-file", signed}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "signed site files were removed") {
		t.Fatalf("a signed --site-file: %v", err)
	}
}
