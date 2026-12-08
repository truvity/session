package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/policy/policytest"
	"github.com/truvity/session/internal/site"
)

// Decision 0039, T3 B: an installation that pins a publisher reads only signed site files, each under the keys pinned for its site.

// pinFile writes the public key of pub where --site-publisher can read it and returns the flag's value for it.
func pinFile(t *testing.T, siteName string, pub *policytest.Publisher) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), pub.KID+".pem")
	if err := os.WriteFile(path, []byte(pub.PEM(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	name := pub.KID
	if siteName != "" {
		name = siteName + "/" + name
	}
	return name + "=" + path
}

func sign(t *testing.T, pub *policytest.Publisher, text string) string {
	t.Helper()
	return string(pub.SignKind(t, site.Kind, 1, []byte(text)))
}

func TestSignedSiteFilesServeUnderTheirPinnedPublishers(t *testing.T) {
	issuer := discovery(t)
	ops := policytest.NewPublisher(t, "ops-1")
	partner := policytest.NewPublisher(t, "partner-1")
	a, err := installation(t, map[string]string{
		"site-docs": sign(t, ops, siteFile("docs", "docs.example.test", issuer, "")),
		"site-wiki": sign(t, partner, siteFile("wiki", "wiki.example.test", issuer, "")),
	}, "--site", "docs", "--site", "wiki", "--installation", "vendor",
		"--site-publisher", pinFile(t, "docs", ops), "--site-publisher", pinFile(t, "wiki", partner))
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 2 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	for _, host := range []string{"docs.example.test", "wiki.example.test"} {
		if d := checkAt(a, host, "/assets/x"); d.Outcome != core.Allow {
			t.Fatalf("%s: %+v", host, d)
		}
	}
}

// A file that fails its signature leaves that site unserved and the others serving; nothing of a refused file is read, so its host
// is a 404 like any host no site has, and a forged file cannot take the host of a good site.
func TestARefusedSiteFileLeavesTheOtherSitesServing(t *testing.T) {
	issuer := discovery(t)
	ops := policytest.NewPublisher(t, "ops-1")
	stranger := policytest.NewPublisher(t, "ops-1") // the same kid, a key nobody pinned
	signedDocs := sign(t, ops, siteFile("docs", "docs.example.test", issuer, ""))
	// A tampered file: the signed payload of docs, its host changed in the payload only.
	tampered := strings.Replace(signedDocs, `"payload":"`, `"payload":"AAAA`, 1)
	if tampered == signedDocs {
		t.Fatal("the test's document has another shape")
	}
	a, err := installation(t, map[string]string{
		"site-docs":     signedDocs,
		"site-wrongkey": sign(t, stranger, siteFile("wrongkey", "wrongkey.example.test", issuer, "")),
		"site-unsigned": siteFile("unsigned", "unsigned.example.test", issuer, ""),
		"site-forged":   siteFile("forged", "docs.example.test", issuer, ""),
		"site-tampered": tampered,
		"site-bundle":   string(ops.Sign(t, 1, []byte(siteFile("bundle", "bundle.example.test", issuer, "")))), // the kind of a policy bundle
	}, "--site", "docs", "--site", "wrongkey", "--site", "unsigned", "--site", "forged", "--site", "tampered", "--site", "bundle",
		"--installation", "vendor", "--site-publisher", pinFile(t, "", ops))
	if err != nil {
		t.Fatalf("one good site and the start fails: %v", err)
	}
	if a.table.Served() != 1 {
		t.Fatalf("%d sites served, want 1", a.table.Served())
	}
	if d := checkAt(a, "docs.example.test", "/assets/x"); d.Outcome != core.Allow {
		t.Fatalf("the signed site, with an unsigned file naming its host beside it: %+v", d)
	}
	for _, host := range []string{"wrongkey.example.test", "unsigned.example.test", "bundle.example.test"} {
		if d := checkAt(a, host, "/assets/x"); d.Status != http.StatusNotFound || d.Reason != "no_site" || d.Outcome == core.Allow {
			t.Fatalf("%s: %+v", host, d)
		}
	}
	reasons := map[string]string{}
	for _, s := range a.table.Sites() {
		if s.Err != nil {
			reasons[s.Name] = s.Err.Error()
		}
	}
	for name, want := range map[string]string{"wrongkey": "signature", "unsigned": "not signed", "forged": "not signed", "tampered": "site file", "bundle": "kind"} {
		if !strings.Contains(reasons[name], want) {
			t.Errorf("%s: %q, want %q", name, reasons[name], want)
		}
	}
	var m strings.Builder
	_ = a.table.WriteMetrics(&m)
	for _, want := range []string{`session_site_up{site="docs"} 1`, `session_site_up{site="wrongkey"} 0`, `session_site_up{site="unsigned"} 0`,
		`session_site_up{site="forged"} 0`, `session_site_up{site="tampered"} 0`, `session_site_up{site="bundle"} 0`} {
		if !strings.Contains(m.String(), want) {
			t.Fatalf("no %s in\n%s", want, m.String())
		}
	}
}

// A site with no key beside sites that have one is not read unsigned; and the start fails when no file verifies.
func TestOnceAPublisherIsPinnedNoSiteIsReadUnsigned(t *testing.T) {
	issuer := discovery(t)
	ops := policytest.NewPublisher(t, "ops-1")
	a, err := installation(t, map[string]string{
		"site-docs": sign(t, ops, siteFile("docs", "docs.example.test", issuer, "")),
		"site-wiki": sign(t, ops, siteFile("wiki", "wiki.example.test", issuer, "")),
	}, "--site", "docs", "--site", "wiki", "--installation", "vendor", "--site-publisher", pinFile(t, "docs", ops))
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 {
		t.Fatalf("%d served, want docs only", a.table.Served())
	}
	for _, s := range a.table.Sites() {
		if s.Name == "wiki" && (s.Err == nil || !strings.Contains(s.Err.Error(), "no publisher key is pinned for this site")) {
			t.Fatalf("wiki: %v", s.Err)
		}
	}
	_, err = installation(t, map[string]string{"site-docs": siteFile("docs", "docs.example.test", issuer, "")},
		"--site", "docs", "--site-publisher", pinFile(t, "", ops))
	if err == nil || !strings.Contains(err.Error(), "no site can be served") {
		t.Fatalf("an unsigned file under a pinned publisher: %v", err)
	}
}

// An installation without --site pins the one key without SITE/, and its one site file is the signed document.
func TestTheOneSiteOfAnInstallationWithoutSiteCanBeSigned(t *testing.T) {
	issuer := discovery(t)
	ops := policytest.NewPublisher(t, "ops-1")
	a, err := installation(t, map[string]string{"site": sign(t, ops, siteFile("docs", "docs.example.test", issuer, ""))},
		"--site-publisher", pinFile(t, "", ops))
	if err != nil {
		t.Fatal(err)
	}
	if d := checkAt(a, "anything.example.test", "/assets/x"); d.Outcome != core.Allow {
		t.Fatalf("%+v", d)
	}
	if _, err := installation(t, map[string]string{"site": siteFile("docs", "docs.example.test", issuer, "")}, "--site-publisher", pinFile(t, "", ops)); err == nil {
		t.Fatal("an unsigned site file is read by an installation that pins a publisher")
	}
	other := policytest.NewPublisher(t, "ops-2")
	if _, err := installation(t, map[string]string{"site": sign(t, other, siteFile("docs", "docs.example.test", issuer, ""))},
		"--site-publisher", pinFile(t, "", ops)); err == nil {
		t.Fatal("a file signed by another publisher is read")
	}
	if _, err := installation(t, map[string]string{"site": sign(t, ops, siteFile("docs", "docs.example.test", issuer, ""))},
		"--site-publisher", pinFile(t, "docs", ops)); err == nil || !strings.Contains(err.Error(), "needs --site") {
		t.Fatalf("a key of one site, with no --site: %v", err)
	}
}

func TestSessionCheckVerifiesSignedSiteFiles(t *testing.T) {
	issuer := discovery(t)
	ops := policytest.NewPublisher(t, "ops-1")
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("docs", sign(t, ops, siteFile("docs", "docs.example.test", issuer, "")))
	wiki := write("wiki", sign(t, ops, siteFile("wiki", "wiki.example.test", issuer, "")))
	plain := write("plain", siteFile("plain", "plain.example.test", issuer, ""))
	pin := pinFile(t, "", ops)
	if err := check([]string{"--site", good, "--site", wiki, "--site-publisher", pin}); err != nil {
		t.Fatal(err)
	}
	if err := check([]string{"--site", good, "--site", plain, "--site-publisher", pin}); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("an unsigned file beside signed ones: %v", err)
	}
	if err := check([]string{"--site", good}); err == nil || !strings.Contains(err.Error(), "--site-publisher") {
		t.Fatalf("a signed file with no key: %v", err)
	}
	if err := check([]string{"--site", plain}); err != nil {
		t.Fatal(err)
	}
	if err := check([]string{"--site", good, "--site", wiki, "--site-publisher", pinFile(t, "docs", ops)}); err == nil {
		t.Fatal("a site left out of the pins is read unsigned")
	}
}
