package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/truvity/atoom/key/awskms"
	"github.com/truvity/atoom/key/purpose"

	"github.com/truvity/session/internal/kmstest"
)

// kmsKeys provisions the aliases in the double, and makes the process's KMS client the double, until the test ends.
func kmsKeys(t *testing.T, aliases ...string) {
	t.Helper()
	fake := kmstest.New()
	for _, alias := range aliases {
		if strings.HasSuffix(alias, "/wrapping") {
			fake.AddAgreementKey(alias)
			continue
		}
		fake.AddKey(alias)
	}
	prev := openKMS
	openKMS = func(aws.Config, serveFlags) awskms.API { return fake }
	t.Cleanup(func() { openKMS = prev })
}

// keyLines are the purposes the start logs a driver for ("key" lines), as one string.
func keyLines(out string) string {
	var purposes []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "msg=key ") {
			purposes = append(purposes, l)
		}
	}
	return strings.Join(purposes, "\n")
}

// An installation whose sites are all verify-only (login: false) uses no client assertion, so it declares none and needs no
// `--key client-assertion-a|b=awskms`: the start succeeds on awskms with the identity header's and the wrapping keys alone.
func TestAnAllVerifyOnlyInstallationOnAwsKMSNeedsNoClientAssertionKey(t *testing.T) {
	kmsKeys(t, "alias/session/robots/wrapping", "alias/session/robots/identity-header-a", "alias/session/robots/identity-header-b")
	issuer := discovery(t)
	var a *app
	var err error
	out := logged(t, func() {
		a, err = installation(t, map[string]string{"site-robots": robotsSite("robots", "robots.example.test", issuer)},
			"--site", "robots", "--key", "wrapping=awskms", "--key", "identity-header-a=awskms", "--key", "identity-header-b=awskms")
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	if lines := keyLines(out); strings.Contains(lines, "client-assertion") || !strings.Contains(lines, "identity-header-robots-a") {
		t.Fatalf("the purposes declared:\n%s", lines)
	}
}

// A deployment that still passes `--key client-assertion-a=awskms` keeps starting when no site uses the purpose: the value is
// ignored, with one info line, and nothing of the client assertion is declared.
func TestAStrayClientAssertionKeyFlagIsIgnoredWithAnInfoLine(t *testing.T) {
	kmsKeys(t, "alias/session/robots/wrapping", "alias/session/robots/identity-header-a", "alias/session/robots/identity-header-b")
	issuer := discovery(t)
	var a *app
	var err error
	out := logged(t, func() {
		a, err = installation(t, map[string]string{"site-robots": robotsSite("robots", "robots.example.test", issuer)},
			"--site", "robots", "--key", "wrapping=awskms", "--key", "identity-header-a=awskms", "--key", "identity-header-b=awskms",
			"--key", "client-assertion-a=awskms")
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	if n := strings.Count(out, "no site uses"); n != 1 || !strings.Contains(out, "client-assertion-a=awskms") {
		t.Fatalf("the info line, %d times:\n%s", n, out)
	}
	if strings.Contains(keyLines(out), "client-assertion") {
		t.Fatalf("the purposes declared:\n%s", keyLines(out))
	}
}

// Beside a login site the stray value is not stray: it is for the sites that use the purpose, and nothing is ignored. The
// verify-only site declares no client-assertion slot, and a value that names one of its own is refused.
func TestAVerifyOnlySiteDeclaresNoClientAssertionSlotBesideALoginSite(t *testing.T) {
	issuer := discovery(t)
	files := map[string]string{
		"site-docs":   siteFile("docs", "docs.example.test", issuer, ""),
		"site-robots": robotsSite("robots", "robots.example.test", issuer),
	}
	var out string
	var err error
	out = logged(t, func() {
		_, err = installation(t, files, "--site", "docs", "--site", "robots", "--installation", "vendor", "--key", "client-assertion-a=software")
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := keyLines(out)
	if !strings.Contains(lines, "client-assertion-docs-a") || strings.Contains(lines, "client-assertion-robots") ||
		!strings.Contains(lines, "identity-header-robots-b") || strings.Contains(out, "no site uses") {
		t.Fatalf("the purposes declared:\n%s\n%s", lines, out)
	}
	_, err = installation(t, files, "--site", "docs", "--site", "robots", "--installation", "vendor", "--key", "robots/client-assertion-a=software")
	if err == nil || !strings.Contains(err.Error(), "verify-only") || !strings.Contains(err.Error(), "robots/client-assertion-a") {
		t.Fatalf("a client-assertion key of a verify-only site: %v", err)
	}
}

// `session purposes` with the site files declares the client assertion's purposes of the login site only.
func TestThePurposesCommandDeclaresOnlyTheUsedPurposesWithSiteFiles(t *testing.T) {
	dir := t.TempDir()
	issuer := discovery(t)
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	docs := write("docs.yaml", siteFile("docs", "docs.example.test", issuer, ""))
	robots := write("robots.yaml", robotsSite("robots", "robots.example.test", issuer))
	var out bytes.Buffer
	var note bytes.Buffer
	prev := purposesNote
	purposesNote = &note
	t.Cleanup(func() { purposesNote = prev })
	if err := purposesCmd([]string{"--installation", "vendor", "--site", "docs", "--site", "robots", "--site-file", docs, "--site-file", robots}, &out); err != nil {
		t.Fatal(err)
	}
	set, err := purpose.Parse(&out)
	if err != nil {
		t.Fatal(err)
	}
	want := "client-assertion-docs-a client-assertion-docs-b identity-header-docs-a identity-header-docs-b identity-header-robots-a identity-header-robots-b wrapping-vendor"
	if got := strings.Join(set.Names(), " "); got != want {
		t.Fatalf("purposes:\n%s\nwant\n%s", got, want)
	}
	if note.Len() != 0 {
		t.Fatalf("a note with the site files given: %q", note.String())
	}
	// A --slot for a purpose that is not declared is refused, as for any other.
	if err := purposesCmd([]string{"--installation", "vendor", "--site", "docs", "--site", "robots", "--site-file", docs, "--site-file", robots,
		"--slot", "client-assertion-robots-a=9a"}, &bytes.Buffer{}); err == nil {
		t.Error("a slot of a purpose the verify-only site does not declare was accepted")
	}
	// A site without its file, a file of a site not named and a file twice are refused.
	for _, c := range [][]string{
		{"--installation", "vendor", "--site", "docs", "--site", "robots", "--site-file", docs},
		{"--site", "docs", "--site-file", docs, "--site-file", robots},
		{"--site", "docs", "--site-file", docs, "--site-file", docs},
		{"--site", "docs", "--site-file", filepath.Join(dir, "nothing.yaml")},
	} {
		if err := purposesCmd(c, &bytes.Buffer{}); err == nil {
			t.Errorf("%v: accepted", c)
		}
	}
}

// Without site files `session purposes` is what it was, all four signing purposes of each site, and says on stderr that a
// verify-only site declares fewer once its file is given.
func TestThePurposesCommandWithoutSiteFilesDeclaresAllFourAndSaysSo(t *testing.T) {
	var out, note bytes.Buffer
	prev := purposesNote
	purposesNote = &note
	t.Cleanup(func() { purposesNote = prev })
	if err := purposesCmd([]string{"--site", "docs"}, &out); err != nil {
		t.Fatal(err)
	}
	set, err := purpose.Parse(&out)
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 5 {
		t.Fatalf("%d purposes: %v", set.Len(), set.Names())
	}
	if n := strings.Count(note.String(), "\n"); n != 1 || !strings.Contains(note.String(), "verify-only") {
		t.Fatalf("the note: %q", note.String())
	}
}
