package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/truvity/atoom/key/purpose"

	"github.com/truvity/session/internal/kmstest"
)

// kmsKeys provisions the aliases in the double, and makes the process's KMS client the double, until the test ends. The installation's
// root key is added by installation (withRoot) to the same double.
func kmsKeys(t *testing.T, aliases ...string) *kmstest.KMS {
	t.Helper()
	fake := kmstest.New()
	for _, alias := range aliases {
		if strings.HasSuffix(alias, "/wrapping") {
			fake.AddAgreementKey(alias)
			continue
		}
		fake.AddKey(alias)
	}
	useKMS(t, fake)
	return fake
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

// Decision 0052: the wrapped rings hold no key of the key port, so an installation on awskms needs the wrapping key and the root, and
// nothing for the client assertion or the identity header: the start declares neither, whatever the sites are.
func TestAnInstallationOnAwsKMSNeedsOnlyTheWrappingKeyAndTheRoot(t *testing.T) {
	kmsKeys(t, "alias/session/robots/wrapping")
	issuer := discovery(t)
	var a *app
	var err error
	out := logged(t, func() {
		a, err = installation(t, map[string]string{"site-robots": robotsSite("robots", "robots.example.test", issuer)},
			"--site", "robots", "--key", "wrapping=awskms")
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	lines := keyLines(out)
	if strings.Contains(lines, "client-assertion") || strings.Contains(lines, "identity-header") || !strings.Contains(lines, "wrapping-robots") ||
		!strings.Contains(lines, "root-robots") {
		t.Fatalf("the purposes declared:\n%s", lines)
	}
}

// The four slots of decisions 0038 and 0050 are retired: a deployment that still passes one is refused at the start, with the reason,
// and does not start believing the value is honoured. `--signing-slot` and `--key SLOT=none` go with them.
func TestTheRetiredSlotFlagsAreRefused(t *testing.T) {
	issuer := discovery(t)
	files := map[string]string{"site-docs": siteFile("docs", "docs.example.test", issuer, "")}
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"client-assertion-b", []string{"--key", "client-assertion-b=software"}, "retired"},
		{"identity-header-a", []string{"--key", "identity-header-a=awskms"}, "retired"},
		{"identity-header-b", []string{"--key", "identity-header-b=software"}, "retired"},
		{"a site's identity-header-a", []string{"--key", "docs/identity-header-a=software"}, "retired"},
		{"the spare slot none", []string{"--key", "client-assertion-b=none"}, "retired"},
		{"the anchor key of a site that is not on one", []string{"--key", "client-assertion-a=software"}, "client-assertion-a"},
	} {
		_, err := installation(t, files, append([]string{"--site", "docs", "--installation", "vendor"}, c.args...)...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	// --signing-slot is not a flag any more.
	var f serveFlags
	fs := newFlagSet("serve")
	commonFlags(fs, &f)
	fs.SetOutput(&bytes.Buffer{})
	if err := fs.Parse([]string{"--signing-slot", "client-assertion=b"}); err == nil {
		t.Error("--signing-slot was accepted")
	}
}

// An anchor client-assertion key (decision 0052, "the named exception") is declared for the sites --anchor-client-assertion names and
// only for them: a verify-only site beside a login site declares none, and naming it is refused with the reason.
func TestTheAnchorKeyIsDeclaredForTheNamedLoginSiteOnly(t *testing.T) {
	issuer := discovery(t)
	files := map[string]string{
		"site-docs":   siteFile("docs", "docs.example.test", issuer, ""),
		"site-robots": robotsSite("robots", "robots.example.test", issuer),
	}
	var out string
	var err error
	out = logged(t, func() {
		_, err = installation(t, files, "--site", "docs", "--site", "robots", "--installation", "vendor", "--anchor-client-assertion", "docs")
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := keyLines(out)
	if !strings.Contains(lines, "client-assertion-docs-a") || strings.Contains(lines, "client-assertion-robots") || strings.Contains(lines, "identity-header") {
		t.Fatalf("the purposes declared:\n%s", lines)
	}
	_, err = installation(t, files, "--site", "docs", "--site", "robots", "--installation", "vendor", "--anchor-client-assertion", "robots")
	if err == nil || !strings.Contains(err.Error(), "verify-only") || !strings.Contains(err.Error(), "robots") {
		t.Fatalf("an anchor key for a verify-only site: %v", err)
	}
	_, err = installation(t, files, "--site", "docs", "--site", "robots", "--installation", "vendor", "--anchor-client-assertion", "wiki")
	if err == nil || !strings.Contains(err.Error(), "not a site") {
		t.Fatalf("an anchor key for a site that is not served: %v", err)
	}
}

// `session purposes` declares the wrapping key, the anchor keys named, and with --root-for the root: the wrapped rings need no
// purpose of the key port.
func TestThePurposesCommandDeclaresTheWrappingKeyTheAnchorsAndTheRoot(t *testing.T) {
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
	var note bytes.Buffer
	prev := purposesNote
	purposesNote = &note
	t.Cleanup(func() { purposesNote = prev })
	names := func(args ...string) (string, error) {
		var out bytes.Buffer
		if err := purposesCmd(args, &out); err != nil {
			return "", err
		}
		set, err := purpose.Parse(&out)
		if err != nil {
			return "", err
		}
		return strings.Join(set.Names(), " "), nil
	}
	base := []string{"--installation", "vendor", "--site", "docs", "--site", "robots", "--site-file", docs, "--site-file", robots}
	if got, err := names(base...); err != nil || got != "wrapping-vendor" {
		t.Fatalf("no anchor, no root: %q %v", got, err)
	}
	if got, err := names(append(base, "--anchor-client-assertion", "docs", "--root-for", "serve")...); err != nil ||
		got != "client-assertion-docs-a root-vendor wrapping-vendor" {
		t.Fatalf("serve: %q %v", got, err)
	}
	// A minter holds the root and nothing else, with the one operation encrypt.
	var out bytes.Buffer
	if err := purposesCmd(append(base, "--anchor-client-assertion", "docs", "--root-for", "mint"), &out); err != nil {
		t.Fatal(err)
	}
	set, err := purpose.Parse(&out)
	if err != nil || strings.Join(set.Names(), " ") != "root-vendor" {
		t.Fatalf("mint: %v %v", set.Names(), err)
	}
	if d, _ := set.Lookup("root-vendor"); len(d.Operations) != 1 || d.Operations[0] != purpose.Encrypt {
		t.Fatalf("the minter's root: %+v", d)
	}
	if note.Len() != 0 {
		t.Fatalf("a note with the site files given: %q", note.String())
	}
	// A --slot for a purpose that is not declared is refused, as for any other.
	if err := purposesCmd(append(base, "--slot", "client-assertion-robots-a=9a"), &bytes.Buffer{}); err == nil {
		t.Error("a slot of a purpose the verify-only site does not declare was accepted")
	}
	// An anchor key for a verify-only site, a site that is not named, a root for no process, a site without its file, a file of a
	// site not named and a file twice are refused.
	for _, c := range [][]string{
		append(append([]string{}, base...), "--anchor-client-assertion", "robots"),
		append(append([]string{}, base...), "--anchor-client-assertion", "wiki"),
		append(append([]string{}, base...), "--root-for", "ring"),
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

// Without site files `session purposes` says on stderr that a verify-only site's anchor key is refused only once its file is given.
func TestThePurposesCommandWithoutSiteFilesSaysSo(t *testing.T) {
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
	if set.Len() != 1 || set.Names()[0] != "wrapping-docs" {
		t.Fatalf("%d purposes: %v", set.Len(), set.Names())
	}
	if n := strings.Count(note.String(), "\n"); n != 1 || !strings.Contains(note.String(), "verify-only") {
		t.Fatalf("the note: %q", note.String())
	}
}
