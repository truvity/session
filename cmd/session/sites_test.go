package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"atoom.id/key/awskms"
	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0039: an installation of several sites, started as `session serve` starts it, over a directory of site files, the
// software key driver, the store double and a fake issuer for each site that answers its discovery document.

// discovery is an issuer that answers its discovery document with a PAR endpoint, as the sign-in handler needs it.
func discovery(t testing.TB) string {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth", "token_endpoint": srv.URL + "/token",
			"jwks_uri": srv.URL + "/jwks", "pushed_authorization_request_endpoint": srv.URL + "/par",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func siteFile(name, host, issuer, extra string) string {
	return fmt.Sprintf(`site: %s
host: %s
issuers:
  - id: corp
    label: Example Corp
    issuer: %s
    client:
      id: session-%s
      auth: private_key_jwt
    scopes: [openid]
%sroutes:
  - match: { prefix: /assets/ }
    mode: public
  - match: { prefix: / }
    mode: session
`, name, host, issuer, name, extra)
}

// testRootInstallation is the installation of the root's encryption context in these tests, as the platform would pin it.
const testRootInstallation = "devel/shared-session-test"

// activeKMS is the double the process's KMS client is, while a test has put one there (useKMS).
var activeKMS *kmstest.KMS

// rootsAdded are the root keys added to a double, by installation: a second start of the same installation finds the same key.
var rootsAdded = map[*kmstest.KMS]map[string]bool{}

// useKMS makes fake the process's KMS client until the test ends.
func useKMS(t testing.TB, fake *kmstest.KMS) {
	t.Helper()
	prev, prevActive := openKMS, activeKMS
	openKMS = func(aws.Config, serveFlags) awskms.API { return fake }
	activeKMS = fake
	t.Cleanup(func() { openKMS, activeKMS = prev, prevActive })
}

// flagValue is the value of the flag in args, "" when it is not there.
func flagValue(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// withRoot adds what an installation needs for the wrapped rings (decision 0052) unless the test names its own --root-installation: the
// root on AWS KMS, in the double the process's KMS client is (made if no test put one there), with its key under the alias the start
// looks for, and the platform's string for the installation.
func withRoot(t testing.TB, args []string) []string {
	t.Helper()
	if slices.Contains(args, "--root-installation") {
		return args
	}
	inst := flagValue(args, "--installation")
	if inst == "" {
		inst = flagValue(args, "--site")
	}
	if inst == "" {
		inst = "docs" // an installation without --site is the one site of its document: the tests' sites are docs
	}
	if activeKMS == nil {
		useKMS(t, kmstest.New())
	}
	if rootsAdded[activeKMS] == nil {
		rootsAdded[activeKMS] = map[string]bool{}
	}
	if !rootsAdded[activeKMS][inst] {
		activeKMS.AddRootKey("alias/session/" + inst + "/root")
		rootsAdded[activeKMS][inst] = true
	}
	return append(slices.Clone(args), "--root-installation", testRootInstallation, "--root-key", "awskms")
}

// installation starts the installation over the files given, name to its text, and returns it. The store is the in-process double.
func installation(t testing.TB, files map[string]string, args ...string) (*app, error) {
	t.Helper()
	return installationWith(t, files, func(*serveFlags) {}, args...)
}

// installationWith is installation with a last word on the flags, right before the app is built.
func installationWith(t testing.TB, files map[string]string, last func(*serveFlags), args ...string) (*app, error) {
	t.Helper()
	args = withRoot(t, args)
	dir, keyDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name+".jws"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mem := storetest.New(nil)
	prev := openStore
	openStore = func(context.Context, aws.Config, serveFlags) (*atoomx.Store, error) {
		items, stop := mem.Client()
		return &atoomx.Store{Items: items, Stop: stop}, nil
	}
	t.Cleanup(func() { openStore = prev })
	t.Setenv("AWS_REGION", "eu-west-1")
	var f serveFlags
	fs := newFlagSet("serve")
	commonFlags(fs, &f)
	all := append([]string{"--config-dir", dir, "--key-dir", keyDir, "--dynamodb-table", "t", "--audit-stdout"}, args...)
	if err := fs.Parse(all); err != nil {
		t.Fatal(err)
	}
	if err := f.required(); err != nil {
		return nil, err
	}
	// The generations of the wrapped rings are made by `session mint` before the service starts (decision 0052): the one run a
	// deployment makes before it rolls the service. A failure is the service's to meet: the start then has no generation to sign with.
	if f.rootInstallation != "" {
		var minted bytes.Buffer
		if err := runMint(context.Background(), f, &minted); err != nil {
			t.Logf("mint: %v", err)
		}
	}
	last(&f)
	a, err := build(context.Background(), f, true)
	if err == nil {
		t.Cleanup(a.close)
	}
	return a, err
}

func checkAt(a *app, host, path string) core.Decision {
	return a.table.Check(context.Background(), core.Request{Method: "GET", Host: host, Path: path, Header: http.Header{}})
}

func TestTwoSitesOfOneInstallationAnswerOnTheirHosts(t *testing.T) {
	issuer := discovery(t)
	a, err := installation(t, map[string]string{
		"site-docs": siteFile("docs", "docs.example.test", issuer, ""),
		"site-wiki": siteFile("wiki", "Wiki.Example.Test:443", issuer, ""),
	}, "--site", "docs", "--site", "wiki", "--installation", "vendor")
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 2 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	// A public route is the same at both; a protected one is a redirect to that site's own sign-in; the host is matched exactly
	// after lower-casing and dropping a port 443.
	for _, host := range []string{"docs.example.test", "DOCS.example.test", "docs.example.test:443", "wiki.example.test"} {
		if d := checkAt(a, host, "/assets/x"); d.Outcome != core.Allow {
			t.Fatalf("%s /assets/x: %+v", host, d)
		}
		if d := checkAt(a, host, "/app"); d.Status != http.StatusUnauthorized || d.Reason != "login_required" {
			t.Fatalf("%s /app: %+v", host, d)
		}
	}
	for _, host := range []string{"", "other.example.test", "docs.example.test:8443", "sub.docs.example.test", "docs.example.test."} {
		if d := checkAt(a, host, "/assets/x"); d.Status != http.StatusNotFound || d.Reason != "no_site" || d.Outcome == core.Allow {
			t.Fatalf("host %q: %+v", host, d)
		}
	}
	// The sign-in paths answer by host too.
	for host, want := range map[string]int{"docs.example.test": http.StatusOK, "wiki.example.test": http.StatusOK, "other.example.test": http.StatusNotFound} {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+core.PathSignIn, nil)
		w := httptest.NewRecorder()
		a.table.ServeHTTP(w, r)
		if w.Code != want && (host == "other.example.test" || w.Code != http.StatusFound) {
			t.Fatalf("%s %s: %d", host, core.PathSignIn, w.Code)
		}
	}
	// Each site's cookies, keys and store items are its own.
	byName := map[string]*siteApp{}
	for _, s := range a.sites {
		byName[s.name] = s
	}
	if byName["docs"].core.CookieName() == byName["wiki"].core.CookieName() {
		t.Fatal("two sites share a cookie")
	}
	if byName["docs"].core.StorePrefix() != "docs/" || byName["wiki"].core.StorePrefix() != "wiki/" {
		t.Fatal("a store prefix is not the site's")
	}
	var up strings.Builder
	if err := a.table.WriteMetrics(&up); err != nil || !strings.Contains(up.String(), `session_site_up{site="docs"} 1`) ||
		!strings.Contains(up.String(), `session_site_up{site="wiki"} 1`) || !strings.Contains(up.String(), "session_no_site_total 6") {
		t.Fatalf("metrics (%v):\n%s", err, up.String())
	}
}

// D4: each site is loaded alone. A site with a file that does not parse, one whose policy document is not there and one that takes the host
// of another are not served, and answer 503 on their hosts; the others serve; the start fails only when none does.
func TestASiteThatFailsAtStartAnswers503AndTheOthersServe(t *testing.T) {
	issuer := discovery(t)
	pin := "policy:\n  document: policy-missing\n"
	a, err := installation(t, map[string]string{
		"site-docs":  siteFile("docs", "docs.example.test", issuer, ""),
		"site-nobun": siteFile("nobun", "nobundle.example.test", issuer, pin),
		"site-torn":  "site: torn\nhost: torn.example.test\nsurprise: 1\n",
		"site-one":   siteFile("one", "twin.example.test", issuer, ""),
		"site-two":   siteFile("two", "TWIN.example.test", issuer, ""),
		// site-ghost has no file at all: its host is not known, so it answers 404 like any host nobody has.
	}, "--site", "docs", "--site", "nobun", "--site", "torn", "--site", "one", "--site", "two", "--site", "ghost", "--installation", "vendor")
	if err != nil {
		t.Fatalf("one good site and the start fails: %v", err)
	}
	if a.table.Served() != 1 {
		t.Fatalf("%d sites served, want 1", a.table.Served())
	}
	if d := checkAt(a, "docs.example.test", "/assets/x"); d.Outcome != core.Allow {
		t.Fatalf("the good site: %+v", d)
	}
	for _, host := range []string{"nobundle.example.test", "torn.example.test", "twin.example.test"} {
		d := checkAt(a, host, "/assets/x")
		if d.Outcome != core.Unavailable || d.Status != http.StatusServiceUnavailable || d.Reason != "site_unavailable" {
			t.Fatalf("%s: %+v", host, d)
		}
		w := httptest.NewRecorder()
		a.table.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+host+core.PathSignIn, nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s sign-in: %d", host, w.Code)
		}
	}
	if d := checkAt(a, "ghost.example.test", "/"); d.Reason != "no_site" {
		t.Fatalf("a site with no file: %+v", d)
	}
	var m strings.Builder
	_ = a.table.WriteMetrics(&m)
	for _, want := range []string{`session_site_up{site="docs"} 1`, `session_site_up{site="nobun"} 0`, `session_site_up{site="torn"} 0`,
		`session_site_up{site="one"} 0`, `session_site_up{site="two"} 0`, `session_site_up{site="ghost"} 0`} {
		if !strings.Contains(m.String(), want) {
			t.Fatalf("no %s in\n%s", want, m.String())
		}
	}
	// A good installation's start fails only when no site can be served.
	_, err = installation(t, map[string]string{
		"site-torn": "site: torn\nhost: torn.example.test\nsurprise: 1\n",
	}, "--site", "torn")
	if err == nil || !strings.Contains(err.Error(), "no site can be served") {
		t.Fatalf("no site serves: %v", err)
	}
}

// A site file that is another site's (its name is not the flag's), and a policy document or error page that is a site file of the
// installation, are refused for that site.
func TestASiteFileNamesItsOwnSiteAndOwnDocuments(t *testing.T) {
	issuer := discovery(t)
	a, err := installation(t, map[string]string{
		"site-docs": siteFile("docs", "docs.example.test", issuer, ""),
		"site-wiki": siteFile("docs", "wiki.example.test", issuer, ""),
		"site-blog": siteFile("blog", "blog.example.test", issuer, "error_page: site-docs\n"),
	}, "--site", "docs", "--site", "wiki", "--site", "blog", "--installation", "vendor")
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 {
		t.Fatalf("%d served", a.table.Served())
	}
	for _, s := range a.table.Sites() {
		if s.Name != "docs" && s.Err == nil {
			t.Fatalf("%s is served", s.Name)
		}
	}
}

// D11: an installation started with no --site is the one site of the document site, answering whatever host arrives.
func TestAnInstallationWithoutSiteIsTheOneSiteOfToday(t *testing.T) {
	issuer := discovery(t)
	a, err := installation(t, map[string]string{"site": siteFile("docs", "docs.example.test", issuer, "")})
	if err != nil {
		t.Fatal(err)
	}
	if a.installation != "docs" || a.names[0] != "docs" {
		t.Fatalf("installation %q, sites %v", a.installation, a.names)
	}
	for _, host := range []string{"docs.example.test", "internal-service:8080", ""} {
		if d := checkAt(a, host, "/assets/x"); d.Outcome != core.Allow {
			t.Fatalf("host %q: %+v", host, d)
		}
	}
}

func TestTheSiteFlags(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--site", "a", "--site", "b"}, "--installation is required"},
		{[]string{"--site", "a", "--site", "a", "--installation", "x"}, "given twice"},
		{[]string{"--site", "A"}, "1 to 32"},
		{[]string{"--site", "a", "--installation", "Bad_Name"}, "--installation"},
		{[]string{"--site", "a", "--site-max-inflight", "-1"}, "not negative"},
		{[]string{"--site", "a", "--source-appconfig", "app/env/profile"}, "give APP/ENV"},
		{[]string{"--source-appconfig", "app/env"}, "is not APP/ENV/PROFILE"},
	} {
		var f serveFlags
		fs := newFlagSet("serve")
		commonFlags(fs, &f)
		args := append([]string{"--dynamodb-table", "t", "--audit-stdout"}, c.args...)
		if !strings.Contains(strings.Join(c.args, " "), "--source-appconfig") {
			args = append(args, "--config-dir", "/etc/session")
		}
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		if err := f.required(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	var f serveFlags
	fs := newFlagSet("serve")
	commonFlags(fs, &f)
	if err := fs.Parse([]string{"--site", "a", "--site", "b", "--installation", "x", "--config-dir", "/d", "--dynamodb-table", "t", "--source-appconfig", ""}); err != nil {
		t.Fatal(err)
	}
	if f.siteDocument("a") != "site-a" || (serveFlags{}).siteDocument("") != "site" {
		t.Fatal("the site documents")
	}
	if _, _, _, err := appConfigPath("app/env", true); err != nil {
		t.Fatal(err)
	}
}

// D9: --site-max-inflight is the cap of every site (the behaviour over the cap is tested in internal/sites).
func TestTheInflightCapReachesEverySite(t *testing.T) {
	issuer := discovery(t)
	a, err := installation(t, map[string]string{
		"site-docs": siteFile("docs", "docs.example.test", issuer, ""),
		"site-wiki": siteFile("wiki", "wiki.example.test", issuer, ""),
	}, "--site", "docs", "--site", "wiki", "--installation", "vendor", "--site-max-inflight", "1")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range a.table.Sites() {
		if s.MaxInflight != 1 {
			t.Fatalf("the cap of %s is %d", s.Name, s.MaxInflight)
		}
	}
}
