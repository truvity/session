package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"connectrpc.com/connect"

	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"

	"github.com/truvity/session/internal/signin"
)

// robotsSite is a site whose only issuer is verify-only (decision 0040, login: false): bearer callers and public routes.
func robotsSite(name, host, issuer string) string {
	return fmt.Sprintf(`site: %s
host: %s
issuers:
  - id: robots
    login: false
    issuer: %s
routes:
  - match: { prefix: /assets/ }
    mode: public
  - match: { prefix: / }
    mode: session
    callers: bearer
    bearer: { audience: https://api.example.test/ }
`, name, host, issuer)
}

// ringsOf are the purposes of a site's token block, as `session ring show` lists them.
func ringsOf(t *testing.T, s *siteApp) []string {
	t.Helper()
	res, err := s.tokens.Ring(context.Background(), connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range res.Msg.GetRings() {
		out = append(out, r.GetPurpose())
	}
	return out
}

// A site of verify-only issuers alone has no client assertion and no ring for one, beside a site with a login issuer in the same
// installation. The key slots are the installation's (decision 0039, D4): both sites declare the client assertion's, and
// `--key client-assertion-a=...` stays valid.
func TestAVerifyOnlySiteBesideALoginSiteInOneInstallation(t *testing.T) {
	issuer := discovery(t)
	a, err := installation(t, map[string]string{
		"site-docs":   siteFile("docs", "docs.example.test", issuer, ""),
		"site-robots": robotsSite("robots", "robots.example.test", issuer),
	}, "--site", "docs", "--site", "robots", "--installation", "vendor", "--key", "client-assertion-a=software")
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 2 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	byName := map[string]*siteApp{}
	for _, s := range a.sites {
		byName[s.name] = s
	}
	if got := strings.Join(ringsOf(t, byName["docs"]), " "); got != "client-assertion identity-header" {
		t.Fatalf("the login site's rings: %s", got)
	}
	if got := strings.Join(ringsOf(t, byName["robots"]), " "); got != "identity-header" {
		t.Fatalf("the verify-only site's rings: %s", got)
	}
	if byName["robots"].signer.Tokens != nil {
		t.Fatal("the verify-only site has a client assertion signer")
	}
}

// signingSlotOf is the slot a site's ring of the purpose signs with, as `session ring show` prints it.
func signingSlotOf(t *testing.T, s *siteApp, purposeName string) string {
	t.Helper()
	var out bytes.Buffer
	if err := ringShow(context.Background(), s.tokens, &out); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && f[0] == purposeName && f[4] == "yes" {
			return f[1]
		}
	}
	t.Fatalf("no signing key of %s:\n%s", purposeName, out.String())
	return ""
}

// logged runs fn with the process logger writing to the buffer it returns.
func logged(t *testing.T, fn func()) string {
	t.Helper()
	var buf lockedBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)
	fn()
	return buf.String()
}

// A --signing-slot without SITE/ is for every site that has the ring: a verify-only site has no client-assertion ring, so the value
// is not for it. Both sites load, the login site signs with the slot, and one info line names the site that skipped it.
func TestAnInstallationWideClientAssertionSlotSkipsAVerifyOnlySite(t *testing.T) {
	issuer := discovery(t)
	var a *app
	var err error
	out := logged(t, func() {
		a, err = installation(t, map[string]string{
			"site-docs":   siteFile("docs", "docs.example.test", issuer, ""),
			"site-robots": robotsSite("robots", "robots.example.test", issuer),
		}, "--site", "docs", "--site", "robots", "--installation", "vendor", "--signing-slot", signin.PurposeClientAssertion+"=b")
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 2 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	byName := map[string]*siteApp{}
	for _, s := range a.sites {
		byName[s.name] = s
	}
	if got := signingSlotOf(t, byName["docs"], signin.PurposeClientAssertion); got != "client-assertion-docs-b" {
		t.Fatalf("the login site signs the client assertion with %s", got)
	}
	if got := strings.Join(ringsOf(t, byName["robots"]), " "); got != "identity-header" {
		t.Fatalf("the verify-only site's rings: %s", got)
	}
	const line = "the site's issuers are all verify-only; the installation-wide --signing-slot client-assertion is not for it"
	if n := strings.Count(out, line); n != 1 || !strings.Contains(out, "site=robots") || strings.Contains(out, "site=docs\"") {
		t.Fatalf("the info line, %d times:\n%s", n, out)
	}
}

// `SITE/client-assertion=...` names a ring a verify-only site does not have: that site is not served, with the reason.
func TestSigningSlotOfTheClientAssertionNamingAVerifyOnlySiteIsRefused(t *testing.T) {
	issuer := discovery(t)
	_, err := installation(t, map[string]string{"site-robots": robotsSite("robots", "robots.example.test", issuer)},
		"--site", "robots", "--signing-slot", "robots/"+signin.PurposeClientAssertion+"=b")
	if err == nil || !strings.Contains(err.Error(), "verify-only") || !strings.Contains(err.Error(), "--signing-slot client-assertion") {
		t.Fatalf("got %v", err)
	}
}
