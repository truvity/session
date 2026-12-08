package main

import (
	"context"
	"fmt"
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

// `--signing-slot client-assertion=...` names a ring a verify-only site does not have: that site is not served, with the reason.
func TestSigningSlotOfTheClientAssertionIsRefusedForAVerifyOnlySite(t *testing.T) {
	issuer := discovery(t)
	_, err := installation(t, map[string]string{"site-robots": robotsSite("robots", "robots.example.test", issuer)},
		"--site", "robots", "--signing-slot", signin.PurposeClientAssertion+"=b")
	if err == nil || !strings.Contains(err.Error(), "verify-only") || !strings.Contains(err.Error(), "--signing-slot client-assertion") {
		t.Fatalf("got %v", err)
	}
}
