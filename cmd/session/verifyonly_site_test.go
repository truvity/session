package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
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

// ringsOf are the purposes of a site's wrapped token block, as `session ring show` lists them.
func ringsOf(t *testing.T, s *siteApp) []string {
	t.Helper()
	res, err := s.ident.Tokens.Ring(context.Background(), connect.NewRequest(&tokenv1.RingRequest{}))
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
// installation.
func TestAVerifyOnlySiteBesideALoginSiteInOneInstallation(t *testing.T) {
	issuer := discovery(t)
	a, err := installation(t, map[string]string{
		"site-docs":   siteFile("docs", "docs.example.test", issuer, ""),
		"site-robots": robotsSite("robots", "robots.example.test", issuer),
	}, "--site", "docs", "--site", "robots", "--installation", "vendor")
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

// A site on an anchor client-assertion key signs the client assertion with the anchor key, which is not in the wrapped block, and the
// identity header on the wrapped ring: two token blocks, and `session ring show` lists both rings.
func TestASiteOnAnAnchorKeyHasTwoTokenBlocks(t *testing.T) {
	issuer := discovery(t)
	a, err := installation(t, map[string]string{"site-docs": siteFile("docs", "docs.example.test", issuer, "")},
		"--site", "docs", "--installation", "vendor", "--anchor-client-assertion", "docs")
	if err != nil {
		t.Fatal(err)
	}
	s := a.sites[0]
	if len(s.tokens) != 2 || s.signer.Tokens == nil || s.ident.Tokens == nil {
		t.Fatalf("%d token blocks", len(s.tokens))
	}
	if got := strings.Join(ringsOf(t, s), " "); got != "identity-header" {
		t.Fatalf("the wrapped block's rings: %s", got)
	}
	res, err := s.signer.Tokens.Ring(context.Background(), connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	rings := res.Msg.GetRings()
	if len(rings) != 1 || rings[0].GetPurpose() != "client-assertion" || len(rings[0].GetKeys()) != 1 || rings[0].GetKeys()[0].GetSlot() != "client-assertion-docs-a" {
		t.Fatalf("the anchor ring: %v", rings)
	}
	jwk, err := s.signer.JWK(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.signer.ClientAssertion(context.Background(), "session-docs", "https://issuer.example.test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if jwk.KeyID == "" {
		t.Fatal("the anchor key has no kid")
	}
}
