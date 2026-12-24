package main

import (
	"slices"
	"testing"

	"github.com/truvity/session/core"
)

// Decision 0057: the sites of one installation remove each other's email headers.
func TestEverySiteRemovesTheOtherSitesEmailHeader(t *testing.T) {
	issuer := discovery(t)
	a, err := installation(t, map[string]string{
		"site-docs": siteFile("docs", "docs.example.test", issuer, "email_header: x-remote-email\n"),
		"site-old":  siteFile("old", "old.example.test", issuer, ""),
	}, "--site", "docs", "--site", "old", "--installation", "vendor")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"docs.example.test", "old.example.test"} {
		d := checkAt(a, host, "/assets/x")
		for _, h := range []string{"x-remote-email", "x_remote_email", "x-auth-request-email"} {
			if d.Outcome != core.Allow || !slices.Contains(d.Remove, h) {
				t.Errorf("%s does not remove %s: %+v", host, h, d)
			}
		}
	}
}

func TestTheAuthorizerRefusesAnEmailHeader(t *testing.T) {
	if err := refuseEmailHeaderOnAPIGateway(core.Rules{}); err != nil {
		t.Fatalf("a site without one: %v", err)
	}
	if refuseEmailHeaderOnAPIGateway(core.Rules{EmailHeader: "x-auth-request-email"}) == nil {
		t.Fatal("a site with email_header was accepted")
	}
}
