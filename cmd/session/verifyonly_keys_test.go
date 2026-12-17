package main

import (
	"strings"
	"testing"

	"github.com/truvity/session/internal/kmstest"
)

// A site whose issuers are all verify-only (decision 0040, login: false) has no client assertion, so it has no key for one and no
// wrapped ring: the minter makes it no generation of one, the start reads no key for it, and the start does not call KMS for it. A login
// site on an anchor key reads that one key and has no wrapped ring of a client assertion either (decision 0052). The control is that
// the identity header's rings of both sites are made and read.
func TestAVerifyOnlySiteNeverCallsKMSForAClientAssertion(t *testing.T) {
	fake := kmsKeys(t, "alias/session/vendor/wrapping")
	anchor := fake.AddKey("alias/session/docs/client-assertion-a")
	// Keys a deployment may still have from before decision 0052: nothing may name them.
	fake.AddKey("alias/session/robots/client-assertion-a")
	fake.AddKey("alias/session/docs/identity-header-a")
	fake.AddKey("alias/session/robots/identity-header-a")

	issuer := discovery(t)
	a, err := installation(t, map[string]string{
		"site-docs":   siteFile("docs", "docs.example.test", issuer, ""),
		"site-robots": robotsSite("robots", "robots.example.test", issuer),
	}, "--site", "docs", "--site", "robots", "--installation", "vendor", "--anchor-client-assertion", "docs", "--key", "wrapping=awskms",
		"--key", "docs/client-assertion-a=awskms")
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 2 {
		t.Fatalf("%d sites served", a.table.Served())
	}

	// No call of any kind names a key under a path the wrapped rings no longer use, or the verify-only site's client assertion.
	for _, op := range []string{kmstest.OpDescribeKey, kmstest.OpGetPublicKey, kmstest.OpSign} {
		for id, c := range fake.Calls(op) {
			if strings.Contains(id, "robots/client-assertion") || strings.Contains(id, "identity-header") {
				t.Errorf("%s of %s, %d times: a key that a wrapped ring does not use was touched", op, id, c)
			}
		}
	}
	// The control: the anchor key of the login site is read by its ARN, so the double does see the driver's calls.
	read := 0
	for _, op := range []string{kmstest.OpDescribeKey, kmstest.OpGetPublicKey} {
		for id, c := range fake.Calls(op) {
			if id == anchor || id == "alias/session/docs/client-assertion-a" {
				read += c
			}
		}
	}
	if read == 0 {
		t.Error("the anchor key was not read: the double does not see the driver's calls, so the checks above prove nothing")
	}

	// The root saw pairs made and opened for the identity header of both sites, and for no client assertion: the login site is on an
	// anchor key and the other has no client.
	seen := map[string]bool{}
	for _, c := range fake.RootCalls() {
		seen[c.Context["scope"]+"/"+c.Context["purpose"]] = true
	}
	if !seen["docs/identity-header"] || !seen["robots/identity-header"] || seen["docs/client-assertion"] || seen["robots/client-assertion"] {
		t.Errorf("the root's calls by scope and purpose: %v", seen)
	}
}
