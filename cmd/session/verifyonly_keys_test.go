package main

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/truvity/atoom/key/awskms"

	"github.com/truvity/session/internal/kmstest"
)

// A site whose issuers are all verify-only (decision 0040, login: false) never reads its client-assertion keys: the key slots are
// the installation's and stay declared (decision 0039, D4), but the awskms driver is lazy, openSigning leaves the client assertion's
// ring out of such a site, and the seal block ensures only the wrapping key and the purposes of the rings it has. So a verify-only
// site's client-assertion keys may be provisioned later, or stay provisioned and unused, and the start does not call KMS for them.
// The control is the login site beside it, whose client-assertion keys are read.
func TestAVerifyOnlySiteNeverCallsKMSForItsClientAssertionKeys(t *testing.T) {
	fake := kmstest.New()
	arns := map[string]string{}
	arns["alias/session/vendor/wrapping"] = fake.AddAgreementKey("alias/session/vendor/wrapping")
	// The deployment's keys: all four of the login site, and the identity header's two of the verify-only site. The verify-only
	// site's client-assertion keys are NOT provisioned.
	for _, slot := range []string{
		"docs/client-assertion-a", "docs/client-assertion-b", "docs/identity-header-a", "docs/identity-header-b",
		"robots/identity-header-a", "robots/identity-header-b",
	} {
		alias := "alias/session/" + slot
		arns[alias] = fake.AddKey(alias)
	}
	prev := openKMS
	openKMS = func(aws.Config, serveFlags) awskms.API { return fake }
	t.Cleanup(func() { openKMS = prev })

	issuer := discovery(t)
	a, err := installation(t, map[string]string{
		"site-docs":   siteFile("docs", "docs.example.test", issuer, ""),
		"site-robots": robotsSite("robots", "robots.example.test", issuer),
	}, "--site", "docs", "--site", "robots", "--installation", "vendor",
		"--key", "wrapping=awskms", "--key", "client-assertion-a=awskms", "--key", "client-assertion-b=awskms",
		"--key", "identity-header-a=awskms", "--key", "identity-header-b=awskms")
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 2 {
		t.Fatalf("%d sites served", a.table.Served())
	}

	// named is how many calls of the operations named a key by its alias or by its ARN.
	named := func(alias string, ops ...string) int {
		n := 0
		for _, op := range ops {
			for id, c := range fake.Calls(op) {
				if id == alias || id == arns[alias] {
					n += c
				}
			}
		}
		return n
	}

	// No call of any kind names a key of the verify-only site's client assertion, by alias or by anything under its path.
	for _, op := range []string{kmstest.OpDescribeKey, kmstest.OpGetPublicKey, kmstest.OpSign} {
		for id, c := range fake.Calls(op) {
			if strings.Contains(id, "robots/client-assertion") {
				t.Errorf("%s of %s, %d times: the verify-only site's client-assertion key was touched", op, id, c)
			}
		}
	}
	if n := named("alias/session/robots/client-assertion-a", kmstest.OpDescribeKey, kmstest.OpGetPublicKey, kmstest.OpSign) +
		named("alias/session/robots/client-assertion-b", kmstest.OpDescribeKey, kmstest.OpGetPublicKey, kmstest.OpSign); n != 0 {
		t.Errorf("%d calls for the verify-only site's client-assertion keys", n)
	}

	// The control: the login site's client-assertion keys are read, and so are the identity header's keys of both sites.
	for _, alias := range []string{
		"alias/session/docs/client-assertion-a", "alias/session/docs/client-assertion-b",
		"alias/session/docs/identity-header-a", "alias/session/docs/identity-header-b",
		"alias/session/robots/identity-header-a", "alias/session/robots/identity-header-b",
	} {
		if named(alias, kmstest.OpDescribeKey, kmstest.OpGetPublicKey) == 0 {
			t.Errorf("%s was not read: the double does not see the driver's calls, so the checks above prove nothing", alias)
		}
	}
	if named("alias/session/vendor/wrapping", kmstest.OpDescribeKey) == 0 {
		t.Error("the wrapping key was not read")
	}
}
