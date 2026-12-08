package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// A site whose issuers are all verify-only (decision 0040, login: false) has no client and makes no client assertion: `session ring
// show` lists the identity header's ring and no ring of the client assertion, and the start's records name no client-assertion ring. Its client-assertion keys are still provisioned, unused (decision 0039, D4).
func TestTheRingCommandsSkipTheClientAssertionOfAVerifyOnlySite(t *testing.T) {
	out := &lockedBuffer{}
	b, kr := ringBlocksFor(t, out, false)
	kr.Wait()
	var show bytes.Buffer
	if err := ringShow(context.Background(), b.Tokens, &show); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(show.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "PURPOSE") || !strings.Contains(lines[1], "identity-header-docs-a") ||
		strings.Contains(show.String(), "client-assertion") {
		t.Fatalf("show:\n%s", show.String())
	}
	if got := signingKeyRecords(t, out.String()); strings.Join(got, ",") != "identity-header joined reconcile" {
		t.Fatalf("the start's records: %v", got)
	}
	// A ring that is not there cannot be revoked.
	if err := ringRevoke(context.Background(), b.Tokens, "client-assertion", "a-kid", &bytes.Buffer{}); err == nil {
		t.Fatal("a revoke of the ring of a client assertion that the site does not have")
	}
}
