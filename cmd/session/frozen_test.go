package main

import (
	"context"
	"strings"
	"testing"

	"atoom.id/common/place"
	"github.com/aws/smithy-go"

	"github.com/truvity/session/internal/kmstest"
)

// authorizerBuild builds the authorizer of a minted installation of one site, as `session authorizer` does after the hardening.
func authorizerBuild(t *testing.T, m *mintStand) (*app, error) {
	t.Helper()
	var f serveFlags
	fs := newFlagSet("authorizer")
	commonFlags(fs, &f)
	if err := fs.Parse(append(m.args, "--audit-stdout")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_LAMBDA_RUNTIME_API", "127.0.0.1:1")
	f.harden.Place = place.Here()
	f.opensPairs = true
	a, err := build(context.Background(), f, false)
	if err == nil {
		t.Cleanup(a.close)
	}
	return a, err
}

func rootDecrypts(k *kmstest.KMS) int {
	n := 0
	for _, c := range k.RootCalls() {
		if c.Op == kmstest.OpDecrypt {
			n++
		}
	}
	return n
}

// Decision 0075: the authorizer's start opens the pair that signs now, so the first request that needs a signature makes no call on
// the root; and its blocks are timed by a clock without a monotonic reading.
func TestTheAuthorizerOpensThePairAtItsStart(t *testing.T) {
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", discovery(t), "")})
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	before := rootDecrypts(m.kms)
	a, err := authorizerBuild(t, m)
	if err != nil {
		t.Fatal(err)
	}
	opened := rootDecrypts(m.kms)
	if opened == before {
		t.Fatal("the start opened no pair")
	}
	if _, err := a.sites[0].ident.Sign(context.Background(), map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if n := rootDecrypts(m.kms); n != opened {
		t.Errorf("the first signature called the root %d time(s)", n-opened)
	}
	if now := a.f.clock(); now != now.Round(0) {
		// time.Time's == tells a monotonic reading from none, which Equal does not.
		t.Errorf("the blocks' clock has a monotonic reading: %v", now)
	}
}

// Decision 0070 for the authorizer: a key store that is not available at its start ends the start, after one attempt.
func TestTheAuthorizerDoesNotStartWithoutItsKeyStore(t *testing.T) {
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", discovery(t), "")})
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	before := rootDecrypts(m.kms)
	m.kms.Fail(kmstest.OpDecrypt, 100, &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"})
	_, err := authorizerBuild(t, m)
	if err == nil || !strings.Contains(err.Error(), "the key store is not available") {
		t.Fatalf("build = %v, want the start to end", err)
	}
	if n := rootDecrypts(m.kms) - before; n != 1 {
		t.Errorf("%d calls of the root, want one attempt with one failed call", n)
	}
}
