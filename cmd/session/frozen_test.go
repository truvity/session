package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/blocks/token"
	tokenv1 "atoom.id/blocks/token/gen/atoom/token/v1alpha1"
	"atoom.id/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"atoom.id/common/harden"
	"atoom.id/common/place"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/smithy-go"

	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/freezetest"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
)

// authorizerBuild builds the authorizer of a minted installation, as `session authorizer` does after the hardening.
func authorizerBuild(t *testing.T, m *mintStand) (*app, error) {
	t.Helper()
	return authorizerBuildAt(t, m, nil)
}

// authorizerBuildAt is authorizerBuild with a clock in place of the one that build chooses.
func authorizerBuildAt(t *testing.T, m *mintStand, clock func() time.Time) (*app, error) {
	t.Helper()
	f := serveFlags{}
	fs := newFlagSet("authorizer")
	commonFlags(fs, &f)
	if err := fs.Parse(append(m.args, "--audit-stdout")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_LAMBDA_RUNTIME_API", "127.0.0.1:1")
	f.harden.Place = place.Here()
	f.opensPairs = true
	f.clock = clock
	a, err := build(context.Background(), f, false)
	if err == nil {
		t.Cleanup(a.close)
	}
	return a, err
}

// mintedSites is a minted installation of the sites.
func mintedSites(t *testing.T, names ...string) *mintStand {
	t.Helper()
	files := map[string]string{}
	for _, n := range names {
		files[n] = siteFile(n, n+".example.test", discovery(t), "")
	}
	m := newMintStand(t, files)
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	return m
}

const (
	notOpened = "the signing pair is not opened at the start; a request that needs it tries again"
	notSent   = "the audit record of a signing key's change is not sent yet, and is lost if the process is not run again"
)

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
	m := mintedSites(t, "docs")
	log := captureLog(t)
	before := rootDecrypts(m.kms)
	a, err := authorizerBuild(t, m)
	if err != nil {
		t.Fatal(err)
	}
	opened := rootDecrypts(m.kms)
	if opened == before {
		t.Fatal("the start opened no pair")
	}
	if n := len(log.records(notOpened)); n != 0 {
		t.Errorf("%d warnings of a start that opened its pairs", n)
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

// Decision 0078: the token and seal blocks of atoom count the time a process stood still for the pair they keep opened, also with a
// clock that has a monotonic reading, as time.Now.
func TestAnOpenedPairDoesNotOutliveAFreeze(t *testing.T) {
	m := mintedSites(t, "docs")
	start := time.Now()
	clock := &standingClock{}
	clock.set(start)
	a, err := authorizerBuildAt(t, m, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	sign := func() int {
		t.Helper()
		before := rootDecrypts(m.kms)
		if _, err := a.sites[0].ident.Sign(context.Background(), map[string]any{}); err != nil {
			t.Fatal(err)
		}
		return rootDecrypts(m.kms) - before
	}
	if n := sign(); n != 0 {
		t.Fatalf("the pair of the start was opened again %d time(s)", n)
	}
	clock.set(freezetest.Frozen(start, 20*time.Minute))
	if n := sign(); n == 0 {
		t.Fatal("the pair outlived a time in which the process stood still that is longer than it may be kept")
	}
}

// Decision 0075: opening the pairs is best effort. A key store that is away for a moment, or a refusal, is one warning for the site
// and the start goes on; the request that needs the pair tries again.
func TestTheAuthorizerStartsWhenAPairDoesNotOpen(t *testing.T) {
	for _, c := range []struct {
		name  string
		code  string
		fails int
		later bool // the pair opens at the request
	}{
		{"away for a moment", "ThrottlingException", 1, true},
		{"refused", "AccessDeniedException", 100, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := mintedSites(t, "docs")
			log := captureLog(t)
			m.kms.Fail(kmstest.OpDecrypt, c.fails, &smithy.GenericAPIError{Code: c.code, Message: "no"})
			a, err := authorizerBuild(t, m)
			if err != nil {
				t.Fatalf("the start ended: %v", err)
			}
			if n := len(log.records(notOpened)); n != 1 {
				t.Errorf("%d warnings, want one for the site", n)
			}
			if !c.later {
				return
			}
			if _, err := a.sites[0].ident.Sign(context.Background(), map[string]any{}); err != nil {
				t.Errorf("the request after it: %v", err)
			}
		})
	}
}

// One site's fault does not end the others.
func TestAPairThatDoesNotOpenLeavesTheOtherSites(t *testing.T) {
	m := mintedSites(t, "docs", "hr")
	log := captureLog(t)
	m.kms.Fail(kmstest.OpDecrypt, 1, &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"})
	a, err := authorizerBuild(t, m)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.sites) != 2 || len(log.records(notOpened)) != 1 {
		t.Fatalf("%d sites, %d warnings", len(a.sites), len(log.records(notOpened)))
	}
}

// signerOf answers a signature, or, with a release channel, none until it is closed, whatever the caller's context says.
type signerOf struct {
	tokenv1alpha1connect.TokenServiceClient
	release chan struct{}
}

func (s signerOf) Sign(context.Context, *connect.Request[tokenv1.SignRequest]) (*connect.Response[tokenv1.SignResponse], error) {
	if s.release != nil {
		<-s.release
	}
	return connect.NewResponse(&tokenv1.SignResponse{}), nil
}

// The opening of the pairs is bounded in time, so that the start stays inside Lambda's limit, and a site that hangs does not take
// the others with it.
func TestTheOpeningOfThePairsIsBounded(t *testing.T) {
	log := captureLog(t)
	release := make(chan struct{})
	defer close(release)
	prev := pairsLimit
	pairsLimit = 300 * time.Millisecond
	t.Cleanup(func() { pairsLimit = prev })
	a := &app{sites: []*siteApp{
		{name: "docs", ident: signin.Signer{Tokens: signerOf{release: release}}},
		{name: "hr", ident: signin.Signer{Tokens: signerOf{}}},
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.openPairsAtStart(context.Background())
	}()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("the start waits for a call that does not answer")
	}
	warned := log.records(notOpened)
	if len(warned) != 1 || warned[0].attrs["site"] != "docs" {
		t.Errorf("warnings: %v", warned)
	}
}

// heldWriter holds each audit record until release is closed.
type heldWriter struct {
	release chan struct{}
	lockedBuffer
}

func (w *heldWriter) Write(p []byte) (int, error) {
	<-w.release
	return w.lockedBuffer.Write(p)
}

func (w *heldWriter) count(s string) int { return strings.Count(w.String(), s) }

const signingKey = "session.signing-key"

// heldRecord is a key ring with one record under way that the transport holds.
func heldRecord(t *testing.T) (*audit.KeyRing, *heldWriter) {
	t.Helper()
	w := &heldWriter{release: make(chan struct{})}
	tr, stop := audit.NewLines(w).Mount()
	t.Cleanup(stop)
	a, err := audit.New(audit.Options{Transport: tr, Pseudonyms: sealertest.New(t).(*sealer.Sealer), Release: "0.0.0-dev", Scope: "development"})
	if err != nil {
		t.Fatal(err)
	}
	kr := audit.NewKeyRing("docs")
	kr.Attach(a)
	kr.Observe(context.Background(), token.Event{Action: token.EventRing, Op: token.OpSign, Purpose: "identity-header", Kid: "kid-a",
		Change: token.ChangeActivated, State: "active"})
	return kr, w
}

// releaseAfter lets the held records go after d.
func releaseAfter(w *heldWriter, d time.Duration) {
	time.AfterFunc(d, func() { close(w.release) })
}

func TestARequestWaitsForTheRecordOfARingsChange(t *testing.T) {
	kr, w := heldRecord(t)
	a := &app{sites: []*siteApp{{name: "docs", keyRing: kr}}}
	handle := a.finishingRecords(func(context.Context, json.RawMessage) (any, error) { return "answer", nil })
	releaseAfter(w, 200*time.Millisecond)
	if out, err := handle(context.Background(), nil); err != nil || out != "answer" {
		t.Fatal(out, err)
	}
	if w.count(signingKey) != 1 {
		t.Fatal("the answer went out before the record")
	}
}

// The wait ends 500 ms before the invocation does: the answer is worth more than the record.
func TestTheWaitForARecordLeavesTimeForTheAnswer(t *testing.T) {
	log := captureLog(t)
	kr, w := heldRecord(t)
	defer close(w.release)
	a := &app{sites: []*siteApp{{name: "docs", keyRing: kr}}}
	start := time.Now()
	ctx, cancel := context.WithDeadline(context.Background(), start.Add(1100*time.Millisecond))
	defer cancel()
	a.finishRecords(ctx)
	if d := time.Since(start); d < 500*time.Millisecond || d > 950*time.Millisecond {
		t.Errorf("waited %s, want about 600 ms", d)
	}
	if len(log.records(notSent)) != 1 {
		t.Error("no warning of the record that is left")
	}
}

// The record of a change that the start made is sent before the function takes its first request.
func TestTheStartOfTheAuthorizerWaitsForTheRecord(t *testing.T) {
	m := mintedSites(t, "docs")
	var w *heldWriter
	_, _ = stubHarden(t, func() (harden.Report, error) { return harden.Report{MemoryPath: harden.MemoryNoSwap}, nil })
	buildApp = func(ctx context.Context, f serveFlags, serve bool) (*app, error) {
		a, err := build(ctx, f, serve)
		if err == nil {
			a.sites[0].keyRing, w = heldRecord(t)
			releaseAfter(w, 200*time.Millisecond)
		}
		return a, err
	}
	prev := startLambda
	t.Cleanup(func() { startLambda = prev })
	sent := -1
	startLambda = func(any, ...lambda.Option) { sent = w.count(signingKey) }
	t.Setenv("AWS_LAMBDA_RUNTIME_API", "127.0.0.1:1")
	if err := authorizer(append(m.args, "--audit-stdout")); err != nil {
		t.Fatal(err)
	}
	if sent != 1 {
		t.Fatalf("%d records sent when the function started to take requests", sent)
	}
}
