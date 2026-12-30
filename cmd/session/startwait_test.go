package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"atoom.id/common/place"
	"atoom.id/common/refusal"
	"atoom.id/key/awskms"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/purpose"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
)

// Decision 0070: the start of `session serve` while the key store is temporarily not available. The key store is the KMS double under
// atoom's driver and blocks, with a fault in front of it; the time is a fake one.

// flakyKMS is the double with a fault in front of the calls that a start makes: the fault answers the error of a call, or nil to let
// the double answer it.
type flakyKMS struct {
	*kmstest.KMS
	fault func(ctx context.Context, op string) error
}

func (k *flakyKMS) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, o ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	if err := k.fault(ctx, kmstest.OpDescribeKey); err != nil {
		return nil, err
	}
	return k.KMS.DescribeKey(ctx, in, o...)
}

func (k *flakyKMS) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, o ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	if err := k.fault(ctx, kmstest.OpGetPublicKey); err != nil {
		return nil, err
	}
	return k.KMS.GetPublicKey(ctx, in, o...)
}

func (k *flakyKMS) DeriveSharedSecret(ctx context.Context, in *kms.DeriveSharedSecretInput, o ...func(*kms.Options)) (*kms.DeriveSharedSecretOutput, error) {
	if err := k.fault(ctx, kmstest.OpDeriveSharedSecret); err != nil {
		return nil, err
	}
	return k.KMS.DeriveSharedSecret(ctx, in, o...)
}

func (k *flakyKMS) Decrypt(ctx context.Context, in *kms.DecryptInput, o ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	if err := k.fault(ctx, kmstest.OpDecrypt); err != nil {
		return nil, err
	}
	return k.KMS.Decrypt(ctx, in, o...)
}

func (k *flakyKMS) GenerateDataKeyPairWithoutPlaintext(ctx context.Context, in *kms.GenerateDataKeyPairWithoutPlaintextInput, o ...func(*kms.Options)) (*kms.GenerateDataKeyPairWithoutPlaintextOutput, error) {
	if err := k.fault(ctx, kmstest.OpGenerateDataKeyPairWithoutPlaintext); err != nil {
		return nil, err
	}
	return k.KMS.GenerateDataKeyPairWithoutPlaintext(ctx, in, o...)
}

func (k *flakyKMS) GenerateDataKey(ctx context.Context, in *kms.GenerateDataKeyInput, o ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	if err := k.fault(ctx, kmstest.OpGenerateDataKey); err != nil {
		return nil, err
	}
	return k.KMS.GenerateDataKey(ctx, in, o...)
}

// driverText is in every error the faults answer: no message of the start may carry it.
const driverText = "text-of-the-key-service"

func unavailable() error { return &types.KMSInternalException{Message: new(driverText)} }

// faults fail the calls of one operation: all but the first skip, n of them (all, when n is negative).
type faults struct {
	op      string
	skip, n int
	err     error

	mu           sync.Mutex
	seen, failed int
}

func (f *faults) answer(_ context.Context, op string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if op != f.op {
		return nil
	}
	f.seen++
	if f.seen <= f.skip || f.n >= 0 && f.failed >= f.n {
		return nil
	}
	f.failed++
	return f.err
}

func (f *faults) count() (seen, failed int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen, f.failed
}

// startStand is a minted installation of the sites, named by their files, with the wrapping key and the root on the KMS double.
func startStand(t *testing.T, sites ...string) *mintStand {
	t.Helper()
	issuer := discovery(t)
	files := map[string]string{}
	for _, s := range sites {
		files[s] = siteFile(s, s+".example.test", issuer, "")
	}
	m := newMintStand(t, files, "--key", "wrapping=awskms")
	m.kms.AddAgreementKey("alias/session/vendor/wrapping")
	if out, err := m.run(t); err != nil {
		t.Fatalf("mint: %v\n%s", err, out)
	}
	return m
}

// withFault puts the fault in front of the double, for the KMS clients made from now on.
func (m *mintStand) withFault(t *testing.T, fault func(context.Context, string) error) {
	t.Helper()
	prev := openKMS
	openKMS = func(aws.Config, serveFlags) awskms.API { return &flakyKMS{KMS: m.kms, fault: fault} }
	t.Cleanup(func() { openKMS = prev })
}

// start is the build of `session serve` over the stand, and the check of the generations that follows it.
func (m *mintStand) start(t *testing.T, change ...func(*serveFlags)) (*app, error) {
	t.Helper()
	f := stageFlags(t, append(slices.Clone(m.args), "--audit-stdout"))
	for _, c := range change {
		c(&f)
	}
	a, err := build(t.Context(), f, true)
	if err != nil {
		return nil, err
	}
	t.Cleanup(a.close)
	return a, a.requireGenerations(t.Context())
}

// fakeTime is the time of the starts of a test: a pause passes at once, and is noted.
type fakeTime struct {
	at     time.Time
	pauses []time.Duration
	// onPause runs in each pause.
	onPause func(ctx context.Context)
}

func (c *fakeTime) sum() (d time.Duration) {
	for _, p := range c.pauses {
		d += p
	}
	return d
}

func fakeStartTime(t *testing.T, jitter float64) *fakeTime {
	t.Helper()
	c := &fakeTime{at: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	prev := startClock
	startClock = waitClock{now: func() time.Time { return c.at }, jitter: func() float64 { return jitter }, callTimeout: keyCallTimeout,
		sleep: func(ctx context.Context, d time.Duration) {
			c.at, c.pauses = c.at.Add(d), append(c.pauses, d)
			if c.onPause != nil {
				c.onPause(ctx)
			}
		}}
	t.Cleanup(func() { startClock = prev })
	return c
}

// signs says whether every site signs both of its tokens.
func signs(t *testing.T, a *app) {
	t.Helper()
	for _, s := range a.sites {
		if _, err := s.ident.Sign(t.Context(), map[string]any{"sub": "x"}); err != nil {
			t.Errorf("site %s: the identity header: %v", s.name, err)
		}
		if _, err := s.signer.Sign(t.Context(), map[string]any{"sub": "x"}); err != nil {
			t.Errorf("site %s: the client assertion: %v", s.name, err)
		}
	}
}

// Whichever key is away, the wrapping key (found, or used) or the root, the start tries again until it is there, and then serves a
// site that signs. An attempt has one failed call.
func TestAStartWaitsForAKeyStoreThatComesBack(t *testing.T) {
	for _, op := range []string{kmstest.OpDescribeKey, kmstest.OpGetPublicKey, kmstest.OpDeriveSharedSecret, kmstest.OpDecrypt} {
		t.Run(op, func(t *testing.T) {
			m := startStand(t, "docs")
			clock, logs := fakeStartTime(t, 0), captureLog(t)
			f := &faults{op: op, n: 3, err: unavailable()}
			m.withFault(t, f.answer)
			a, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}; !slices.Equal(clock.pauses, want) {
				t.Errorf("pauses %v, want %v", clock.pauses, want)
			}
			if _, failed := f.count(); failed != 3 {
				t.Errorf("%d failed calls, want 3", failed)
			}
			if a.table.Served() != 1 {
				t.Errorf("%d sites served", a.table.Served())
			}
			signs(t, a)
			warned := logs.records("the key store is not available, trying again")
			if len(warned) != 3 || warned[0].attrs["site"] != "docs" || warned[0].attrs["kind"] != "unavailable" || warned[2].attrs["pause"] != "4s" {
				t.Errorf("the log of the wait: %+v", warned)
			}
		})
	}
}

// A second start finds the generations in use, and would not open a pair before the first request that needs one: it opens the pair of
// each ring once, waits for the root as the first start does, and signs without another call of the root.
func TestAStartOpensThePairsItSignsWith(t *testing.T) {
	m := startStand(t, "docs")
	if _, err := m.start(t); err != nil {
		t.Fatal(err)
	}
	clock := fakeStartTime(t, 0)
	f := &faults{op: kmstest.OpDecrypt, n: 2, err: unavailable()}
	m.withFault(t, f.answer)
	a, err := m.start(t)
	if err != nil {
		t.Fatal(err)
	}
	if len(clock.pauses) != 2 {
		t.Errorf("pauses %v, want 2", clock.pauses)
	}
	before, _ := f.count()
	if before != 2+2 {
		t.Errorf("%d calls of Decrypt, want the 2 that failed and one for each of the 2 rings", before)
	}
	signs(t, a)
	if after, _ := f.count(); after != before {
		t.Errorf("the first signatures made %d more calls of the root", after-before)
	}
}

// A refusal is final: one call, no pause. The site is not served, or, for the root, has no generation it can sign with; what the start
// makes of it is what it made before.
func TestAStartDoesNotRepeatARefusal(t *testing.T) {
	for name, tc := range map[string]struct {
		op, says string
		err      error
	}{
		"access denied, wrapping key":  {kmstest.OpDescribeKey, "no site can be served", accessDenied()},
		"no such key, wrapping key":    {kmstest.OpDescribeKey, "no site can be served", &types.NotFoundException{Message: new("absent")}},
		"access denied, a data key":    {kmstest.OpDeriveSharedSecret, "no site can be served", accessDenied()},
		"disabled, a data key":         {kmstest.OpDeriveSharedSecret, "no site can be served", &types.DisabledException{Message: new("disabled")}},
		"key unavailable, a data key":  {kmstest.OpDeriveSharedSecret, "no site can be served", &types.KeyUnavailableException{Message: new("x")}},
		"not told apart, a data key":   {kmstest.OpDeriveSharedSecret, "no site can be served", errors.New("the credentials are not there")},
		"access denied, a pair":        {kmstest.OpDecrypt, "no active generation", accessDenied()},
		"invalid ciphertext of a pair": {kmstest.OpDecrypt, "", &types.InvalidCiphertextException{Message: new("not valid")}},
	} {
		t.Run(name, func(t *testing.T) {
			m := startStand(t, "docs")
			clock := fakeStartTime(t, 0)
			f := &faults{op: tc.op, n: -1, err: tc.err}
			m.withFault(t, f.answer)
			_, err := m.start(t)
			if err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("start = %v, want %q", err, tc.says)
			}
			if len(clock.pauses) != 0 {
				t.Errorf("a refusal was tried again: %v", clock.pauses)
			}
			// A root that refuses is asked for each pair, once; any other key ends the load at the first call.
			if _, failed := f.count(); tc.op != kmstest.OpDecrypt && failed != 1 {
				t.Errorf("%d calls, want 1", failed)
			}
		})
	}
}

// A store that stays away ends the start at the limit, whatever the number of sites, with an error that says which site and why.
func TestAStartGivesUpAtItsLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		op     string
		jitter float64
		sites  []string
		calls  int
	}{
		"the wrapping key":               {kmstest.OpDescribeKey, 0, []string{"docs"}, 12},
		"a data key, two sites":          {kmstest.OpDeriveSharedSecret, 0, []string{"docs", "wiki"}, 12},
		"the root":                       {kmstest.OpDecrypt, 0, []string{"docs"}, 12},
		"the root, with the most jitter": {kmstest.OpDecrypt, 1, []string{"docs", "wiki"}, 11},
	} {
		t.Run(name, func(t *testing.T) {
			m := startStand(t, tc.sites...)
			clock := fakeStartTime(t, tc.jitter)
			f := &faults{op: tc.op, n: -1, err: unavailable()}
			m.withFault(t, f.answer)
			hardenedByStub(t)
			err := serveContext(t.Context(), newServeStand(t, m).args)
			if err == nil {
				t.Fatal("the service started without its keys")
			}
			if clock.sum() != startWaitLimit {
				t.Errorf("waited %s, want %s (%v)", clock.sum(), startWaitLimit, clock.pauses)
			}
			if _, failed := f.count(); failed != tc.calls {
				t.Errorf("%d failed calls, want %d", failed, tc.calls)
			}
			if !strings.HasPrefix(err.Error(), `site "`) || !strings.Contains(err.Error(), `": unavailable): the start gave up after`) {
				t.Errorf("the error: %v", err)
			}
			if strings.Contains(err.Error(), driverText) {
				t.Errorf("the error has the text of the driver: %v", err)
			}
		})
	}
}

// While it waits the service listens on nothing, so that its startup probe fails and no traffic comes. A SIGTERM ends the wait at once,
// as an ordinary stop.
func TestAStartThatWaitsStopsAtSIGTERM(t *testing.T) {
	m := startStand(t, "docs")
	st := newServeStand(t, m)
	clock := fakeStartTime(t, 0)
	f := &faults{op: kmstest.OpDeriveSharedSecret, n: -1, err: unavailable()}
	m.withFault(t, f.answer)
	clock.onPause = func(ctx context.Context) {
		if len(clock.pauses) < 2 {
			return
		}
		if c := get(st.admin, "/healthz", ""); c != 0 {
			t.Errorf("/healthz answers %d during the wait", c)
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Error(err)
		}
		<-ctx.Done()
	}
	hardenedByStub(t)
	if err := serveContext(t.Context(), st.args); err != nil {
		t.Errorf("serve = %v, want an ordinary stop", err)
	}
	if _, failed := f.count(); failed != 2 || len(clock.pauses) != 2 {
		t.Errorf("%d calls and %d pauses, want 2 and 2: nothing after the signal", failed, len(clock.pauses))
	}
}

// The real pause ends with its context.
func TestThePauseEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan struct{})
	go func() { sleepFor(ctx, time.Hour); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the pause goes on after its context")
	}
}

// Of several sites, none starts broken: the one that met the store while it was away is loaded again, and the ones already loaded are
// not. A site that is refused for a reason of its own is not served, as ever, and the others wait and serve.
func TestAStartOfSeveralSitesWaitsForEach(t *testing.T) {
	m := startStand(t, "docs", "wiki", "blog")
	// The first start puts the generations in use; what a start calls after it is counted in the second.
	var counted *faults
	for range 2 {
		counted = &faults{op: kmstest.OpDeriveSharedSecret}
		m.withFault(t, counted.answer)
		if _, err := m.start(t); err != nil {
			t.Fatal(err)
		}
	}
	all, _ := counted.count()
	perSite := all / 3

	clock, logs := fakeStartTime(t, 0), captureLog(t)
	f := &faults{op: kmstest.OpDeriveSharedSecret, skip: perSite, n: 1, err: unavailable()} // the first call of the second site
	m.withFault(t, f.answer)
	a, err := m.start(t)
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 3 || len(a.sites) != 3 || len(clock.pauses) != 1 {
		t.Errorf("%d sites served, %d kept, pauses %v", a.table.Served(), len(a.sites), clock.pauses)
	}
	signs(t, a)
	if seen, _ := f.count(); seen != all+1 {
		t.Errorf("%d calls, want the %d of a start and the one that failed", seen, all)
	}
	if w := logs.records("the key store is not available, trying again"); len(w) != 1 || w[0].attrs["site"] != a.names[1] {
		t.Errorf("the log of the wait: %+v, want the site %s", w, a.names[1])
	}

	// The third site's file is torn now.
	torn := a.names[2]
	if err := os.WriteFile(filepath.Join(flagValue(m.args, "--config-dir"), "site-"+torn+".jws"), []byte("site: "+torn+"\nsurprise: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock = fakeStartTime(t, 0)
	m.withFault(t, (&faults{op: kmstest.OpDeriveSharedSecret, n: 2, err: unavailable()}).answer)
	if a, err = m.start(t); err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 2 || len(clock.pauses) != 2 {
		t.Errorf("%d sites served after pauses %v, want 2 sites and 2 pauses", a.table.Served(), clock.pauses)
	}
}

// A store that takes a call and does not answer is one that is not available.
func TestAStartBoundsACallThatGetsNoAnswer(t *testing.T) {
	m := startStand(t, "docs")
	fakeStartTime(t, 0)
	startClock.callTimeout = time.Second // the calls that answer have it too, also on a busy machine
	hung := 0
	var mu sync.Mutex
	m.withFault(t, func(ctx context.Context, op string) error {
		mu.Lock()
		first := op == kmstest.OpDescribeKey && hung == 0
		if first {
			hung++
		}
		mu.Unlock()
		if first {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	logs := captureLog(t)
	if _, err := m.start(t); err != nil {
		t.Fatal(err)
	}
	if w := logs.records("the key store is not available, trying again"); len(w) != 1 || w[0].attrs["kind"] != "no answer in time" {
		t.Errorf("the log of the wait: %+v", w)
	}
}

// On AWS Lambda the start makes one attempt.
func TestAStartOnLambdaDoesNotWait(t *testing.T) {
	m := startStand(t, "docs", "wiki")
	clock := fakeStartTime(t, 0)
	f := &faults{op: kmstest.OpDeriveSharedSecret, n: 1, err: unavailable()}
	m.withFault(t, f.answer)
	_, err := m.start(t, func(f *serveFlags) { f.harden.Place = place.LambdaFunction })
	if err == nil || !strings.Contains(err.Error(), "gave up after 1 attempt(s)") || len(clock.pauses) != 0 {
		t.Errorf("start = %v after pauses %v", err, clock.pauses)
	}
}

// The public key of a retired slot is waited for too, and a refusal of it ends the start as before.
func TestAStartWaitsForAnOverlapKey(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		pauses int
		starts bool
	}{"unavailable twice": {unavailable(), 2, true}, "access denied": {accessDenied(), 0, false}} {
		t.Run(name, func(t *testing.T) {
			m := startStand(t, "docs")
			m.kms.AddKey("alias/previous")
			m.args = append(m.args, "--overlap-key", "identity-header=awskms:alias/previous")
			clock := fakeStartTime(t, 0)
			m.withFault(t, (&faults{op: kmstest.OpDescribeKey, n: 2, err: tc.err}).answer)
			_, err := m.start(t)
			if (err == nil) != tc.starts || len(clock.pauses) != tc.pauses {
				t.Errorf("start = %v after pauses %v", err, clock.pauses)
			}
		})
	}
}

// The minter still makes one attempt, whatever the refusal: one failed call for a ring, and no pause.
func TestTheMinterDoesNotWait(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	clock := fakeStartTime(t, 0)
	f := &faults{op: kmstest.OpGenerateDataKeyPairWithoutPlaintext, n: -1, err: unavailable()}
	m.withFault(t, f.answer)
	if _, err := m.run(t); err == nil {
		t.Error("the minter made a pair without its root")
	}
	if _, failed := f.count(); failed > 2 || len(clock.pauses) != 0 {
		t.Errorf("%d calls for 2 rings, pauses %v", failed, clock.pauses)
	}
}

// Once it runs, the service has no watch in front of its keys: every call reaches the store, and a store that is back is used at the
// next request.
func TestARunningServiceHasNoWait(t *testing.T) {
	m := startStand(t, "docs")
	clock := fakeStartTime(t, 0)
	var f faults
	m.withFault(t, f.answer)
	a, err := m.start(t)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.op, f.n, f.err = kmstest.OpDeriveSharedSecret, 2, unavailable()
	f.mu.Unlock()
	peer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{false, false, true} {
		_, err := a.routed.Ecdh(t.Context(), connect.NewRequest(&keyv1alpha1.EcdhRequest{Purpose: "wrapping-vendor", PeerPublic: peer.PublicKey().Bytes()}))
		if (err == nil) != want {
			t.Errorf("call %d: %v", i+1, err)
		}
	}
	if _, failed := f.count(); failed != 2 || len(clock.pauses) != 0 {
		t.Errorf("%d failed calls reached the store, want 2; pauses %v", failed, clock.pauses)
	}
}

// The time and the attempts are the start's, not each site's: what the first site used is gone for the second.
func TestTheLimitIsOfTheWholeStart(t *testing.T) {
	m := startStand(t, "docs", "wiki")
	clock, logs := fakeStartTime(t, 0), captureLog(t)
	var mu sync.Mutex
	calls, failed := 0, 0
	m.withFault(t, func(_ context.Context, op string) error {
		mu.Lock()
		defer mu.Unlock()
		if op != kmstest.OpDeriveSharedSecret {
			return nil
		}
		// The first site meets the store away 5 times, then loads (2 calls in a first start); for the second it stays away.
		if calls++; calls > 5 && calls <= 7 {
			return nil
		}
		failed++
		return unavailable()
	})
	_, err := m.start(t)
	if err == nil || !strings.Contains(err.Error(), "gave up after 12 attempt(s) in 2m0s") {
		t.Errorf("start = %v", err)
	}
	if clock.sum() != startWaitLimit || failed != 12 {
		t.Errorf("waited %s with %d failed calls, want %s and 12", clock.sum(), failed, startWaitLimit)
	}
	bySite := map[string]int{}
	for _, w := range logs.records("the key store is not available, trying again") {
		bySite[w.attrs["site"]]++
	}
	if len(bySite) != 2 {
		t.Fatalf("the pauses by site: %v, want some of each", bySite)
	}
}

// goroutinesDownTo waits until the process has at most n goroutines, and answers how many it has.
func goroutinesDownTo(n int) int {
	got := runtime.NumGoroutine()
	for range 200 {
		if got <= n {
			break
		}
		time.Sleep(25 * time.Millisecond)
		got = runtime.NumGoroutine()
	}
	return got
}

// An attempt that loaded its site and then found the store away is closed, whether another attempt follows it or the start ends: a
// loaded site has servers of its own, which would stay.
func TestAnAttemptIsClosed(t *testing.T) {
	m := startStand(t, "docs")
	fakeStartTime(t, 0)
	run := func(n int) error {
		m.withFault(t, (&faults{op: kmstest.OpDecrypt, n: n, err: unavailable()}).answer)
		a, err := build(t.Context(), stageFlags(t, append(slices.Clone(m.args), "--audit-stdout")), true)
		if err == nil {
			a.close()
		}
		return err
	}
	if err := run(0); err != nil { // the generations are in use from here on, so that a site loads without the root
		t.Fatal(err)
	}
	http.DefaultClient.CloseIdleConnections()
	before := runtime.NumGoroutine()
	const spare = 3 // connections to the test's issuer, which come and go
	if err := run(10); err != nil {
		t.Fatal(err)
	}
	if got := goroutinesDownTo(before + spare); got > before+spare {
		t.Errorf("%d goroutines after a start of 11 attempts, %d before", got, before)
	}
	for range 5 {
		if err := run(-1); err == nil {
			t.Fatal("started without the root")
		}
	}
	if got := goroutinesDownTo(before + spare); got > before+spare {
		t.Errorf("%d goroutines after 5 starts that gave up, %d before", got, before)
	}
}

// The authorizer makes one attempt, and has no watch in front of its keys.
func TestTheAuthorizerDoesNotWait(t *testing.T) {
	m := startStand(t, "docs")
	clock := fakeStartTime(t, 0)
	f := &faults{op: kmstest.OpDeriveSharedSecret, n: 1, err: unavailable()}
	m.withFault(t, f.answer)
	a, err := build(t.Context(), stageFlags(t, append(slices.Clone(m.args), "--audit-stdout")), false)
	if err == nil {
		a.close()
	}
	if err == nil || !strings.Contains(err.Error(), "no site can be served") || len(clock.pauses) != 0 {
		t.Errorf("start = %v after pauses %v", err, clock.pauses)
	}
}

// leaveCallUnread reads an HTTP/2 connection up to the content of its first HEADERS frame: the client has sent a call then, and a close
// of the connection is a reset, because there is something unread.
func leaveCallUnread(c net.Conn) {
	const preface, frameHeader, headers = 24, 9, 1
	if _, err := io.CopyN(io.Discard, c, preface); err != nil {
		return
	}
	for h := make([]byte, frameHeader); ; {
		if _, err := io.ReadFull(c, h); err != nil || h[3] == headers {
			return
		}
		if _, err := io.CopyN(io.Discard, c, int64(h[0])<<16|int64(h[1])<<8|int64(h[2])); err != nil {
			return
		}
	}
}

// A driver on a socket whose process ends with a call unread resets the connection, which the Connect client answers as canceled: the
// start waits for the next process and serves every site.
func TestAStartWaitsForAKeySocketThatResets(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, ""),
		"wiki": siteFile("wiki", "wiki.example.test", issuer, "")}, "--key", "wrapping=socket")
	driver := serveKeysWith(t, nil, "vendor", "docs", "wiki")
	front := filepath.Join(shortDir(t), "front.sock")
	ln, err := net.Listen("unix", front)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var reset atomic.Bool // the next connection is reset
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if reset.CompareAndSwap(true, false) {
				leaveCallUnread(c)
				_ = c.Close()
				continue
			}
			d, err := net.Dial("unix", driver)
			if err != nil {
				_ = c.Close()
				continue
			}
			go func() { _, _ = io.Copy(d, c); _ = d.Close() }()
			go func() { _, _ = io.Copy(c, d); _ = c.Close() }()
		}
	}()
	m.args = append(m.args, "--key-socket", front)
	if out, err := m.run(t); err != nil {
		t.Fatalf("mint: %v\n%s", err, out)
	}
	// Now and then the client sees the end of the connection before it has sent the call, and answers unavailable. Each start must wait
	// and serve whichever it is, and one of them must have seen the reset.
	const starts = 20
	for lost, i := false, 0; !lost; i++ {
		if i == starts {
			t.Fatalf("none of %d starts saw a connection that was reset", starts)
		}
		t.Run("", func(t *testing.T) {
			reset.Store(true)
			clock, logs := fakeStartTime(t, 0), captureLog(t)
			a, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			if a.table.Served() != 2 || len(clock.pauses) != 1 {
				t.Errorf("%d of 2 sites served after pauses %v", a.table.Served(), clock.pauses)
			}
			w := logs.records("the key store is not available, trying again")
			if len(w) != 1 || w[0].attrs["kind"] != "connection lost" && w[0].attrs["kind"] != "unavailable" {
				t.Fatalf("the log of the wait: %+v", w)
			}
			lost = w[0].attrs["kind"] == "connection lost"
			signs(t, a)
		})
		if t.Failed() {
			return
		}
	}
}

// ringRecords runs the start and answers its audit records of ring changes, each as purpose and change, in order of the words.
func ringRecords(t *testing.T, start func()) []string {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "audit")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()
	prev := os.Stdout
	os.Stdout = out
	func() {
		defer func() { os.Stdout = prev }()
		start()
	}()
	b, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	var changes []string
	for line := range strings.Lines(string(b)) {
		var r struct {
			Unmapped struct {
				Session struct{ Purpose, Change, State string }
			}
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("%v in %q", err, line)
		}
		if s := r.Unmapped.Session; s.Change != "" {
			changes = append(changes, s.Purpose+" "+s.Change+" "+s.State)
		}
	}
	slices.Sort(changes)
	return changes
}

// A change of a ring is on record whichever call of the start finds the store away after it: the attempt that made it reports it, and
// the next one finds the ring changed. It is so for a start on a later day (the pairs made ahead become active), for a first start with
// an anchor key (its ring is made), and for a start that gives up.
func TestNoRingChangeIsLostToTheWait(t *testing.T) {
	// Noon, because the pair of the next day is made from 01:00 on.
	noon := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	on := func(day int) func(*serveFlags) {
		return func(f *serveFlags) { f.clock = func() time.Time { return noon.AddDate(0, 0, day) } }
	}
	anchor := []string{"--anchor-client-assertion", "docs"}
	assertion := []string{"client-assertion activated active", "client-assertion retired retiring"}
	identity := []string{"identity-header activated active", "identity-header retired retiring"}
	for name, tc := range map[string]struct {
		extra []string
		day   int // of the start: 0 is the first start, on the day of the mint
		ops   []string
		want  []string
	}{
		"wrapped rings, the next day": {nil, 1, []string{kmstest.OpDeriveSharedSecret, kmstest.OpDecrypt}, slices.Concat(assertion, identity)},
		"an anchor key, the first start": {anchor, 0, []string{kmstest.OpDeriveSharedSecret},
			[]string{"client-assertion joined active"}},
		"an anchor key, the next day": {anchor, 1, []string{kmstest.OpDeriveSharedSecret}, identity},
	} {
		for _, op := range tc.ops {
			t.Run(name+", "+op, func(t *testing.T) {
				once := func(skip, n int) (changes []string, failed int, startErr error) {
					issuer := discovery(t)
					m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")},
						append([]string{"--key", "wrapping=awskms"}, tc.extra...)...)
					m.kms.AddAgreementKey("alias/session/vendor/wrapping")
					mint := stageFlags(t, m.args)
					on(0)(&mint)
					if err := runMint(t.Context(), mint, io.Discard); err != nil {
						t.Fatal(err)
					}
					if tc.day > 0 {
						if _, err := m.start(t, on(0)); err != nil {
							t.Fatal(err)
						}
					}
					fakeStartTime(t, 0)
					f := &faults{op: op, skip: skip, n: n, err: unavailable()}
					m.withFault(t, f.answer)
					changes = ringRecords(t, func() {
						var a *app
						if a, startErr = m.start(t, on(tc.day)); a != nil {
							a.close()
						}
					})
					_, failed = f.count()
					return changes, failed, startErr
				}
				// A record is best effort and has a second to go out, so a slow machine can lose one. A change that nobody reports is
				// missing each time.
				records := func(skip, n int, want []string) (changes []string, failed int, err error) {
					for range 3 {
						if changes, failed, err = once(skip, n); slices.Equal(changes, want) {
							break
						}
					}
					return changes, failed, err
				}
				if got, _, err := records(0, 0, tc.want); err != nil || !slices.Equal(got, tc.want) {
					t.Fatalf("a start without a fault: %v, records %v, want %v", err, got, tc.want)
				}
				for skip := 0; ; skip++ {
					got, failed, err := records(skip, 1, tc.want)
					if err != nil {
						t.Fatal(err)
					}
					if !slices.Equal(got, tc.want) {
						t.Errorf("the store away at call %d: records %v, want %v", skip+1, got, tc.want)
					}
					if failed == 0 {
						break // the start makes no such call
					}
				}
				if op == kmstest.OpDeriveSharedSecret && tc.extra == nil {
					// Away from the third call on: the first ring has changed, and the second never opens.
					if got, _, err := records(2, -1, assertion); err == nil || !slices.Equal(got, assertion) {
						t.Errorf("a start that gives up (%v) has the records %v, want %v", err, got, assertion)
					}
				}
			})
		}
	}
}

// The watch notes a call whose caller ran out of time, and not one whose caller went away.
func TestTheWatchTellsATimeoutFromACancel(t *testing.T) {
	hang := func(ctx context.Context, _ *connect.Request[keyv1alpha1.EcdhRequest]) (*connect.Response[keyv1alpha1.EcdhResponse], error) {
		<-ctx.Done()
		code := connect.CodeCanceled
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = connect.CodeDeadlineExceeded
		}
		return nil, connect.NewError(code, ctx.Err()) // as the Connect client answers
	}
	for name, tc := range map[string]struct {
		ctx  func() (context.Context, context.CancelFunc)
		want bool
	}{
		"the caller's time ran out": {func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 20*time.Millisecond)
		}, true},
		"the caller went away": {func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		}, false},
	} {
		ctx, cancel := tc.ctx()
		w := newStartWait(false)
		_, err := watched(ctx, &w.watch, "Ecdh", "p", connect.NewRequest(&keyv1alpha1.EcdhRequest{}), hang)
		cancel()
		if err == nil || (w.watch.seen() != nil) != tc.want {
			t.Errorf("%s: %v, noted %v, want %v", name, err, w.watch.seen(), tc.want)
		}
	}
}

// A SIGTERM while a call of the store hangs ends the start at once too, and as an ordinary stop.
func TestAStartStopsAtSIGTERMInACall(t *testing.T) {
	for _, op := range []string{kmstest.OpDescribeKey, kmstest.OpDeriveSharedSecret, kmstest.OpDecrypt} {
		t.Run(op, func(t *testing.T) {
			m := startStand(t, "docs")
			clock := fakeStartTime(t, 0)
			var once sync.Once
			var at atomic.Int64
			m.withFault(t, func(ctx context.Context, o string) error {
				if o != op {
					return nil
				}
				once.Do(func() {
					at.Store(time.Now().UnixNano())
					if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
						t.Error(err)
					}
				})
				<-ctx.Done()
				return ctx.Err()
			})
			hardenedByStub(t)
			if err := serveContext(t.Context(), newServeStand(t, m).args); err != nil {
				t.Errorf("serve = %v, want an ordinary stop", err)
			}
			if d := time.Since(time.Unix(0, at.Load())); d > keyCallTimeout/2 || len(clock.pauses) != 0 {
				t.Errorf("stopped %s after the signal, pauses %v", d, clock.pauses)
			}
		})
	}
}

// identityToken is the workload's token of a role by web identity.
type identityToken struct{}

func (identityToken) GetIdentityToken() ([]byte, error) { return []byte("token"), nil }

// What the driver for AWS KMS makes of a credentials service and of a proxy, through the real SDK against servers of the test: a
// service that is not reached or not available is waited for, one that denies the role and an answer without an AWS error code are not.
func TestCredentialsAndProxiesAtTheStart(t *testing.T) {
	answer := func(status int, body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s.URL
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	webIdentity := func(endpoint string) awskms.API {
		cfg := aws.Config{Region: "eu-west-1", RetryMaxAttempts: 1}
		cfg.Credentials = stscreds.NewWebIdentityRoleProvider(sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = &endpoint }),
			"arn:aws:iam::111122223333:role/example", identityToken{})
		return kms.NewFromConfig(cfg)
	}
	for name, tc := range map[string]struct {
		api  awskms.API
		want string
	}{
		"the credentials service is not reached": {webIdentity(closed.URL), "unavailable"},
		"the credentials service is not available": {webIdentity(answer(http.StatusServiceUnavailable,
			`<ErrorResponse><Error><Code>ServiceUnavailable</Code><Message>x</Message></Error></ErrorResponse>`)), "unavailable"},
		"the credentials service denies the role": {webIdentity(answer(http.StatusForbidden,
			`<ErrorResponse><Error><Code>AccessDenied</Code><Message>x</Message></Error></ErrorResponse>`)), ""},
		"a proxy answers 502": {kms.New(kms.Options{Region: "eu-west-1", RetryMaxAttempts: 1, Credentials: aws.AnonymousCredentials{},
			BaseEndpoint: new(answer(http.StatusBadGateway, "bad gateway"))}), ""},
	} {
		keys, err := atoomx.AWSKMSKeys(tc.api, []purpose.Declaration{{Name: "wrapping-vendor", Algorithm: purpose.ECDHP384}}, "session", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = keys.Keys.Ensure(t.Context(), connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "wrapping-vendor", Algorithm: purpose.ECDHP384}))
		if err == nil || temporary(err) != tc.want {
			t.Errorf("%s: %v is %q, want %q", name, err, temporary(err), tc.want)
		}
		keys.Stop()
	}
}

// What is tried again, by the refusal of the key port.
func TestWhatIsTemporary(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{refusal.New(connect.CodeUnavailable, "store", ""), "unavailable"},
		{refusal.New(connect.CodeDeadlineExceeded, "store", ""), "no answer in time"},
		{context.DeadlineExceeded, "no answer in time"},
		{refusal.New(connect.CodeResourceExhausted, "busy", ""), "busy"},
		{refusal.New(connect.CodeFailedPrecondition, "locked", ""), "locked"},
		{refusal.New(connect.CodeFailedPrecondition, "store", ""), ""},
		{refusal.New(connect.CodePermissionDenied, "denied", ""), ""},
		{refusal.New(connect.CodeNotFound, "absent", ""), ""},
		{refusal.New(connect.CodeInvalidArgument, "blob", ""), ""},
		{refusal.New(connect.CodeInternal, "store", ""), ""},
		{refusal.New(connect.CodeUnauthenticated, "caller", ""), ""},
		{connect.NewError(connect.CodeResourceExhausted, errors.New("a message that is too large")), ""},
		{connect.NewError(connect.CodeCanceled, syscall.ECONNRESET), "connection lost"},
		{connect.NewError(connect.CodeInternal, errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer")), ""},
		{errors.New("anything else"), ""},
	} {
		if got := temporary(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}
