package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"atoom.id/common/place"
	"atoom.id/common/refusal"
	"atoom.id/key/awskms"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"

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
	startClock.callTimeout = 50 * time.Millisecond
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
		{refusal.New(connect.CodeCanceled, "canceled", ""), ""},
		{errors.New("anything else"), ""},
	} {
		if got := temporary(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}
