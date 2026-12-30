package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"

	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/sites"
)

// How `session serve` starts while its key store is temporarily not available (decision 0070): it tries again for a limited time,
// and serves nothing before every site that is not refused has its keys. Only the start does this. `session mint`, `session ring`,
// `session site erase` and the authorizer make one attempt, and a service that runs answers as it did. The authorizer's opening of
// the pairs is not part of this wait: it is best effort (openPairsAtStart, decision 0075).
//
// The blocks over the key port answer an access denial as they answer a store that is away, so the two are told apart in front of the
// drivers, by the port's own refusal, as in openlog.go.

const (
	// startWaitLimit is how long after its beginning a start still begins an attempt. It is no bound of the start: the last attempt, and
	// the sites after it, take the time that their calls and reads take. In the ordinary case (one call that gets no answer, quick
	// reads) the start ends inside the startup probe of the chart (30 failures, 5 seconds apart); when it does not, the platform
	// restarts the service, which begins a wait of its own.
	startWaitLimit = 2 * time.Minute
	// keyCallTimeout bounds one call of the key port during the start, so that a store that takes a call and never answers is one that
	// is not available.
	keyCallTimeout = 10 * time.Second
	// startPauseJitter is the largest part of a pause that is added to it, so that the replicas of a service do not call in step.
	startPauseJitter = 0.25
)

// startPauses are the pauses between the attempts; the last one repeats. Within startWaitLimit they allow 12 attempts at most.
var startPauses = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second}

// errStartStopped is a start that was told to stop before it was complete.
var errStartStopped = errors.New("stopped before the start was complete")

// waitClock is the time of the wait. A test replaces startClock.
type waitClock struct {
	now   func() time.Time
	sleep func(context.Context, time.Duration)
	// jitter answers a number from 0 up to 1.
	jitter      func() float64
	callTimeout time.Duration
}

var startClock = waitClock{now: time.Now, sleep: sleepFor, jitter: rand.Float64, callTimeout: keyCallTimeout}

// sleepFor returns after d, or when the context ends.
func sleepFor(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// startWait is the wait of one start: its attempts and its time are shared by all the sites. A nil startWait makes one attempt.
type startWait struct {
	clock    waitClock
	began    time.Time
	limit    time.Duration
	attempts int // the attempts that found the key store not available
	watch    keyWatch
}

// newStartWait is the wait of a start that begins now. On AWS Lambda it is none: a cold start has seconds, a caller waits for it, and
// the platform starts the function again.
func newStartWait(lambda bool) *startWait {
	w := &startWait{clock: startClock, limit: startWaitLimit}
	if lambda {
		w.limit = 0
	}
	w.began = w.clock.now()
	w.watch.timeout = w.clock.callTimeout
	w.watch.on = true
	return w
}

// over puts the watch of the start in front of the key client.
func (w *startWait) over(c keyv1alpha1connect.KeyStoreServiceClient) keyv1alpha1connect.KeyStoreServiceClient {
	if w == nil {
		return c
	}
	w.watch.KeyStoreServiceClient = c
	return &w.watch
}

// done ends the wait: from now on the key client is the one under the watch.
func (w *startWait) done() {
	if w != nil {
		w.watch.stop()
	}
}

// do runs the step of a site, and runs it again after a pause for as long as the key store was not available to it. What the step
// itself makes of another failure is the step's: it is not run again. The error is that the start must end.
func (w *startWait) do(ctx context.Context, site string, step func()) error {
	if w == nil {
		step()
		return nil
	}
	for {
		w.watch.begin()
		step()
		if ctx.Err() != nil {
			return errStartStopped
		}
		f := w.watch.seen()
		if f == nil {
			return nil
		}
		w.attempts++
		waited := w.clock.now().Sub(w.began)
		left := w.limit - waited
		if left <= 0 {
			return fmt.Errorf("site %q: the key store is not available (%s of %q: %s): the start gave up after %d attempt(s) in %s",
				site, f.call, f.purpose, f.kind, w.attempts, waited.Round(time.Second))
		}
		pause := startPauses[min(w.attempts, len(startPauses))-1]
		pause += time.Duration(float64(pause) * startPauseJitter * w.clock.jitter())
		pause = min(pause, left)
		slog.WarnContext(ctx, "the key store is not available, trying again", "site", site, "call", f.call, "purpose", f.purpose, "kind", f.kind,
			"attempt", w.attempts, "pause", pause.String())
		w.clock.sleep(ctx, pause)
		if ctx.Err() != nil {
			return errStartStopped
		}
	}
}

// keyFault is a call that found the key store not available: the call, its purpose and the kind. It has no text of a driver.
type keyFault struct {
	call, purpose, kind string
}

// keyWatch is the key client of a start. It bounds each call, and notes the first one of an attempt that found the store not
// available; the calls after it, in the same attempt, are answered here without a call of the store. So an attempt that fails for that
// reason has one failed call, whatever the number of keys.
type keyWatch struct {
	keyv1alpha1connect.KeyStoreServiceClient
	timeout time.Duration

	mu    sync.Mutex
	on    bool
	fault *keyFault
}

func (k *keyWatch) begin() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.fault = nil
}

func (k *keyWatch) seen() *keyFault {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fault
}

func (k *keyWatch) stop() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.on, k.fault = false, nil
}

// state says whether the watch is on, and whether it has a fault.
func (k *keyWatch) state() (on, faulty bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.on, k.fault != nil
}

// note keeps the first fault of the attempt.
func (k *keyWatch) note(f keyFault) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.on && k.fault == nil {
		k.fault = &f
	}
}

// watched is one call of the key port under the watch.
func watched[Q, S any](ctx context.Context, k *keyWatch, call, purpose string, req *connect.Request[Q],
	next func(context.Context, *connect.Request[Q]) (*connect.Response[S], error)) (*connect.Response[S], error) {
	on, faulty := k.state()
	if !on {
		return next(ctx, req)
	}
	if faulty {
		return nil, refusal.New(connect.CodeUnavailable, "store", "")
	}
	cctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	res, err := next(cctx, req)
	// A caller that cancelled says nothing about the store. A caller whose own time ran out does: the store did not answer in it.
	if err != nil && !errors.Is(ctx.Err(), context.Canceled) {
		if kind := temporary(err); kind != "" {
			k.note(keyFault{call: call, purpose: purpose, kind: kind})
		}
	}
	return res, err
}

// temporary is the word for a refusal of the key port that may be gone at the next attempt, and empty for any other; err is of a call
// that its caller did not cancel. Only what is clearly temporary is here. An access denial, a key that is not there, a blob that does
// not open and a disabled key are final. So is what the port does not tell apart from those: a KMS key that is "not available" is
// refused as a disabled key is (failed_precondition), and everything without a meaning of its own is internal: a credentials service
// that denies the role, an answer without an AWS error code (a proxy's), a stream that the driver's process aborted. A credentials
// service that is not reached, or says that it is not available, is unavailable like the KMS itself, and is waited for.
//
// The Connect client answers canceled for a connection that the other side reset (ECONNRESET, EPIPE), as a key driver's socket does when
// its process ends with a call unread.
func temporary(err error) string {
	reason, _ := refusal.Reason(err)
	switch code := connect.CodeOf(err); {
	case code == connect.CodeDeadlineExceeded, errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	case code == connect.CodeUnavailable:
		return "unavailable"
	case code == connect.CodeCanceled:
		return "connection lost"
	case code == connect.CodeResourceExhausted && reason == "busy":
		return "busy"
	case code == connect.CodeFailedPrecondition && reason == "locked":
		return "locked"
	}
	return ""
}

// The calls of the port that a start makes, or may make; the rest go to the client under the watch.

func (k *keyWatch) Capabilities(ctx context.Context, r *connect.Request[keyv1alpha1.CapabilitiesRequest]) (*connect.Response[keyv1alpha1.CapabilitiesResponse], error) {
	return watched(ctx, k, "Capabilities", "", r, k.KeyStoreServiceClient.Capabilities)
}

func (k *keyWatch) Ensure(ctx context.Context, r *connect.Request[keyv1alpha1.EnsureRequest]) (*connect.Response[keyv1alpha1.EnsureResponse], error) {
	return watched(ctx, k, "Ensure", r.Msg.GetPurpose(), r, k.KeyStoreServiceClient.Ensure)
}

func (k *keyWatch) PublicKey(ctx context.Context, r *connect.Request[keyv1alpha1.PublicKeyRequest]) (*connect.Response[keyv1alpha1.PublicKeyResponse], error) {
	return watched(ctx, k, "PublicKey", r.Msg.GetPurpose(), r, k.KeyStoreServiceClient.PublicKey)
}

func (k *keyWatch) Sign(ctx context.Context, r *connect.Request[keyv1alpha1.SignRequest]) (*connect.Response[keyv1alpha1.SignResponse], error) {
	return watched(ctx, k, "Sign", r.Msg.GetPurpose(), r, k.KeyStoreServiceClient.Sign)
}

func (k *keyWatch) Ecdh(ctx context.Context, r *connect.Request[keyv1alpha1.EcdhRequest]) (*connect.Response[keyv1alpha1.EcdhResponse], error) {
	return watched(ctx, k, "Ecdh", r.Msg.GetPurpose(), r, k.KeyStoreServiceClient.Ecdh)
}

func (k *keyWatch) Decrypt(ctx context.Context, r *connect.Request[keyv1alpha1.DecryptRequest]) (*connect.Response[keyv1alpha1.DecryptResponse], error) {
	return watched(ctx, k, "Decrypt", r.Msg.GetPurpose(), r, k.KeyStoreServiceClient.Decrypt)
}

// GenerateDataKey is a call of data keys under the root only (decision 0073).
func (k *keyWatch) GenerateDataKey(ctx context.Context, r *connect.Request[keyv1alpha1.GenerateDataKeyRequest]) (*connect.Response[keyv1alpha1.GenerateDataKeyResponse], error) {
	return watched(ctx, k, "GenerateDataKey", r.Msg.GetPurpose(), r, k.KeyStoreServiceClient.GenerateDataKey)
}

// startSite loads a site of a service that starts (loadSite), opens the pairs it signs with, and waits for the key store while it is
// not available. The error ends the start; a site that is refused is in its Site, as loadSite leaves it.
func (a *app) startSite(ctx context.Context, name string, serve bool) (sa *siteApp, st *sites.Site, err error) {
	err = a.start.do(ctx, name, func() {
		if sa != nil {
			sa.close() // the attempt before this one
		}
		if sa, st = a.loadSite(ctx, name, serve); sa != nil && a.start != nil {
			_ = sa.openPairs(ctx, a.anchors[name]) // the watch of the start judges the refusal
		}
	})
	if err != nil && sa != nil {
		sa.close()
		sa = nil
	}
	return sa, st, err
}

// openPairs opens the pair that signs now of each wrapped ring of the site, by a signature that nobody gets: a site can be loaded
// without a pair opened, and would then answer the first request that needs a signature with an error. Its refusal is not the start's:
// the refused Decrypt is logged (openlog.go), and a ring without an active generation is requireGenerations' to refuse. The anchor key
// is no pair, and the load of the site has found it.
func (s *siteApp) openPairs(ctx context.Context, anchor bool) error {
	signers := []signin.Signer{s.ident}
	if s.signer.Tokens != nil && !anchor {
		signers = append(signers, s.signer)
	}
	var errs []error
	for _, sg := range signers {
		_, err := sg.Sign(ctx, map[string]any{})
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
