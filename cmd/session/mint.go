package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"

	"connectrpc.com/connect"

	"atoom.id/blocks/token"
	tokenv1 "atoom.id/blocks/token/gen/atoom/token/v1alpha1"
	"atoom.id/common/harden"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/site"
	"github.com/truvity/session/internal/telemetry"
)

// mint is `session mint` (decision 0052): the minter of the wrapped signing rings. It is a one-shot command that a scheduler runs, at
// least every few hours, and it is idempotent. For every site it serves and each ring purpose the site has, it makes every
// generation that is missing, up to now plus signin.MintAhead, as pre_published, and exits 0. It holds the installation's root with
// the right to make pairs only (GenerateDataKeyPairWithoutPlaintext: --root-key declares the root with encrypt and without decrypt),
// no wrapping key, no anchor key, no seal block, and no listener: it opens no pair and signs nothing. It is hardened like `session
// serve` and does not start when a step fails (atoom's record 0049). With the root on a socket it first waits, at most 30 s, for the
// key driver to listen (decision 0076). It makes one attempt for each ring that is due in a run, with no
// retry (the KMS client's own retries are off as well, so one request is one call in CloudTrail); a ring that fails is said and the
// others go on, and the exit status is non-zero when any failed. Each pair it makes is logged with its generation, purpose, site and
// the KMS request id of the call.
//
// It takes the flags of `session serve` for the site, the installation, the store, the source of the site files and the root, and
// ignores the rest, so that it runs with the service's flags as they are.
func mint(args []string, w io.Writer) error {
	fs := newFlagSet("mint")
	var f serveFlags
	commonFlags(fs, &f)
	// The serve-only flags are accepted and ignored, as `session ring` does.
	var ignored string
	for _, name := range []string{"listen", "check-grpc", "check-http", "check-nginx", "admin"} {
		fs.StringVar(&ignored, name, "", "ignored: a flag of session serve")
	}
	fs.Bool(harden.AllowFlag, false, "ignored: a flag of session serve")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		// The values are not repeated: one may be a part of a connection string that was not quoted.
		return fmt.Errorf("mint: %d unexpected arguments after the flags (their values are not shown)", fs.NArg())
	}
	if err := f.required(); err != nil {
		return err
	}
	if err := f.wrappedRequired(); err != nil {
		return err
	}
	if err := f.refuseMemoryStore("session mint"); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// The flags are parsed and checked and nothing is read yet: the process is hardened now, before the site file, the root or the
	// store is opened. A minter opens no pair, but it holds the one credential that makes them, so it takes the same steps.
	if _, err := hardenStart("mint", harden.Options{}, func(reason error) {
		slog.Error("swap found while running without a memory lock, stopping", "reason", reason.Error())
		stop()
	}); err != nil {
		return err
	}
	// What the run did is sent once, at its end, and a collector that is away costs a run two seconds at most (decision 0071).
	stopTelemetry, err := startTelemetry(ctx, telemetry.ServiceMint, &f)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	return runMint(ctx, f, w)
}

// runMint is the work of `session mint`, after the hardening; the tests run it. It makes one attempt for each ring that is due, never
// a second one in the same run, and it goes on to the next ring when one fails: a failed ring is said (on w and in the log, with the
// KMS request id of the call when KMS gave one), and the run ends with an error that names every ring that failed, which is the
// command's non-zero exit. The next run of the scheduler is the retry.
func runMint(ctx context.Context, f serveFlags, w io.Writer) error {
	a := &app{f: f, minter: true}
	defer a.close()
	// Only for a root on the socket: with the root elsewhere the chart runs no key sidecar beside the minter, though the flags may
	// name a socket for the server's keys. A flag that does not fit is openInstallation's to say.
	if c, err := f.rootChoice(); err == nil && c.Driver == atoomx.DriverSocket {
		waitForKeySocket(ctx, f.keySocket, keySocketWait)
	}
	if err := a.openInstallation(ctx); err != nil {
		return err
	}
	// Under the root, a marker of another installation ends the run before any pair is made (decision 0073). Wrapped, a site
	// with a marker fails on its own (mintSite).
	if err := a.readRootMarkers(ctx, a.names); err != nil {
		return err
	}
	var failed []error
	for _, name := range a.names {
		if err := a.mintSite(ctx, name, w); err != nil {
			if errors.Is(err, errOtherDataKeys) {
				slog.Error("site not minted for", "site", name, "error", err.Error())
			}
			failed = append(failed, fmt.Errorf("site %s: %w", name, err))
		}
	}
	return errors.Join(failed...)
}

// mintSite makes the missing generations of one site's rings and says which it made. A ring is one site and purpose: a ring that
// fails does not stop the site's other ring, and the errors of the rings that failed are joined.
func (a *app) mintSite(ctx context.Context, name string, w io.Writer) error {
	if err := a.checkDataKeys(ctx, name); err != nil {
		return err
	}
	doc := a.legacyDoc
	if doc == nil {
		d, err := a.siteText(ctx, name)
		if err != nil {
			return fmt.Errorf("site file: %w", err)
		}
		doc = d
	}
	sf, err := site.Parse(doc)
	if err != nil {
		return err
	}
	login := sf.HasLoginIssuer()
	anchor := login && a.anchors[name]
	purposes := signin.WrappedPurposes(name, sealer.RootPurpose(a.installation), login, anchor)
	if len(purposes) == 0 {
		return fmt.Errorf("the site has no wrapped ring (%s)", strings.Join(signin.RingPurposesFor(login), ", "))
	}
	var failed []error
	for _, p := range purposes {
		if err := a.mintRing(ctx, name, p, w); err != nil {
			failed = append(failed, fmt.Errorf("purpose %s: %w", p.Name, err))
		}
	}
	return errors.Join(failed...)
}

// mintRing makes the missing generations of one ring, once: the token block of the minter makes them at its start (atoom's token.New
// reconciles the ring, and it is the one call that can make a pair), and the ring is read afterwards to say which joined. There is no
// second Reconcile and no retry: a pair that failed is the next run's, and a pair is made at most once for a generation in a run.
func (a *app) mintRing(ctx context.Context, name string, p token.Purpose, w io.Writer) error {
	// The token block reports a pair that joined the ring at its start: the kids are what was made now.
	var mu sync.Mutex
	var joined []string
	observe := func(_ context.Context, e token.Event) {
		if e.Action == token.EventRing && e.Change == token.ChangeJoined {
			mu.Lock()
			joined = append(joined, e.Kid)
			mu.Unlock()
		}
	}
	m, err := sealer.OpenMinter(ctx, sealer.MinterOptions{Keys: a.routed, Items: a.store.Items, Site: name, Installation: a.f.rootInstallation,
		Purposes: []token.Purpose{p}, Observe: ringFacts(name, nil, observe), Entries: a.f.ringEntries(), Revoked: a.f.revokedKids, Clock: a.f.clock})
	if err != nil {
		a.mintFailed(name, p.Name, w, err)
		return err
	}
	defer m.Stop()
	res, err := m.Tokens.Ring(ctx, connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		a.mintFailed(name, p.Name, w, err)
		return fmt.Errorf("ring: %w", err)
	}
	made := 0
	for _, r := range res.Msg.GetRings() {
		for _, k := range r.GetKeys() {
			if !slices.Contains(joined, k.GetKid()) {
				continue
			}
			made++
			// The request id of the call that made the pair is the join to CloudTrail's GenerateDataKeyPairWithoutPlaintext event.
			id, ok := a.pairs.requestID(name, r.GetPurpose(), k.GetGeneration())
			if !ok {
				id = noRequestID
			}
			_, _ = fmt.Fprintf(w, "minted site=%s purpose=%s generation=%d kid=%s state=%s request_id=%s\n", name, r.GetPurpose(), k.GetGeneration(), k.GetKid(),
				stateName(k.GetState()), id)
			slog.Info("minted", "site", name, "purpose", r.GetPurpose(), "generation", k.GetGeneration(), "kid", k.GetKid(), "state", stateName(k.GetState()),
				"request_id", id)
		}
	}
	if made == 0 {
		_, _ = fmt.Fprintf(w, "nothing to mint site=%s purpose=%s: every generation up to %s ahead is made\n", name, p.Name, signin.MintAhead)
	}
	return nil
}

// mintFailed says that the ring of a site's purpose could not be made, on w and in the log: with the generation and the KMS request id
// of the call that failed, when the call reached KMS and KMS gave one, so that the failure joins CloudTrail too.
func (a *app) mintFailed(site, purpose string, w io.Writer, err error) {
	attrs := []any{"site", site, "purpose", purpose, "error", err.Error()}
	line := fmt.Sprintf("failed site=%s purpose=%s", site, purpose)
	if calls := a.pairs.failures(site, purpose); len(calls) > 0 {
		c := calls[len(calls)-1]
		id := c.requestID
		if id == "" {
			id = noRequestID
		}
		attrs = append(attrs, "generation", c.generation, "request_id", id)
		line += fmt.Sprintf(" generation=%s request_id=%s", c.generation, id)
	}
	_, _ = fmt.Fprintf(w, "%s: %v\n", line, err)
	slog.Error("mint failed", attrs...)
}
