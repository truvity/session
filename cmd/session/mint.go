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

	"github.com/truvity/atoom/blocks/token"
	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"

	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/site"
)

// mint is `session mint` (decision 0052): the minter of the wrapped signing rings. It is a one-shot command that a scheduler runs, at
// least every few hours, and it is idempotent. For every site it serves and each ring purpose the site has, it makes every
// generation that is missing, up to now plus signin.MintAhead, as pre_published, and exits 0. It holds the installation's root with
// the right to make pairs only (GenerateDataKeyPairWithoutPlaintext: --root-key declares the root with encrypt and without decrypt),
// no wrapping key, no anchor key, no seal block, and no listener: it opens no pair and signs nothing. It is hardened like `session
// serve` and does not start when a step fails (atoom's record 0049).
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("mint: unexpected arguments %q", fs.Args())
	}
	if err := f.required(); err != nil {
		return err
	}
	if err := f.wrappedRequired(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// The flags are parsed and checked and nothing is read yet: the process is hardened now, before the site file, the root or the
	// store is opened. A minter opens no pair, but it holds the one credential that makes them, so it takes the same steps.
	if err := hardenStart("mint", func(reason error) {
		slog.Error("swap found while running without a memory lock, stopping", "reason", reason.Error())
		stop()
	}); err != nil {
		return err
	}
	return runMint(ctx, f, w)
}

// runMint is the work of `session mint`, after the hardening; the tests run it.
func runMint(ctx context.Context, f serveFlags, w io.Writer) error {
	a := &app{f: f, minter: true}
	defer a.close()
	if err := a.openInstallation(ctx); err != nil {
		return err
	}
	var failed []error
	for _, name := range a.names {
		if err := a.mintSite(ctx, name, w); err != nil {
			failed = append(failed, fmt.Errorf("site %s: %w", name, err))
		}
	}
	return errors.Join(failed...)
}

// mintSite makes the missing generations of one site's rings and says which it made.
func (a *app) mintSite(ctx context.Context, name string, w io.Writer) error {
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
	// The token block reports a pair that joined the ring at its start and at each Reconcile: the kids are what was made now.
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
		Purposes: purposes, Observe: observe})
	if err != nil {
		return err
	}
	defer m.Stop()
	// The start made what was missing; Reconcile makes it again, so that a generation the start found made by another minter, or
	// that joined between the two, is the same pass's (idempotent: a pair is made once for each generation).
	if _, err := m.Tokens.Reconcile(ctx, connect.NewRequest(&tokenv1.ReconcileRequest{})); err != nil {
		return fmt.Errorf("reconcile: %w", err)
	}
	res, err := m.Tokens.Ring(ctx, connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		return fmt.Errorf("ring: %w", err)
	}
	for _, r := range res.Msg.GetRings() {
		made := 0
		for _, k := range r.GetKeys() {
			if !slices.Contains(joined, k.GetKid()) {
				continue
			}
			made++
			_, _ = fmt.Fprintf(w, "minted site=%s purpose=%s generation=%d kid=%s state=%s\n", name, r.GetPurpose(), k.GetGeneration(), k.GetKid(),
				stateName(k.GetState()))
			slog.Info("minted", "site", name, "purpose", r.GetPurpose(), "generation", k.GetGeneration(), "kid", k.GetKid(), "state", stateName(k.GetState()))
		}
		if made == 0 {
			_, _ = fmt.Fprintf(w, "nothing to mint site=%s purpose=%s: every generation up to %s ahead is made\n", name, r.GetPurpose(), signin.MintAhead)
		}
	}
	if len(res.Msg.GetRings()) == 0 {
		return fmt.Errorf("the site has no wrapped ring (%s)", strings.Join(signin.RingPurposesFor(login), ", "))
	}
	return nil
}
