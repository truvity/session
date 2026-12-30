package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"

	tokenv1 "atoom.id/blocks/token/gen/atoom/token/v1alpha1"
	"atoom.id/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"atoom.id/common/harden"

	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/site"
	"github.com/truvity/session/internal/sites"
)

// The Reconcile loop of `session serve` (decision 0038, R6 A): both rings every minute, with up to 10 seconds of jitter, so that
// replicas started together do not call in step.
const (
	ReconcileEvery  = 60 * time.Second
	ReconcileJitter = 10 * time.Second
)

// reconcileLoop is the runner that applies the rings' rules now and then, for an idle site: a pre-published key becomes active
// after its lead, and a retired key is dropped after its retention, without waiting for a signature or a key set. A failed
// Reconcile is logged and tried again at the next tick: a ring that cannot be read already fails every signature closed. The site
// keeps when the last generation of each ring ends, for its metrics.
func reconcileLoop(tokens tokenv1alpha1connect.TokenServiceClient, st *sites.Site, every, jitter time.Duration) func(context.Context) error {
	return func(ctx context.Context) error {
		for {
			wait := every
			if jitter > 0 {
				wait += rand.N(jitter) //nolint:gosec // G404: a jitter, not a secret
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil
			case <-t.C:
			}
			res, err := tokens.Reconcile(ctx, connect.NewRequest(&tokenv1.ReconcileRequest{}))
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				slog.Warn("ring reconcile", "error", err.Error())
				continue
			}
			lastGenerations(st, res.Msg.GetRings())
			for _, c := range res.Msg.GetChanges() {
				slog.Info("ring", "purpose", c.GetPurpose(), "kid", c.GetKid(), "change", c.GetChange(), "state", stateName(c.GetState()),
					"reason", c.GetReason())
			}
		}
	}
}

// lastGenerations tells the site when the last generation of each ring of pairs ends: a day after the start of its interval. Both are
// midnights in UTC, the same for every installation, so the number says how many days the minter is ahead or behind and not when it ran.
func lastGenerations(st *sites.Site, rings []*tokenv1.PurposeRing) {
	for _, r := range rings {
		var last int64
		for _, k := range r.GetKeys() {
			if k.GetSource() != tokenv1.KeySource_KEY_SOURCE_WRAPPED_PAIR {
				continue
			}
			switch k.GetState() {
			case tokenv1.KeyState_KEY_STATE_PRE_PUBLISHED, tokenv1.KeyState_KEY_STATE_ACTIVE:
				last = max(last, k.GetNotBeforeUnixMs())
			}
		}
		var ends time.Time
		if last > 0 {
			ends = time.UnixMilli(last).Add(signin.Interval)
		}
		st.LastGenerationEnds(r.GetPurpose(), ends)
	}
}

// ring is `session ring show` and `session ring revoke` (decisions 0038, R7 A, and 0039, D5): run where the service runs, with its
// start-up flags and its role, so that it needs no new right and no listener. Its start is the service's (the keys of every slot,
// the rings brought in line with them), and the changes it makes are audited through the same switch. With several sites, `show`
// prints the rings of every site, or of the one --ring-site names; `revoke` needs the one site, because a revocation touches one
// site's ring only. Given one --site (or none), that is the site.
func ring(args []string, w io.Writer) error {
	if len(args) == 0 || (args[0] != "show" && args[0] != "revoke") {
		return errors.New("usage: session ring show|revoke [--ring-site NAME] [--purpose PURPOSE --kid KID] [the flags of session serve]")
	}
	op := args[0]
	fs := flag.NewFlagSet("ring "+op, flag.ExitOnError)
	var f serveFlags
	commonFlags(fs, &f)
	var purposeName, kid, ringSite string
	fs.StringVar(&ringSite, "ring-site", "", "the site whose ring: one of the --site of the installation; required for revoke when it has several")
	if op == "revoke" {
		fs.StringVar(&purposeName, "purpose", "", "the purpose of the ring: client-assertion or identity-header")
		fs.StringVar(&kid, "kid", "", "the kid of the key to revoke, as `session ring show` prints it")
	}
	// The serve-only flags are accepted and ignored, so that the command runs with the service's flags as they are.
	var ignored string
	for _, name := range []string{"listen", "check-grpc", "check-http", "check-nginx", "admin"} {
		fs.StringVar(&ignored, name, "", "ignored: a flag of session serve")
	}
	fs.Bool(harden.AllowFlag, false, "ignored: a flag of session serve")
	_ = fs.Parse(args[1:])
	if fs.NArg() != 0 {
		// The values are not repeated: one may be a part of a connection string that was not quoted.
		return fmt.Errorf("ring %s: %d unexpected arguments after the flags (their values are not shown)", op, fs.NArg())
	}
	if op == "revoke" && (purposeName == "" || kid == "") {
		return errors.New("ring revoke: --purpose and --kid are required")
	}
	if err := f.required(); err != nil {
		return err
	}
	if err := f.wrappedRequired(); err != nil {
		return err
	}
	if err := f.refuseMemoryStore("session ring"); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// `session ring` makes no tables: a mistyped --postgres-schema is an error, not a new empty store.
	f.storeCheckOnly = true
	a := &app{f: f}
	defer a.close()
	if err := a.openInstallation(ctx); err != nil {
		return err
	}
	names := a.names
	switch {
	case ringSite != "":
		if !slices.Contains(names, ringSite) {
			return fmt.Errorf("ring %s: --ring-site %q is not a site of this installation (%s)", op, ringSite, strings.Join(names, ", "))
		}
		names = []string{ringSite}
	case op == "revoke" && len(names) > 1:
		return fmt.Errorf("ring revoke: the installation has several sites (%s): name the one with --ring-site", strings.Join(names, ", "))
	}
	// Under the root, `ring` only reads the markers, and needs each, before it opens any block (decision 0073).
	if err := a.readRootMarkers(ctx, names); err != nil {
		return err
	}
	if err := a.requireMarkers(names); err != nil {
		return err
	}
	// A site's rings are opened on their own: a site whose keys fail does not stop `show` of the others, but is reported.
	var failed []error
	for _, name := range names {
		s := &siteApp{name: name}
		a.sites = append(a.sites, s)
		bundle := ""
		doc := a.legacyDoc
		if doc == nil {
			d, err := a.siteText(ctx, name)
			if err != nil {
				failed = append(failed, fmt.Errorf("site %s: site file: %w", name, err))
				continue
			}
			doc = d
		}
		sf, err := site.Parse(doc)
		if err != nil {
			failed = append(failed, fmt.Errorf("site %s: %w", name, err))
			continue
		}
		// openSigning reads the site's issuers from the file: without it `session ring` stopped on a nil pointer.
		s.file = sf
		if sf.Policy != nil {
			bundle = sf.Policy.Document
		}
		sg, err := a.openSigning(ctx, s, bundle)
		if err != nil {
			if errors.Is(err, errOtherDataKeys) {
				slog.Error("site not opened", "site", name, "error", err.Error())
			}
			failed = append(failed, fmt.Errorf("site %s: %w", name, err))
			continue
		}
		if op == "revoke" {
			tokens := sg.tokensFor(purposeName)
			if tokens == nil {
				return fmt.Errorf("ring revoke: the site %q has no ring for the purpose %q", name, purposeName)
			}
			// The revocation is the ring's, and the token server tells the seal block of the pair to refuse it (RevokeWrapped): the
			// next signature already uses the next pair, and the next generation is made by `session mint`.
			return ringRevoke(ctx, tokens, purposeName, kid, w)
		}
		if len(names) > 1 {
			_, _ = fmt.Fprintf(w, "SITE %s\n", name)
		}
		for _, t := range sg.tokens() {
			if err := ringShow(ctx, t, w); err != nil {
				failed = append(failed, fmt.Errorf("site %s: %w", name, err))
			}
		}
	}
	return errors.Join(failed...)
}

// ringShow prints each ring: kid, slot, state, since when, the node, and which key this node signs with.
func ringShow(ctx context.Context, tokens tokenv1alpha1connect.TokenServiceClient, w io.Writer) error {
	res, err := tokens.Ring(ctx, connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		return fmt.Errorf("ring show: %w", err)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PURPOSE\tSLOT\tGENERATION\tSTATE\tSINCE\tSIGNS\tKID")
	for _, r := range res.Msg.GetRings() {
		for _, k := range r.GetKeys() {
			signs := ""
			if k.GetKid() == r.GetSigningKid() {
				signs = "yes"
			}
			slot := k.GetSlot()
			if slot == "" {
				slot = "-"
			}
			since := time.UnixMilli(k.GetStateSinceUnixMs()).UTC().Format(time.RFC3339)
			gen := "-"
			if k.GetSource() == tokenv1.KeySource_KEY_SOURCE_WRAPPED_PAIR {
				gen = strconv.FormatUint(k.GetGeneration(), 10)
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.GetPurpose(), slot, gen, stateName(k.GetState()), since, signs, k.GetKid())
		}
		if r.GetSigningKid() == "" {
			_, _ = fmt.Fprintf(tw, "%s\t-\t-\t-\t-\tnone\tthis node holds no active key: it signs nothing\n", r.GetPurpose())
		}
	}
	return tw.Flush()
}

// ringRevoke revokes one kid of a ring purpose, at once and for good. The block refuses a purpose with no ring and a kid that is
// not one, and records a kid the ring does not yet hold, so that the key never joins.
func ringRevoke(ctx context.Context, tokens tokenv1alpha1connect.TokenServiceClient, purposeName, kid string, w io.Writer) error {
	res, err := tokens.Revoke(ctx, connect.NewRequest(&tokenv1.RevokeRequest{Purpose: purposeName, Kid: kid}))
	if err != nil {
		return fmt.Errorf("ring revoke: %w", err)
	}
	if res.Msg.GetChanged() {
		_, _ = fmt.Fprintf(w, "revoked %s %s\n", purposeName, kid)
	} else {
		_, _ = fmt.Fprintf(w, "already revoked %s %s\n", purposeName, kid)
	}
	return nil
}

// stateName is a ring key's state as the audit records and the logs name it.
func stateName(s tokenv1.KeyState) string {
	switch s {
	case tokenv1.KeyState_KEY_STATE_PRE_PUBLISHED:
		return "pre_published"
	case tokenv1.KeyState_KEY_STATE_ACTIVE:
		return "active"
	case tokenv1.KeyState_KEY_STATE_RETIRING:
		return "retiring"
	case tokenv1.KeyState_KEY_STATE_DROPPED:
		return "dropped"
	case tokenv1.KeyState_KEY_STATE_REVOKED:
		return "revoked"
	}
	return "unspecified"
}
