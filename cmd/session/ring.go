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
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"

	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"

	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/site"
)

// The Reconcile loop of `session serve` (decision 0038, R6 A): both rings every minute, with up to 10 seconds of jitter, so that
// replicas started together do not call in step.
const (
	ReconcileEvery  = 60 * time.Second
	ReconcileJitter = 10 * time.Second
)

// reconcileLoop is the runner that applies the rings' rules now and then, for an idle site: a pre-published key becomes active
// after its lead, and a retired key is dropped after its retention, without waiting for a signature or a key set. A failed
// Reconcile is logged and tried again at the next tick: a ring that cannot be read already fails every signature closed.
func reconcileLoop(tokens tokenv1alpha1connect.TokenServiceClient, every, jitter time.Duration) func(context.Context) error {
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
			for _, c := range res.Msg.GetChanges() {
				slog.Info("ring", "purpose", c.GetPurpose(), "kid", c.GetKid(), "change", c.GetChange(), "state", stateName(c.GetState()),
					"reason", c.GetReason())
			}
		}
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
	_ = fs.Parse(args[1:])
	if fs.NArg() != 0 {
		return fmt.Errorf("ring %s: unexpected arguments %q", op, fs.Args())
	}
	if op == "revoke" && (purposeName == "" || kid == "") {
		return errors.New("ring revoke: --purpose and --kid are required")
	}
	if err := f.required(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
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
			doc = &d
		}
		sf, err := site.Parse(doc.Text)
		if err != nil {
			failed = append(failed, fmt.Errorf("site %s: %w", name, err))
			continue
		}
		// openSigning reads the site's issuers from the file: without it `session ring` stopped on a nil pointer.
		s.file = sf
		if sf.Policy != nil {
			bundle = sf.Policy.Bundle
		}
		sg, err := a.openSigning(ctx, s, bundle)
		if err != nil {
			failed = append(failed, fmt.Errorf("site %s: %w", name, err))
			continue
		}
		if op == "revoke" {
			if err := ringRevoke(ctx, sg.blocks.Tokens, purposeName, kid, w); err != nil {
				return err
			}
			if slices.Contains(a.noSpare.Purposes(name), purposeName) {
				_, _ = fmt.Fprintf(w, "%s has no spare slot: it signs nothing until a key is bound again (a new key in %s, then a restart)\n",
					purposeName, signin.SlotName(purposeName, signin.SlotA))
			}
			return nil
		}
		if len(names) > 1 {
			_, _ = fmt.Fprintf(w, "SITE %s\n", name)
		}
		if err := ringShow(ctx, sg.blocks.Tokens, w); err != nil {
			failed = append(failed, fmt.Errorf("site %s: %w", name, err))
			continue
		}
		ringNoSpare(w, a.noSpare.Purposes(name))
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
	_, _ = fmt.Fprintln(tw, "PURPOSE\tSLOT\tSTATE\tSINCE\tSIGNS\tKID")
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
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.GetPurpose(), slot, stateName(k.GetState()), since, signs, k.GetKid())
		}
		if r.GetSigningKid() == "" {
			_, _ = fmt.Fprintf(tw, "%s\t-\t-\t-\tnone\tthis node holds no active key: it signs nothing\n", r.GetPurpose())
		}
	}
	return tw.Flush()
}

// ringNoSpare says, under the table, which rings have no spare slot (decision 0050): rotation is refused for them, and a revoked key
// leaves the purpose with no signing key until a key is bound again.
func ringNoSpare(w io.Writer, purposes []string) {
	for _, p := range purposes {
		_, _ = fmt.Fprintf(w, "%s: %s; a revoked key leaves it with no signing key until a key is bound\n", p, signin.MessageNoSpare(p))
	}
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
