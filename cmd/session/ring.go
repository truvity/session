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
	"syscall"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/config"

	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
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

// ring is `session ring show` and `session ring revoke` (decision 0038, R7 A): run where the service runs, with its start-up
// flags and its role, so that it needs no new right and no listener. Its start is the service's (the keys of every slot, the
// rings brought in line with them), and the changes it makes are audited through the same switch.
func ring(args []string, w io.Writer) error {
	if len(args) == 0 || (args[0] != "show" && args[0] != "revoke") {
		return errors.New("usage: session ring show|revoke [--purpose PURPOSE --kid KID] [the flags of session serve]")
	}
	op := args[0]
	fs := flag.NewFlagSet("ring "+op, flag.ExitOnError)
	var f serveFlags
	commonFlags(fs, &f)
	var purposeName, kid string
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
	a := &app{}
	defer a.close()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	_, sf, err := a.openSite(ctx, f, cfg)
	if err != nil {
		return err
	}
	sg, err := a.openSigning(ctx, f, cfg, sf)
	if err != nil {
		return err
	}
	if op == "revoke" {
		return ringRevoke(ctx, sg.blocks.Tokens, purposeName, kid, w)
	}
	return ringShow(ctx, sg.blocks.Tokens, w)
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
