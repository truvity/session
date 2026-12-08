package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// lockedBuffer is a buffer safe for the transport's goroutine and the test's.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// ringBlocks runs the seal and token blocks as `session ring` does, with the ring changes audited as JSON lines into out.
func ringBlocks(t *testing.T, out *lockedBuffer) (*sealer.Block, *audit.KeyRing) {
	t.Helper()
	return ringBlocksFor(t, out, true)
}

// ringBlocksFor is ringBlocks for a site whose issuers can log people in (login) or are all verify-only (decision 0040).
func ringBlocksFor(t *testing.T, out *lockedBuffer, login bool) (*sealer.Block, *audit.KeyRing) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: signin.KeySlots("docs"), StateDir: dir, AliasPrefix: "session", Installation: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	kr := audit.NewKeyRing("docs")
	b, err := sealertest.TokensOn(t, sealertest.Options{Keys: keys, Purposes: signin.TokenPurposesFor("docs", nil, login), Items: items, Observe: kr.Observe})
	if err != nil {
		t.Fatal(err)
	}
	tr, stopTr := audit.NewLines(out).Mount()
	t.Cleanup(stopTr)
	a, err := audit.New(audit.Options{Transport: tr, Pseudonyms: b.Sealer, Release: "0.0.0-dev", Scope: "development"})
	if err != nil {
		t.Fatal(err)
	}
	kr.Attach(a)
	return b, kr
}

// signingKeyRecords are the signing-key records in the lines, as "purpose change operation".
func signingKeyRecords(t *testing.T, lines string) []string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(lines), "\n") {
		if l == "" {
			continue
		}
		var m struct {
			Metadata struct {
				EventCode string `json:"event_code"`
			} `json:"metadata"`
			API struct {
				Operation string `json:"operation"`
			} `json:"api"`
			Unmapped struct {
				Session map[string]string `json:"session"`
			} `json:"unmapped"`
		}
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		if m.Metadata.EventCode == audit.ActionSigningKey {
			out = append(out, m.Unmapped.Session["purpose"]+" "+m.Unmapped.Session["change"]+" "+m.API.Operation)
		}
	}
	return out
}

// Decision 0038, R7 A: `session ring show` prints each ring with the key this node signs with; `session ring revoke` revokes a
// key at once, refuses a purpose with no ring and a kid that is not one, and is audited through the same switch as the service.
func TestTheRingCommands(t *testing.T) {
	out := &lockedBuffer{}
	b, kr := ringBlocks(t, out)
	ctx := context.Background()
	kr.Wait()
	// The records go out in the background, in any order.
	if got := signingKeyRecords(t, out.String()); strings.Join(slices.Sorted(slices.Values(got)), ",") != "client-assertion joined reconcile,identity-header joined reconcile" {
		t.Fatalf("the start's records: %v", got)
	}
	var show bytes.Buffer
	if err := ringShow(ctx, b.Tokens, &show); err != nil {
		t.Fatal(err)
	}
	res, err := b.Tokens.Ring(ctx, connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	identityKid := res.Msg.GetRings()[1].GetSigningKid()
	lines := strings.Split(strings.TrimSpace(show.String()), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "PURPOSE") || !strings.Contains(lines[1], "client-assertion-docs-a") ||
		!strings.Contains(lines[2], "identity-header-docs-a") || !strings.Contains(lines[2], "active") || !strings.Contains(lines[2], "yes") ||
		!strings.HasSuffix(lines[2], identityKid) {
		t.Fatalf("show:\n%s", show.String())
	}
	for _, bad := range []struct{ purpose, kid string }{{"wrapping", identityKid}, {"identity-header-a", identityKid}, {"identity-header", ""},
		{"identity-header", "a kid\nwith a newline"}} {
		if err := ringRevoke(ctx, b.Tokens, bad.purpose, bad.kid, &bytes.Buffer{}); err == nil {
			t.Errorf("revoke %q %q: accepted", bad.purpose, bad.kid)
		}
	}
	var rv bytes.Buffer
	if err := ringRevoke(ctx, b.Tokens, signin.PurposeIdentityHeader, identityKid, &rv); err != nil || !strings.HasPrefix(rv.String(), "revoked ") {
		t.Fatalf("revoke: %v %q", err, rv.String())
	}
	rv.Reset()
	if err := ringRevoke(ctx, b.Tokens, signin.PurposeIdentityHeader, identityKid, &rv); err != nil || !strings.HasPrefix(rv.String(), "already revoked ") {
		t.Fatalf("revoke again: %v %q", err, rv.String())
	}
	show.Reset()
	if err := ringShow(ctx, b.Tokens, &show); err != nil || !strings.Contains(show.String(), "revoked") || !strings.Contains(show.String(), "none") {
		t.Fatalf("show after the revocation: %v\n%s", err, show.String())
	}
	kr.Wait()
	got := signingKeyRecords(t, out.String())
	if len(got) != 3 || !slices.Contains(got, "identity-header revoked revoke") {
		t.Fatalf("records %v: one for the revocation, made by the command", got)
	}
	if err := ring(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("ring with no subcommand")
	}
	if err := ring([]string{"rotate"}, &bytes.Buffer{}); err == nil {
		t.Fatal("ring rotate")
	}
	if err := ring([]string{"revoke", "--config-dir", t.TempDir(), "--dynamodb-table", "t", "--audit-stdout"}, &bytes.Buffer{}); err == nil ||
		!strings.Contains(err.Error(), "--purpose and --kid") {
		t.Fatalf("revoke without a kid: %v", err)
	}
}

// reconcileCounter is a token client whose Reconcile counts its calls.
type reconcileCounter struct {
	tokenv1alpha1connect.TokenServiceClient
	n atomic.Int64
}

func (r *reconcileCounter) Reconcile(context.Context, *connect.Request[tokenv1.ReconcileRequest]) (*connect.Response[tokenv1.ReconcileResponse], error) {
	r.n.Add(1)
	return connect.NewResponse(&tokenv1.ReconcileResponse{Changes: []*tokenv1.RingChange{{Purpose: "identity-header", Kid: "k", Change: "dropped",
		State: tokenv1.KeyState_KEY_STATE_DROPPED}}}), nil
}

// R6 A: the loop reconciles both rings at every tick and ends with its context. Its figures are a minute and up to ten seconds of
// jitter.
func TestTheReconcileLoop(t *testing.T) {
	if ReconcileEvery != time.Minute || ReconcileJitter != 10*time.Second {
		t.Fatalf("every %v jitter %v", ReconcileEvery, ReconcileJitter)
	}
	c := &reconcileCounter{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- reconcileLoop(c, time.Millisecond, time.Millisecond)(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for c.n.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil || c.n.Load() < 3 {
		t.Fatalf("%d calls: %v", c.n.Load(), err)
	}
}
