package main

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	tokenv1 "atoom.id/blocks/token/gen/atoom/token/v1alpha1"
	"atoom.id/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/sites"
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
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	kr := audit.NewKeyRing("docs")
	b, err := sealertest.TokensOn(t, sealertest.Options{Purposes: sealertest.Purposes("docs", login, false), Items: items, Observe: kr.Observe, Site: "docs",
		// Half past midnight: each ring holds its one generation of the day, and the next one is not yet made.
		Clock: func() time.Time { return time.Date(2026, time.December, 17, 0, 30, 0, 0, time.UTC) }})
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
	// The server makes no generation (the minter does), so its start records nothing.
	if got := signingKeyRecords(t, out.String()); len(got) != 0 {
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
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "PURPOSE") || !strings.HasPrefix(lines[1], "client-assertion ") ||
		!strings.HasPrefix(lines[2], "identity-header ") || !strings.Contains(lines[2], "active") || !strings.Contains(lines[2], "yes") ||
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
	if len(got) != 1 || !slices.Contains(got, "identity-header revoked revoke") {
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
	pair := func(state tokenv1.KeyState, day int64) *tokenv1.RingKey {
		return &tokenv1.RingKey{Source: tokenv1.KeySource_KEY_SOURCE_WRAPPED_PAIR, State: state, NotBeforeUnixMs: day * 86_400_000, AddedUnixMs: 1}
	}
	return connect.NewResponse(&tokenv1.ReconcileResponse{Rings: []*tokenv1.PurposeRing{{Purpose: "identity-header", Keys: []*tokenv1.RingKey{
		pair(tokenv1.KeyState_KEY_STATE_RETIRING, 99), pair(tokenv1.KeyState_KEY_STATE_ACTIVE, 100), pair(tokenv1.KeyState_KEY_STATE_PRE_PUBLISHED, 101),
		pair(tokenv1.KeyState_KEY_STATE_REVOKED, 102)}}, {Purpose: "client-assertion"}}, Changes: []*tokenv1.RingChange{{Purpose: "identity-header", Kid: "k", Change: "dropped",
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
	st := &sites.Site{Name: "docs"}
	st.Rings("client-assertion", "identity-header")
	st.LastGenerationEnds("client-assertion", time.Now())
	go func() { done <- reconcileLoop(c, st, time.Millisecond, time.Millisecond)(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for c.n.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil || c.n.Load() < 3 {
		t.Fatalf("%d calls: %v", c.n.Load(), err)
	}
	// The end of the last pair that signs or will sign: one of a revoked pair does not count, and a ring that lost its pairs has none.
	table, err := sites.New([]*sites.Site{st}, sites.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ends := map[string]int64{}
	table.Samples(func(s core.Sample) {
		if s.Name == "session_ring_last_generation_end_timestamp_seconds" {
			ends[s.Labels[1].Value] = s.Value
		}
	})
	if len(ends) != 2 || ends["identity-header"] != 102*86_400 || ends["client-assertion"] != 0 {
		t.Fatalf("the last generations end at %v", ends)
	}
}
