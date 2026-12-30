package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"atoom.id/blocks/seal"
	tokenv1 "atoom.id/blocks/token/gen/atoom/token/v1alpha1"
	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
)

// Decision 0068: the stages of an installation, --wraps and --entries.

// The flags of the three stages, as docs/key-rotation.md gives them; the last is the default.
var (
	stageFirstForm = []string{"--wraps", "first-form", "--entries", "unproven"}
	stageWraps     = []string{"--wraps", "proven", "--entries", "unproven"}
	stageDefault   []string
)

func stageFlags(t *testing.T, args []string) serveFlags {
	t.Helper()
	var f serveFlags
	fs := newFlagSet("serve")
	commonFlags(fs, &f)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return f
}

// startStage runs `session mint` and starts the service's installation, both in one stage.
func startStage(t *testing.T, m *mintStand, stage []string) (*app, error) {
	t.Helper()
	return startWith(t, m, nil, stage)
}

func startWith(t *testing.T, m *mintStand, clock func() time.Time, stage []string) (*app, error) {
	t.Helper()
	f := stageFlags(t, append(append(slices.Clone(m.args), "--audit-stdout"), stage...))
	f.clock = clock
	if err := f.wrappedRequired(); err != nil {
		t.Fatal(err)
	}
	if err := runMint(context.Background(), f, &bytes.Buffer{}); err != nil {
		return nil, err
	}
	a, err := build(context.Background(), f, true)
	if err != nil {
		return nil, err
	}
	if err := a.requireGenerations(context.Background()); err != nil {
		a.close()
		return nil, err
	}
	return a, nil
}

// signingKids signs with both purposes of the one site and gives the kids that signed.
func signingKids(t *testing.T, a *app) (client, identity string) {
	t.Helper()
	ctx := context.Background()
	var kids []string
	for _, sg := range []signin.Signer{a.sites[0].signer, a.sites[0].ident} {
		if _, err := sg.Sign(ctx, map[string]any{"sub": "x"}); err != nil {
			t.Fatalf("sign %s: %v", sg.Purpose, err)
		}
		jwk, err := sg.JWK(ctx)
		if err != nil {
			t.Fatal(err)
		}
		kids = append(kids, jwk.KeyID)
	}
	return kids[0], kids[1]
}

// published are the kids of the key set of a ring purpose.
func published(t *testing.T, sg signin.Signer) []string {
	t.Helper()
	res, err := sg.Tokens.KeySet(context.Background(), connect.NewRequest(&tokenv1.KeySetRequest{Purposes: []string{sg.Purpose}}))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range res.Msg.GetKeys() {
		out = append(out, k.GetKid())
	}
	return out
}

// dataSealer is a block of the site's data keys as a process of the given wraps has it, over the running installation's drivers.
func dataSealer(t *testing.T, a *app, wraps seal.WrapForm) *sealer.Block {
	t.Helper()
	b, err := sealer.Open(context.Background(), sealer.Options{Keys: a.routed, Items: a.store.Items, Installation: "session/vendor", Site: "docs", Wraps: wraps})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	return b
}

// sealAt seals a value as such a process does.
func sealAt(t *testing.T, a *app, wraps seal.WrapForm) []byte {
	t.Helper()
	v, err := dataSealer(t, a, wraps).Seal(context.Background(), core.PurposeSessionRecord, []byte("docs/s/rec"), []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func opensAt(t *testing.T, a *app, wraps seal.WrapForm, v []byte) bool {
	t.Helper()
	got, err := dataSealer(t, a, wraps).Open(context.Background(), core.PurposeSessionRecord, []byte("docs/s/rec"), v)
	return err == nil && string(got) == "v"
}

// An installation moves through the three stages in order: the signing keys stay, a revocation made on the way holds, what was
// sealed in the first stage no longer opens once the wraps are proven, and going back to the first stage still opens what the later
// ones sealed. The client assertion is on a wrapped ring or on an anchor key.
func TestAnInstallationMovesThroughTheStages(t *testing.T) {
	for name, extra := range map[string][]string{"wrapped": nil, "anchor": {"--anchor-client-assertion", "docs"}} {
		t.Run(name, func(t *testing.T) {
			issuer := discovery(t)
			m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")}, extra...)

			a, err := startStage(t, m, stageFirstForm)
			if err != nil {
				t.Fatal(err)
			}
			_, revoked := signingKids(t, a)
			var out bytes.Buffer
			if err := ringRevoke(context.Background(), a.sites[0].ident.Tokens, signin.PurposeIdentityHeader, revoked, &out); err != nil {
				t.Fatal(err)
			}
			a.close()
			a, err = startStage(t, m, stageFirstForm)
			if err != nil {
				t.Fatal(err)
			}
			client, identity := signingKids(t, a)
			first := sealAt(t, a, seal.WrapsFirstForm)
			a.close()

			var last []byte
			for _, stage := range [][]string{stageWraps, stageDefault} {
				a, err = startStage(t, m, stage)
				if err != nil {
					t.Fatalf("%v: %v", stage, err)
				}
				if c, i := signingKids(t, a); c != client || i != identity {
					t.Fatalf("%v: other keys sign: %s %s, before %s %s", stage, c, i, client, identity)
				}
				if slices.Contains(published(t, a.sites[0].ident), revoked) {
					t.Fatalf("%v: a revoked kid is published", stage)
				}
				if opensAt(t, a, seal.WrapsProven, first) {
					t.Fatalf("%v: a value of the first stage opened under proven wraps", stage)
				}
				last = sealAt(t, a, seal.WrapsProven)
				a.close()
			}

			// Back to the first stage: it still opens what was sealed under proven wraps.
			a, err = startStage(t, m, stageFirstForm)
			if err != nil {
				t.Fatal(err)
			}
			if !opensAt(t, a, seal.WrapsFirstForm, last) || !opensAt(t, a, seal.WrapsFirstForm, first) {
				t.Fatal("the first stage does not open what was sealed before")
			}
			again := sealAt(t, a, seal.WrapsFirstForm)
			a.close()

			// And forward again: the keys of the later stages are still there, and what was just sealed does not open with them.
			for _, stage := range [][]string{stageWraps, stageDefault} {
				a, err = startStage(t, m, stage)
				if err != nil {
					t.Fatalf("again %v: %v", stage, err)
				}
				if c, i := signingKids(t, a); c != client || i != identity {
					t.Fatalf("again %v: other keys sign", stage)
				}
				if slices.Contains(published(t, a.sites[0].ident), revoked) {
					t.Fatalf("again %v: a revoked kid is published", stage)
				}
				if !opensAt(t, a, seal.WrapsProven, last) || opensAt(t, a, seal.WrapsProven, again) {
					t.Fatalf("again %v: the wrong values open", stage)
				}
				a.close()
			}
		})
	}
}

// With the client assertion on an anchor key the middle stage is not skipped: the site does not start on the defaults straight
// after the first stage, and does after the middle one.
func TestTheAnchorRingNeedsTheMiddleStage(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")}, "--anchor-client-assertion", "docs")
	a, err := startStage(t, m, stageFirstForm)
	if err != nil {
		t.Fatal(err)
	}
	a.close()
	if a, err := startStage(t, m, stageDefault); err == nil {
		a.close()
		t.Fatal("started on the defaults straight after the first stage")
	}
	for _, stage := range [][]string{stageWraps, stageDefault} {
		a, err := startStage(t, m, stage)
		if err != nil {
			t.Fatalf("%v: %v", stage, err)
		}
		a.close()
	}
}

// A new installation starts on the defaults and stays on them across restarts, its client assertion on either kind of ring.
func TestANewInstallationStartsOnTheDefaults(t *testing.T) {
	for name, extra := range map[string][]string{"wrapped": nil, "anchor": {"--anchor-client-assertion", "docs"}} {
		t.Run(name, func(t *testing.T) {
			issuer := discovery(t)
			m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")}, extra...)
			var client, identity string
			for range 2 {
				a, err := startStage(t, m, stageDefault)
				if err != nil {
					t.Fatal(err)
				}
				c, i := signingKids(t, a)
				if client != "" && (c != client || i != identity) {
					t.Fatal("a restart signs with other keys")
				}
				client, identity = c, i
				v := sealAt(t, a, seal.WrapsProven)
				if !opensAt(t, a, seal.WrapsProven, v) {
					t.Fatal("does not open")
				}
				a.close()
			}
		})
	}
}

// A store with data keys of the first form alone, as an earlier release or the first stage leaves it, is not opened on the
// defaults: with several sites one such site fails the whole start, and the error says what to run. The second stage lets a site
// without traffic go on to the defaults. `session mint` has no such refusal.
func TestTheDefaultsDoNotStartOverFirstFormData(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{
		"docs": siteFile("docs", "docs.example.test", issuer, ""),
		"wiki": siteFile("wiki", "wiki.example.test", issuer, ""),
	})
	a, err := startStage(t, m, stageFirstForm)
	if err != nil {
		t.Fatal(err)
	}
	sealAt(t, a, seal.WrapsFirstForm) // in docs; nothing in wiki
	a.close()
	refused := func() {
		t.Helper()
		a, err := startStage(t, m, stageDefault)
		if err == nil {
			a.close()
			t.Fatal("started on the defaults")
		}
		if !errors.Is(err, errEarlierData) || !strings.Contains(err.Error(), `site "docs"`) || !strings.Contains(err.Error(), "--wraps first-form") {
			t.Fatalf("the error does not say what to run: %v", err)
		}
		var out bytes.Buffer
		if err := ring(append([]string{"show", "--audit-stdout"}, m.args...), &out); !errors.Is(err, errEarlierData) {
			t.Fatalf("session ring: %v", err)
		}
	}
	refused()
	// The first stage once more leaves it refused: what it writes is not what the refusal looks for.
	a, err = startStage(t, m, stageFirstForm)
	if err != nil {
		t.Fatal(err)
	}
	a.close()
	refused()
	for _, stage := range [][]string{stageWraps, stageDefault} {
		a, err := startStage(t, m, stage)
		if err != nil {
			t.Fatalf("%v: %v", stage, err)
		}
		a.close()
	}
}

// logs captures the log until the test ends.
func logs(t *testing.T) *lockedBuffer {
	t.Helper()
	b := &lockedBuffer{}
	logTo(t, slog.NewJSONHandler(b, nil))
	return b
}

func metricsOf(t *testing.T, a *app) string {
	t.Helper()
	var b bytes.Buffer
	if err := a.table.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A start that is not on the defaults warns, and /metrics says that the move is not finished.
func TestAnUnfinishedMoveIsSeen(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	out := logs(t)
	for i, stage := range [][]string{stageFirstForm, stageWraps, stageDefault} {
		before := strings.Count(out.String(), "the move is not finished")
		a, err := startStage(t, m, stage)
		if err != nil {
			t.Fatalf("%v: %v", stage, err)
		}
		unfinished := i < 2
		if warned := strings.Count(out.String(), "the move is not finished") > before; warned != unfinished {
			t.Errorf("%v: warned %v", stage, warned)
		}
		want := "session_move_unfinished 0\n"
		if unfinished {
			want = "session_move_unfinished 1\n"
		}
		if got := metricsOf(t, a); !strings.Contains(got, want) {
			t.Errorf("%v: no %q in\n%s", stage, want, got)
		}
		a.close()
	}
}

// startAt is startStage at noon of today (UTC), or some time before it: a day of the rings never begins in the middle of a test.
func startAt(t *testing.T, m *mintStand, ago time.Duration, stage []string) *app {
	t.Helper()
	noon := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	a, err := startWith(t, m, func() time.Time { return noon.Add(-ago) }, stage)
	if err != nil {
		t.Fatalf("%s ago, %v: %v", ago, stage, err)
	}
	return a
}

// asAnEarlierRelease rewrites a site's wrapped rings without the field that an earlier release does not have.
func asAnEarlierRelease(t *testing.T, a *app, site string) {
	t.Helper()
	ctx := context.Background()
	res, err := a.store.Items.Query(ctx, connect.NewRequest(&storev1.QueryRequest{Prefix: []byte(sealer.WrappedRingPrefix(site)), PageSize: 100}))
	if err != nil || len(res.Msg.GetItems()) == 0 {
		t.Fatalf("no ring: %v", err)
	}
	var put []*storev1.Put
	for _, it := range res.Msg.GetItems() {
		var st tokenv1.RingState
		if err := proto.Unmarshal(it.GetValue(), &st); err != nil {
			t.Fatal(err)
		}
		for _, k := range st.GetKeys() {
			k.Proof = nil
		}
		v, err := proto.Marshal(&st)
		if err != nil {
			t.Fatal(err)
		}
		put = append(put, &storev1.Put{Key: it.GetKey(), Value: v})
	}
	if _, err := a.store.Items.Transact(ctx, connect.NewRequest(&storev1.TransactRequest{Puts: put})); err != nil {
		t.Fatal(err)
	}
}

// The dropped entries of past days are skipped after the move, each counted and logged once, and they are among those that
// `session ring show` lists as dropped in the second stage (docs/key-rotation.md).
func TestTheDroppedEntriesOfPastDaysAreSkippedAfterTheMove(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	// Three days of use, then the items as an earlier release leaves them: its entries have no proof field.
	for _, ago := range []time.Duration{48 * time.Hour, 24 * time.Hour, 20 * time.Minute} {
		a := startAt(t, m, ago, stageFirstForm)
		signingKids(t, a)
		if ago == 20*time.Minute {
			asAnEarlierRelease(t, a, "docs")
		}
		a.close()
	}
	startAt(t, m, 0, stageFirstForm).close()

	a := startAt(t, m, 0, stageWraps)
	dropped := map[string]bool{}
	for _, tokens := range a.sites[0].tokens {
		var show bytes.Buffer
		if err := ringShow(context.Background(), tokens, &show); err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(show.String(), "\n") {
			if f := strings.Fields(line); len(f) > 3 && f[3] == "dropped" {
				dropped[f[len(f)-1]] = true
			}
		}
	}
	a.close()
	if len(dropped) == 0 {
		t.Fatal("no dropped entry")
	}

	out := logs(t)
	a = startAt(t, m, 0, stageDefault)
	defer a.close()
	signingKids(t, a)
	skipped := map[string]bool{}
	for _, line := range strings.Split(out.String(), "\n") {
		var l struct {
			Msg, Kid, State string
		}
		if line == "" || json.Unmarshal([]byte(line), &l) != nil || l.Msg != "item skipped" {
			continue
		}
		if !dropped[l.Kid] {
			t.Errorf("skipped %s, which was not dropped", l.Kid)
		}
		if l.State != "dropped" {
			t.Errorf("the log says the state %q of %s", l.State, l.Kid)
		}
		skipped[l.Kid] = true
	}
	if len(skipped) == 0 {
		t.Fatalf("nothing skipped:\n%s", out.String())
	}
	want := fmt.Sprintf("session_items_skipped_total{site=\"docs\",kind=\"ring-entry\"} %d\n", len(skipped))
	if got := metricsOf(t, a); !strings.Contains(got, want) {
		t.Errorf("no %q in\n%s", want, got)
	}
}

// The seal block's warning about a generation is logged with its reason, and is no skipped item; a fact that is neither is not logged.
func TestAGenerationWarningIsLogged(t *testing.T) {
	out := logs(t)
	observe := sealFacts("docs", nil, nil)
	observe(context.Background(), seal.Event{Action: seal.EventMake, Purpose: core.PurposeLookupKey, Scope: "docs", Generation: 1})
	if out.String() != "" {
		t.Fatalf("logged: %s", out.String())
	}
	observe(context.Background(), seal.Event{Action: seal.EventWarning, Purpose: core.PurposeLookupKey, Scope: "docs", Generation: 2,
		Reason: seal.WarningNotWrapped})
	var l struct {
		Level, Msg, Event, Site, Purpose, Scope, Reason string
		Generation                                      uint32
	}
	if err := json.Unmarshal([]byte(out.String()), &l); err != nil {
		t.Fatalf("%v in %q", err, out.String())
	}
	if l.Level != "WARN" || l.Msg == "item skipped" || l.Event != seal.EventWarning || l.Site != "docs" ||
		l.Purpose != core.PurposeLookupKey || l.Scope != "docs" || l.Generation != 2 || l.Reason != seal.WarningNotWrapped {
		t.Errorf("logged %+v", l)
	}
}

// A first start of serve more than a day after the first mint, with the minter running meanwhile, says what to run, and one
// `session ring show` in the second stage is the way out.
func TestALateFirstStart(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	for _, ago := range []time.Duration{48 * time.Hour, 0} {
		f := stageFlags(t, append(slices.Clone(m.args), "--audit-stdout"))
		f.clock = func() time.Time { return time.Now().Add(-ago) }
		if err := runMint(context.Background(), f, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := build(context.Background(), stageFlags(t, append(slices.Clone(m.args), "--audit-stdout")), true)
	if err == nil {
		b.close()
		t.Fatal("started")
	}
	for _, want := range []string{"session ring show", "--wraps proven --entries unproven", "docs/key-rotation.md"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in: %v", want, err)
		}
	}
	args := append(append([]string{"show", "--audit-stdout"}, m.args...), stageWraps...)
	if err := ring(args, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	a, err := startStage(t, m, stageDefault)
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	signingKids(t, a)
}

func TestTheStageFlags(t *testing.T) {
	f := stageFlags(t, nil)
	if f.wrapForm() != seal.WrapsProven || f.ringEntries() != "proven" || f.stageChoice() != nil {
		t.Fatalf("the defaults are %q %q", f.wraps, f.entries)
	}
	f = stageFlags(t, append(slices.Clone(stageFirstForm), "--revoked-kid", "one", "--revoked-kid", "two"))
	if f.wrapForm() != seal.WrapsFirstForm || f.ringEntries() != "unproven" || f.stageChoice() != nil || !slices.Equal(f.revokedKids, []string{"one", "two"}) {
		t.Fatalf("%q %q %v", f.wraps, f.entries, f.revokedKids)
	}
	for _, bad := range [][]string{{"--wraps", "first-form"}, {"--wraps", "other"}, {"--entries", "other"}} {
		if err := stageFlags(t, bad).stageChoice(); err == nil {
			t.Errorf("%v: accepted", bad)
		}
	}
}

// A kid of --revoked-kid is not published and does not sign.
func TestARevokedKidOfTheFlagsIsNotUsed(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	a, err := startStage(t, m, stageDefault)
	if err != nil {
		t.Fatal(err)
	}
	client, identity := signingKids(t, a)
	a.close()
	f := stageFlags(t, append(slices.Clone(m.args), "--audit-stdout", "--revoked-kid", identity, "--revoked-kid", client))
	b, err := build(context.Background(), f, true)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	for kid, sg := range map[string]signin.Signer{client: b.sites[0].signer, identity: b.sites[0].ident} {
		if slices.Contains(published(t, sg), kid) {
			t.Fatalf("%s: a revoked kid is published", sg.Purpose)
		}
		token, err := sg.Sign(context.Background(), map[string]any{"sub": "x"})
		if err != nil {
			continue // no other key is there to sign
		}
		head, _, _ := strings.Cut(token, ".")
		raw, err := base64.RawURLEncoding.DecodeString(head)
		if err != nil {
			t.Fatal(err)
		}
		var h struct{ Kid string }
		if err := json.Unmarshal(raw, &h); err != nil || h.Kid == "" {
			t.Fatalf("header %s: %v", raw, err)
		}
		if h.Kid == kid {
			t.Fatalf("%s: a revoked kid signs", sg.Purpose)
		}
	}
}
