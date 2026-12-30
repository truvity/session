package core_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// series are the samples of a core as "name{label=value,...}" to their value.
func series(m *core.Metrics) map[string]int64 {
	out := map[string]int64{}
	m.Samples("docs", func(s core.Sample) {
		var labels []string
		for _, l := range s.Labels {
			labels = append(labels, l.Name+"="+l.Value)
		}
		out[s.Name+"{"+strings.Join(labels, ",")+"}"] = s.Value
	})
	return out
}

// The outcome of an exchange, and the code of a refusal from a closed list: an issuer's own word is counted as other.
func TestExchangesAreCountedByOutcomeAndCode(t *testing.T) {
	for name, tc := range map[string]struct {
		iss     *fakeIssuer
		outcome string
		code    string
	}{
		"ok":             {&fakeIssuer{}, core.OutcomeOK, ""},
		"no right":       {&fakeIssuer{refuse: "access_denied"}, core.OutcomeRefused, "access_denied"},
		"client":         {&fakeIssuer{refuse: "invalid_client"}, core.OutcomeRefused, "invalid_client"},
		"a word unknown": {&fakeIssuer{refuse: "alice may not"}, core.OutcomeRefused, "other"},
		"away":           {&fakeIssuer{down: true}, core.OutcomeError, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, "storetest", withExchange(tc.iss, &fakeSigner{}))
			id := e.signInWith(t, e.clock.Now().Add(time.Hour), "")
			before := series(e.core.Metrics())
			for _, o := range []string{"ok", "refused", "error"} {
				if n, ok := before["session_exchanges_total{site=docs,outcome="+o+"}"]; !ok || n != 0 {
					t.Errorf("before the first exchange the series %s is %d, %v; want 0 and there", o, n, ok)
				}
			}
			e.core.Check(context.Background(), req("GET", "/api/billing/x", "Cookie", e.cookie(id)))
			got := series(e.core.Metrics())
			if n := got["session_exchanges_total{site=docs,outcome="+tc.outcome+"}"]; n != 1 {
				t.Errorf("%d exchanges %s, want 1", n, tc.outcome)
			}
			if tc.code != "" && got["session_exchange_refused_total{site=docs,code="+tc.code+"}"] != 1 {
				t.Errorf("the refusal is not counted as %s", tc.code)
			}
			if len(got) != len(before)+1 { // the one is session_checks_total, whose series are made as they come
				t.Errorf("%d series before and %d after", len(before), len(got))
			}
		})
	}
}

// A refresh token that ended is not a fault; a client that the issuer refuses is.
func TestRefreshesAreCountedByOutcome(t *testing.T) {
	for name, tc := range map[string]struct {
		iss  *fakeIssuer
		want string
	}{
		"ok":             {&fakeIssuer{}, core.OutcomeOK},
		"the end":        {&fakeIssuer{refuseRef: "invalid_grant"}, core.OutcomeEnded},
		"another reason": {&fakeIssuer{refuseRef: "invalid_client"}, core.OutcomeRefused},
		"away":           {&fakeIssuer{down: true}, core.OutcomeError},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, "storetest", everyRoute(tc.iss))
			id := e.signInWith(t, e.clock.Now().Add(-time.Minute), "refresh-token")
			e.core.Check(context.Background(), req("GET", "/app", "Cookie", e.cookie(id)))
			got := series(e.core.Metrics())
			for _, o := range []string{"ok", "ended", "refused", "error"} {
				want := int64(0)
				if o == tc.want {
					want = 1
				}
				if n, ok := got["session_refreshes_total{site=docs,outcome="+o+"}"]; !ok || n != want {
					t.Errorf("%s: %d, want %d", o, n, want)
				}
			}
		})
	}
}

// Every check is in one bucket and in each above it, and the series of an outcome that did not happen are there with 0.
func TestCheckDurationsAreCumulative(t *testing.T) {
	e := newEnv(t, "storetest")
	for range 3 {
		e.core.Check(context.Background(), req("GET", "/assets/x"))
	}
	e.core.Check(context.Background(), req("POST", "/api/x"))
	got := series(e.core.Metrics())
	last := map[string]int64{}
	n := 0
	for _, le := range []string{"0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "1", "5", "+Inf"} {
		for _, o := range []string{"allow", "deny", "unavailable"} {
			v, ok := got["session_check_duration_buckets_total{site=docs,outcome="+o+",le="+le+"}"]
			if !ok || v < last[o] {
				t.Errorf("%s le=%s: %d after %d, there: %v", o, le, v, last[o], ok)
			}
			last[o] = v
			n++
		}
	}
	if last["allow"] != 3 || last["deny"] != 1 || last["unavailable"] != 0 {
		t.Errorf("the counts are %v", last)
	}
	all := 0
	for name := range got {
		if strings.HasPrefix(name, "session_check_duration") {
			all++
		}
	}
	if all != n {
		t.Errorf("%d series of the duration, want %d and no sum", all, n)
	}
}

// What a span is told is a constant name and two words of the program.
func TestSpansHoldNoValueOfARequest(t *testing.T) {
	iss := &fakeIssuer{refuse: "alice may not"}
	var spans []string
	trace := func(ctx context.Context, name string) (context.Context, func(string, string)) {
		return ctx, func(outcome, reason string) { spans = append(spans, fmt.Sprintf("%s %s %s", name, outcome, reason)) }
	}
	e := newEnv(t, "storetest", withExchange(iss, &fakeSigner{}), func(o *core.Options) { o.Trace = trace })
	id := e.signInWith(t, e.clock.Now().Add(-time.Minute), "refresh-token")
	e.core.Check(context.Background(), req("GET", "/api/billing/alice?q=alice", "Cookie", e.cookie(id)))
	e.core.Check(context.Background(), req("GET", "/app/alice", "Cookie", e.cookie(id)))
	want := []string{"session.refresh ok ", "session.exchange refused ", "session.check deny exchange_refused", "session.check allow "}
	if !slices.Equal(spans, want) {
		t.Fatalf("spans %q, want %q", spans, want)
	}
}

// The samples are the numbers of the page: the same series with the same values.
func TestTheSamplesAreThePage(t *testing.T) {
	e := newEnv(t, "storetest")
	e.core.Check(context.Background(), req("GET", "/assets/x"))
	e.core.Check(context.Background(), req("GET", "/api/x"))
	e.core.Metrics().CountRevocationFailed()
	var page strings.Builder
	if err := e.core.Metrics().WritePrometheus(&page, "docs"); err != nil {
		t.Fatal(err)
	}
	got := series(e.core.Metrics())
	n := 0
	for line := range strings.Lines(page.String()) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		n++
		name, value, _ := strings.Cut(strings.TrimSpace(strings.ReplaceAll(line, `"`, "")), " ")
		if v, ok := got[name]; !ok || fmt.Sprint(v) != value {
			t.Errorf("%s is %s on the page and %d in the samples", name, value, v)
		}
	}
	if n < 10 {
		t.Fatalf("the page has %d series:\n%s", n, page.String())
	}
}
