package core

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// What the core gives to the telemetry of the process (decision 0071). The core links no telemetry library: it counts in atomics, which
// a reader collects when it wants to, and it names a span through a function that takes two words and nothing else, so that no value of
// a request can get into either.

// Trace begins a span named by one of the Span constants. The function it returns ends the span with the outcome and the reason, both
// words of the program: never a value of a request, a name of a person or the text of an error. Nil is no tracing.
type Trace func(ctx context.Context, name string) (context.Context, func(outcome, reason string))

// The names of session's own spans.
const (
	SpanCheck             = "session.check"
	SpanExchange          = "session.exchange"
	SpanRefresh           = "session.refresh"
	SpanLogin             = "session.sign_in.login"
	SpanCallback          = "session.sign_in.callback"
	SpanLogout            = "session.logout"
	SpanBackChannelLogout = "session.back_channel_logout"
)

func noSpan(string, string) {}

// span begins a span of the core, or nothing when the traces are off.
func (c *Core) span(ctx context.Context, name string) (context.Context, func(outcome, reason string)) {
	if c.trace == nil {
		return ctx, noSpan
	}
	return c.trace(ctx, name)
}

// Trace makes the spans of the site's own paths; nil when the traces are off.
func (c *Core) Trace() Trace { return c.trace }

// The outcomes of a sign-in and of a call to an issuer.
const (
	OutcomeOK      = "ok"
	OutcomeRefused = "refused"
	// OutcomeEnded is a refresh that the issuer refused because the refresh token is no longer good: the session ended, as it should.
	OutcomeEnded = "ended"
	// OutcomeError is a call without a usable answer.
	OutcomeError = "error"
	// OutcomeIssuer is a sign-in that the issuer's endpoints did not serve.
	OutcomeIssuer = "issuer"
	// OutcomeUnavailable is a sign-in that session could not serve: the store, the key store or the audit log.
	OutcomeUnavailable = "unavailable"
	// OutcomeGone is a sign-in or an exchange whose caller went away before what it waited for had answered (CallerGone). It is also the
	// reason of such a check.
	OutcomeGone = "gone"
)

// wordOther stands for every word that is not on a list.
const wordOther = "other"

var (
	exchangeOutcomes = []string{OutcomeOK, OutcomeRefused, OutcomeGone, OutcomeError}
	refreshOutcomes  = []string{OutcomeOK, OutcomeEnded, OutcomeRefused, OutcomeError}
	checkOutcomes    = []string{"allow", "deny", "unavailable"}
	// refusalCodes are the error codes of a token endpoint (RFC 6749 section 5.2, RFC 8693 section 2.2.2), and access_denied, which
	// issuers answer there too. An issuer's code that is not here is counted as other: it is a text that the issuer chose.
	refusalCodes = []string{"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope",
		"invalid_target", "access_denied", wordOther}
)

// signInEnds are the ends of a sign-in: the reason word of the log line, and the outcome that it means. Where the browser went away, the
// reason is the step that it waited for, so that an issuer slower than people and proxies wait is seen.
var signInEnds = []struct{ outcome, reason string }{
	{OutcomeOK, ""},
	{OutcomeIssuer, "par"}, {OutcomeIssuer, "token"},
	{OutcomeUnavailable, ReasonStore}, {OutcomeUnavailable, ReasonKeyStore}, {OutcomeUnavailable, ReasonRotate}, {OutcomeUnavailable, "audit"},
	{OutcomeRefused, "issuer"}, {OutcomeRefused, "state"}, {OutcomeRefused, "binding"}, {OutcomeRefused, "iss"}, {OutcomeRefused, "issuer_error"},
	{OutcomeRefused, "code"}, {OutcomeRefused, "id_token"}, {OutcomeRefused, "nonce"}, {OutcomeRefused, "azp"}, {OutcomeRefused, "logged_out"},
	{OutcomeGone, "store"}, {OutcomeGone, "par"}, {OutcomeGone, "token"},
	{OutcomeRefused, wordOther},
}

// checkLadder are the bounds of the buckets of a check's duration, and checkLE their names, the last one for every check.
var (
	checkLadder = []time.Duration{time.Millisecond, 2500 * time.Microsecond, 5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond,
		50 * time.Millisecond, 100 * time.Millisecond, 250 * time.Millisecond, time.Second, 5 * time.Second}
	checkLE = []string{"0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "1", "5", "+Inf"}
)

// flow are the counters that came with decision 0071.
type flow struct {
	// took are the checks by outcome (checkOutcomes) and by the first bucket that holds their duration. There is no sum: a check may
	// hold one signature, and a sum read twice would give its exact time.
	took            [3][11]atomic.Int64
	exchanges       [4]atomic.Int64
	exchangeRefused [9]atomic.Int64
	refreshes       [4]atomic.Int64
	signInsStarted  atomic.Int64
	signIns         [21]atomic.Int64
}

// index is the place of a word in a short list, the last place for one that is not there.
func index(list []string, word string) int {
	for i, w := range list {
		if w == word {
			return i
		}
	}
	return len(list) - 1
}

func (m *Metrics) countDuration(outcome string, d time.Duration) {
	b := 0
	for b < len(checkLadder) && d > checkLadder[b] {
		b++
	}
	m.flow.took[index(checkOutcomes, outcome)][b].Add(1)
}

// CountSignInStarted counts a browser that left for an issuer to sign in.
func (m *Metrics) CountSignInStarted() { m.flow.signInsStarted.Add(1) }

// CountSignIn counts the end of a sign-in: a session was made (the empty reason), or the reason word why none was.
func (m *Metrics) CountSignIn(reason string) { m.countSignIn(reason, false) }

// CountSignInGone counts a sign-in whose browser went away while session waited for a step: store, par or token.
func (m *Metrics) CountSignInGone(step string) { m.countSignIn(step, true) }

func (m *Metrics) countSignIn(reason string, gone bool) {
	for i, e := range signInEnds {
		if e.reason == reason && gone == (e.outcome == OutcomeGone) {
			m.flow.signIns[i].Add(1)
			return
		}
	}
	m.flow.signIns[len(signInEnds)-1].Add(1)
}

// countExchange counts one exchange, of a session or of a bearer, and ends its span. usable says whether an answer without an error is
// one that can be used.
func (c *Core) countExchange(ctx context.Context, err error, usable bool, end func(outcome, reason string)) {
	outcome := OutcomeOK
	var refused *RefusedError
	switch {
	case errors.As(err, &refused):
		outcome = OutcomeRefused
		c.metrics.flow.exchangeRefused[index(refusalCodes, refused.Code)].Add(1)
	case CallerGone(ctx, err):
		outcome = OutcomeGone
	case err != nil || !usable:
		outcome = OutcomeError
	}
	c.metrics.flow.exchanges[index(exchangeOutcomes, outcome)].Add(1)
	end(outcome, "")
}

// countRefresh counts one refresh and ends its span.
func (c *Core) countRefresh(err error, usable bool, end func(outcome, reason string)) {
	outcome := OutcomeOK
	var refused *RefusedError
	switch {
	case errors.As(err, &refused) && refused.Code == "invalid_grant":
		outcome = OutcomeEnded
	case errors.As(err, &refused):
		outcome = OutcomeRefused
	case err != nil || !usable:
		outcome = OutcomeError
	}
	c.metrics.flow.refreshes[index(refreshOutcomes, outcome)].Add(1)
	end(outcome, "")
}

// A Sample is one series and its value, for a reader of the process.
type Sample struct {
	Name   string
	Labels []Label
	Value  int64
}

// Label is one label of a series.
type Label struct{ Name, Value string }

// Samples gives each series of WriteSites and those of decision 0071 to yield, for one site. A series whose labels are of a closed list
// is there from the start, at 0, so that the first event is seen as an increase.
func (m *Metrics) Samples(site string, yield func(Sample)) {
	give := func(name string, value int64, labels ...Label) {
		yield(Sample{Name: name, Labels: append([]Label{{"site", site}}, labels...), Value: value})
	}
	m.mu.Lock()
	checks := make(map[string]int64, len(m.checks))
	for l, n := range m.checks {
		checks[l] = n.Load()
	}
	m.mu.Unlock()
	names := make([]string, 0, len(checks))
	for l := range checks {
		names = append(names, l)
	}
	sort.Strings(names)
	for _, l := range names {
		outcome, reason, _ := strings.Cut(l, "/")
		give("session_checks_total", checks[l], Label{"outcome", outcome}, Label{"reason", reason})
	}
	give("session_login_required_total", m.loginNoCookie.Load(), Label{"cause", "no_cookie"})
	give("session_login_required_total", m.loginNoSession.Load(), Label{"cause", "no_session"})
	give("session_audit_dropped_total", m.auditDropped.Load())
	give("session_idle_refresh_failed_total", m.touchFailed.Load())
	give("session_exchange_cache_write_failed_total", m.cacheWriteFailed.Load())
	give("session_logout_revocation_failed_total", m.revocationFailed.Load())
	give("session_logout_skipped_late_total", m.logoutSkippedLate.Load())
	give("session_logout_iat_ahead_total", m.logoutIatAhead.Load())
	give("session_logout_unfinished_total", m.logoutUnfinished.Load())

	for o, outcome := range checkOutcomes {
		var sum int64
		for b, le := range checkLE {
			sum += m.flow.took[o][b].Load()
			give("session_check_duration_buckets_total", sum, Label{"outcome", outcome}, Label{"le", le})
		}
	}
	give("session_signins_started_total", m.flow.signInsStarted.Load())
	for i, e := range signInEnds {
		give("session_signins_total", m.flow.signIns[i].Load(), Label{"outcome", e.outcome}, Label{"reason", e.reason})
	}
	for o, outcome := range exchangeOutcomes {
		give("session_exchanges_total", m.flow.exchanges[o].Load(), Label{"outcome", outcome})
	}
	for i, code := range refusalCodes {
		give("session_exchange_refused_total", m.flow.exchangeRefused[i].Load(), Label{"code", code})
	}
	for o, outcome := range refreshOutcomes {
		give("session_refreshes_total", m.flow.refreshes[o].Load(), Label{"outcome", outcome})
	}
}
