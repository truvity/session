package audit_test

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	transportv1alpha1 "atoom.id/transport/gen/atoom/transport/v1alpha1"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
)

// logLines keeps the log of a test, and tells of each line.
type logLines struct {
	mu    sync.Mutex
	lines []logLine
	came  chan logLine
}

type logLine struct {
	level slog.Level
	msg   string
	attrs map[string]string
}

func (l *logLines) Enabled(context.Context, slog.Level) bool { return true }
func (l *logLines) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *logLines) WithGroup(string) slog.Handler            { return l }
func (l *logLines) Handle(_ context.Context, r slog.Record) error {
	line := logLine{level: r.Level, msg: r.Message, attrs: map[string]string{}}
	r.Attrs(func(a slog.Attr) bool { line.attrs[a.Key] = a.Value.String(); return true })
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
	l.came <- line
	return nil
}

func (l *logLines) all() []logLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]logLine(nil), l.lines...)
}

// wait returns the next line with the message.
func (l *logLines) wait(t *testing.T, msg string) logLine {
	t.Helper()
	end := time.After(20 * time.Second)
	for {
		select {
		case line := <-l.came:
			if line.msg == msg {
				return line
			}
		case <-end:
			t.Fatalf("no line %q in %v", msg, l.all())
		}
	}
}

const (
	lineUp    = "the audit connection to NATS is up"
	lineEnded = "the audit connection to NATS ended, session connects again"
	lineBack  = "the audit connection to NATS is back"
	lineAway  = "the audit connection to NATS is not up, session goes on trying"
	lineLost  = "an audit record is lost"

	lineClosed = "the audit connection to NATS is closed for good: restart this server, nobody can sign in through it"
)

func readLog(t *testing.T) *logLines {
	t.Helper()
	l := &logLines{came: make(chan logLine, 10_000)}
	prev := slog.Default()
	slog.SetDefault(slog.New(l))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return l
}

// natsAuditor is an auditor over audit.NATS at the server, with the token in a file. renew writes another token to it.
func natsAuditor(t *testing.T, f *fakeNATS, token string, o audit.Options) (a *audit.Auditor, away *atomic.Bool, renew func(string)) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "token")
	renew = func(token string) {
		if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	renew(token)
	away = &atomic.Bool{}
	tr, stop, err := audit.NATS(audit.NATSOptions{URL: f.url(), Stream: "audit", Subject: "audit.session", TokenFile: file, Away: away, Scope: "development"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	o.Transport, o.Pseudonyms, o.Release, o.Scope = tr, sealertest.New(t).(*sealer.Sealer), "0.0.0-dev", "development"
	if a, err = audit.New(o); err != nil {
		t.Fatal(err)
	}
	return a, away, renew
}

// beforeTheOldWait is a time limit for a best-effort record that a reconnect after nats.go's own wait of 2 seconds does not meet, with
// room for a loaded machine. That the wait fits in the limit of production is TestTheFirstAttemptsFitInABestEffortRecord.
const beforeTheOldWait = 1900 * time.Millisecond

var backChannelLogout = core.Event{Kind: core.EventBackChannelLogout, Site: "docs", Subject: subject, Issuer: issuer}

// A server ends the connection when the token that opened it expires, which is regular where tokens are renewed. A best-effort record
// right after that arrives, once, and the log has nothing for an operator to look at.
func TestARecordRightAfterTheTokenExpiredArrives(t *testing.T) {
	log := readLog(t)
	f := newFakeNATS(t, "old")
	a, away, renew := natsAuditor(t, f, "old", audit.Options{Timeout: beforeTheOldWait})
	log.wait(t, lineUp)
	if err := a.Emit(t.Context(), backChannelLogout); err != nil {
		t.Fatal(err)
	}
	renew("new")
	f.set(func() { f.token = "new" })
	f.expire()
	if err := a.Emit(t.Context(), backChannelLogout); err != nil {
		t.Fatalf("the record after the end of the connection: %v", err)
	}
	log.wait(t, lineBack)
	if got := f.copies(); len(got) != 2 || a.Lost() != 0 {
		t.Errorf("%d records stored and %d lost, want 2 and 0", len(got), a.Lost())
	}
	if away.Load() {
		t.Error("the connection is up, and session says that it is away")
	}
	ended := false
	for _, l := range log.all() {
		if l.level > slog.LevelInfo {
			t.Errorf("an ordinary renewal wrote %v", l)
		}
		ended = ended || l.msg == lineEnded && l.attrs["reason"] == "expired"
	}
	if !ended {
		t.Errorf("no line says that the connection ended, and why: %v", log.all())
	}
}

// A record that was on its way when the connection ended is sent again: nats.go does not do that.
func TestARecordOnItsWayWhenTheConnectionEndsArrives(t *testing.T) {
	log := readLog(t)
	f := newFakeNATS(t, "t")
	a, _, _ := natsAuditor(t, f, "t", audit.Options{Timeout: beforeTheOldWait})
	log.wait(t, lineUp)
	f.set(func() { f.onPub = f.expire })
	if err := a.Emit(t.Context(), backChannelLogout); err != nil {
		t.Fatal(err)
	}
	if got := f.copies(); len(got) != 1 || a.Lost() != 0 {
		t.Errorf("%v stored and %d lost, want one record and 0", got, a.Lost())
	}
}

// A record that is sent at a cut arrives when NATS is back late in the record's time: it goes as soon as the connection is up. The
// driver by itself tries at 0.05, 0.15, 0.35, 0.75, 1.25, 1.75 and 2.25 seconds, so one that left it to the driver would have no try
// between the return at 1.8 seconds, when session connects again here, and the end at 2.2.
func TestARecordSentAtACutArrivesWhenNATSIsBackLateInItsTime(t *testing.T) {
	const limit, back = 2200 * time.Millisecond, 1800 * time.Millisecond
	for name, event := range map[string]core.Event{
		"best effort": backChannelLogout,
		"sign-in":     {Kind: core.EventSignIn, Site: "docs", Subject: subject, Issuer: issuer},
	} {
		t.Run(name, func(t *testing.T) {
			log := readLog(t)
			f := newFakeNATS(t, "t")
			audit.SetReconnectWait(t, back)
			a, _, _ := natsAuditor(t, f, "t", audit.Options{Timeout: limit, SignInTimeout: limit})
			log.wait(t, lineUp)
			f.expire()
			log.wait(t, lineEnded)
			if err := a.Emit(t.Context(), event); err != nil {
				t.Fatalf("the record: %v", err)
			}
			if got := f.copies(); len(got) != 1 || a.Lost() != 0 {
				t.Errorf("%v stored and %d lost, want one record and 0", got, a.Lost())
			}
		})
	}
}

// Once nats.go has closed the connection for good, no record waits for one: a sign-in is refused at once.
func TestARecordAfterTheConnectionIsClosedForGoodFailsAtOnce(t *testing.T) {
	log := readLog(t)
	f := newFakeNATS(t, "t")
	a, _, _ := natsAuditor(t, f, "t", audit.Options{SignInTimeout: time.Minute})
	log.wait(t, lineUp)
	f.drop("Something That No Library Knows")
	log.wait(t, lineClosed)
	began := time.Now()
	if err := a.Emit(t.Context(), core.Event{Kind: core.EventSignIn, Site: "docs", Subject: subject, Issuer: issuer}); err == nil {
		t.Fatal("a sign-in's record is said to have arrived")
	}
	if took := time.Since(began); took > 30*time.Second {
		t.Errorf("the sign-in was held for %v", took)
	}
}

// A record whose emit failed because there was no connection does not arrive after the reconnect: a sign-in that was refused leaves
// no record of a success.
func TestARecordThatFailedInACutDoesNotArriveLater(t *testing.T) {
	log := readLog(t)
	f := newFakeNATS(t, "t")
	a, _, _ := natsAuditor(t, f, "t", audit.Options{SignInTimeout: 300 * time.Millisecond})
	log.wait(t, lineUp)
	f.set(func() { f.token = "" })
	f.expire()
	log.wait(t, lineEnded)
	if err := a.Emit(t.Context(), core.Event{Kind: core.EventSignIn, Site: "docs", Subject: subject, Issuer: issuer}); err == nil {
		t.Fatal("a sign-in's record is said to have arrived while there is no connection")
	}
	f.set(func() { f.token = "t" })
	log.wait(t, lineBack)
	if err := a.Emit(t.Context(), backChannelLogout); err != nil {
		t.Fatal(err)
	}
	if got := f.copies(); len(got) != 1 {
		t.Errorf("%v stored, want the record after the cut only", got)
	}
}

// A server that refuses the credentials several times, while its authoriser is away for example, does not end session's connection for
// good: neither when the connection was up before, nor at the start.
func TestRefusedCredentialsAreTriedAgainUntilTheyAreGood(t *testing.T) {
	for name, start := range map[string]string{"after it was up": "t", "at the start": ""} {
		t.Run(name, func(t *testing.T) {
			log := readLog(t)
			f := newFakeNATS(t, start)
			a, away, _ := natsAuditor(t, f, "t", audit.Options{})
			if start != "" {
				f.connected(true)
				log.wait(t, lineUp)
				f.set(func() { f.token = "" })
				f.expire()
			}
			for range 3 { // the NATS library by itself gives up after the second
				f.connected(false)
			}
			line := log.wait(t, lineAway)
			if line.level != slog.LevelWarn || line.attrs["reason"] != "refused" {
				t.Errorf("the line of the refusals: %v", line)
			}
			if !away.Load() {
				t.Error("session does not say that the connection is away")
			}
			f.set(func() { f.token = "t" })
			// A sign-in waits for its record, longer than the wait between two attempts.
			if err := a.Emit(t.Context(), core.Event{Kind: core.EventSignIn, Site: "docs", Subject: subject, Issuer: issuer}); err != nil {
				t.Fatalf("a sign-in after the server takes the token again: %v", err)
			}
			if start != "" {
				log.wait(t, lineBack)
			} else {
				log.wait(t, lineUp)
			}
			if away.Load() {
				t.Error("the connection is up, and session says that it is away")
			}
			for _, l := range log.all() {
				for k, v := range l.attrs {
					if strings.Contains(v, "127.0.0.1") || k == "err" {
						t.Errorf("a line has an address or the text of an error: %v", l)
					}
				}
			}
		})
	}
}

// The transport holds a best-effort record, and with it the answer to a check, no longer than its time limit: when the server does not
// answer, and when there is no connection.
func TestASlowNATSHoldsABestEffortRecordNoLongerThanItsTime(t *testing.T) {
	if audit.DefaultTimeout != time.Second {
		t.Fatalf("a best-effort record is bounded by %v, and decision 0023 says a second", audit.DefaultTimeout)
	}
	log := readLog(t)
	f := newFakeNATS(t, "t")
	const limit = 100 * time.Millisecond
	a, _, _ := natsAuditor(t, f, "t", audit.Options{Timeout: limit})
	log.wait(t, lineUp)
	f.set(func() { f.silent = true })
	for i, when := range []string{"no answer", "no connection"} {
		if i == 1 {
			f.set(func() { f.token = "" })
			f.expire()
			log.wait(t, lineEnded)
		}
		began := time.Now()
		if err := a.Emit(t.Context(), core.Event{Kind: core.EventDenied, Site: "docs", Route: "app", Reason: "policy"}); err == nil {
			t.Errorf("%s: the record is said to have arrived", when)
		}
		// A millisecond less is right too: the time left goes to the driver in whole milliseconds, rounded down.
		if took := time.Since(began); took < limit-time.Millisecond || took > time.Second {
			t.Errorf("%s: the check was held for %v", when, took)
		}
	}
	if a.Lost() != 2 {
		t.Errorf("%d lost, want 2", a.Lost())
	}
}

// deadlines is a transport that notes the time it is given, and fails.
type deadlines struct {
	transportv1alpha1connect.TransportServiceClient
	left time.Duration
	err  error
}

func (d *deadlines) Emit(ctx context.Context, _ *connect.Request[transportv1alpha1.EmitRequest]) (*connect.Response[transportv1alpha1.EmitResponse], error) {
	end, _ := ctx.Deadline()
	d.left = time.Until(end)
	return nil, d.err
}

// Each lost record is counted once. The log has one line for a kind of event in a minute, with the number of them, and neither the
// person nor the text of the error.
func TestALostRecordHasItsLine(t *testing.T) {
	log := readLog(t)
	now := clock()
	tr := &deadlines{err: connect.NewError(connect.CodeUnavailable, context.DeadlineExceeded)}
	a, err := audit.New(audit.Options{Transport: tr, Pseudonyms: sealertest.New(t).(*sealer.Sealer), Release: "0.0.0-dev", Scope: "development",
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	lose := func(e core.Event) {
		t.Helper()
		if err := a.Emit(t.Context(), e); err == nil {
			t.Fatal("no error")
		}
	}
	for range 3 {
		lose(backChannelLogout)
	}
	if tr.left <= 0 || tr.left > time.Second {
		t.Errorf("the transport had %v for a best-effort record, want at most a second", tr.left)
	}
	lose(core.Event{Kind: core.EventLogout, Site: "docs", Subject: subject, Issuer: issuer})
	now = now.Add(time.Minute)
	lose(backChannelLogout)
	lose(core.Event{Kind: core.EventSignIn, Site: "docs", Subject: subject, Issuer: issuer}) // refused, not lost
	if a.Lost() != 5 {
		t.Errorf("%d lost, want 5", a.Lost())
	}
	var got []string
	for _, l := range log.all() {
		if l.msg != lineLost {
			continue
		}
		if l.level != slog.LevelError || l.attrs["site"] != "docs" || l.attrs["code"] != "unavailable" || l.attrs["step"] != "transport" || len(l.attrs) != 5 {
			t.Errorf("the line %v", l)
		}
		got = append(got, l.attrs["event"]+" "+l.attrs["records"])
	}
	if want := "back-channel-logout 1,logout 1,back-channel-logout 3"; strings.Join(got, ",") != want {
		t.Errorf("the lines %v, want %s", got, want)
	}
}

// A record that is lost because its pseudonym could not be made says so: the transport is not to blame.
func TestALostRecordSaysThatThePseudonymFailed(t *testing.T) {
	log := readLog(t)
	a := newAuditor(t, &syncBuffer{}, failingPseudonyms{})
	if err := a.Emit(t.Context(), backChannelLogout); err == nil {
		t.Fatal("no error")
	}
	if l := log.wait(t, lineLost); l.attrs["step"] != "pseudonym" || l.attrs["code"] != "unknown" {
		t.Errorf("the line %v", l)
	}
}
