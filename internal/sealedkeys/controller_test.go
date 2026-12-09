package sealedkeys_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/truvity/session/internal/sealedkeys"
	"github.com/truvity/session/internal/sealedkeys/recipients"
	"github.com/truvity/session/internal/sealedkeys/recipients/recipientstest"
)

const inst = "example"

// log records the calls of the fakes in order, so a test can say what ran before what.
type log struct {
	mu    sync.Mutex
	calls []string
}

func (l *log) add(s string) { l.mu.Lock(); l.calls = append(l.calls, s); l.mu.Unlock() }
func (l *log) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.calls)
}
func (l *log) count(s string) (n int) {
	for _, c := range l.get() {
		if c == s {
			n++
		}
	}
	return n
}

// fakeRewrap stands for atoom's Rewrap with remove_unlisted (atoom PR #174, unreleased).
type fakeRewrap struct {
	log   *log
	err   error
	lists []recipients.List
}

func (f *fakeRewrap) RewrapRemoveUnlisted(_ context.Context, l *recipients.List) error {
	f.log.add("rewrap")
	if f.err != nil {
		return f.err
	}
	f.lists = append(f.lists, *l)
	return nil
}

// logStore wraps a store and logs Accept.
type logStore struct {
	sealedkeys.VersionStore
	log       *log
	acceptErr error
}

func (s *logStore) Accept(v uint64, d [32]byte) error {
	s.log.add("accept")
	if s.acceptErr != nil {
		return s.acceptErr
	}
	return s.VersionStore.Accept(v, d)
}

type sink struct {
	log    *log
	name   string
	err    error
	events []sealedkeys.Event
}

func (s *sink) record(e sealedkeys.Event) error {
	s.log.add(s.name)
	s.events = append(s.events, e)
	return s.err
}

type auditor struct{ *sink }
type alerter struct{ *sink }

func (a auditor) Audit(_ context.Context, e sealedkeys.Event) error { return a.record(e) }
func (a alerter) Alert(_ context.Context, e sealedkeys.Event) error { return a.record(e) }

type env struct {
	t        *testing.T
	main     *recipientstest.Operator
	backup   *recipientstest.Operator
	verifier *recipients.Verifier
	log      *log
	store    *logStore
	path     string
	rewrap   *fakeRewrap
	audit    *sink
	alert    *sink
	c        *sealedkeys.Controller
	cards    map[string]recipients.Recipient
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, main: recipientstest.NewOperator(t), backup: recipientstest.NewOperator(t), log: &log{}, cards: map[string]recipients.Recipient{}}
	v, err := recipients.NewVerifier(inst, e.main.SPKI(t), e.backup.SPKI(t))
	if err != nil {
		t.Fatal(err)
	}
	e.verifier = v
	e.path = filepath.Join(t.TempDir(), "recipients-version.json")
	e.store = &logStore{VersionStore: sealedkeys.NewFileStore(e.path), log: e.log}
	e.rewrap = &fakeRewrap{log: e.log}
	e.audit = &sink{log: e.log, name: "audit"}
	e.alert = &sink{log: e.log, name: "alert"}
	e.c = e.controller()
	return e
}

// controller makes a new controller over the same store and fakes: a restart of the process.
func (e *env) controller() *sealedkeys.Controller {
	c, err := sealedkeys.New(sealedkeys.Config{Verifier: e.verifier, Store: e.store, Rewrap: e.rewrap, Audit: auditor{e.audit}, Alert: alerter{e.alert}})
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) card(node string) recipients.Recipient {
	if r, ok := e.cards[node]; ok {
		return r
	}
	r := recipientstest.Card(e.t, node)
	e.cards[node] = r
	return r
}

func (e *env) signed(version uint64, nodes ...string) recipients.Signed {
	var rs []recipients.Recipient
	for _, n := range nodes {
		rs = append(rs, e.card(n))
	}
	return recipientstest.Sign(e.t, e.main, recipientstest.List(inst, version, rs...))
}

func (e *env) start(version uint64, nodes ...string) {
	e.t.Helper()
	s := e.signed(version, nodes...)
	if err := e.c.Start(context.Background(), &s); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) version() uint64 {
	v, _, _, err := e.store.Last()
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (e *env) currentVersion() uint64 {
	l, ok := e.c.Current()
	if !ok {
		return 0
	}
	return l.Version
}

func names(rs []sealedkeys.RecipientRef) string {
	var n []string
	for _, r := range rs {
		n = append(n, r.Node)
	}
	return strings.Join(n, ",")
}

// No list ever accepted: start refuses. It never runs unsealed and never falls back to software keys.
func TestStartRefusesWhenNoListWasEverAccepted(t *testing.T) {
	stranger := recipientstest.NewOperator(t)
	cases := []struct {
		name  string
		list  func(e *env) *recipients.Signed
		inner error
	}{
		{"the source has none", func(*env) *recipients.Signed { return nil }, nil},
		{"a list signed by a stranger", func(e *env) *recipients.Signed {
			s := recipientstest.Sign(t, stranger, recipientstest.List(inst, 1, e.card("a")))
			return &s
		}, recipients.ErrBadSignature},
		{"a list of another installation", func(e *env) *recipients.Signed {
			s := recipientstest.Sign(t, e.main, recipientstest.List("other", 1, e.card("a")))
			return &s
		}, recipients.ErrWrongInstallation},
		{"a document that does not parse", func(*env) *recipients.Signed { return &recipients.Signed{Document: []byte("{"), Signature: []byte{1}} }, recipients.ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			err := e.c.Start(context.Background(), c.list(e))
			if !errors.Is(err, sealedkeys.ErrNoAcceptedList) {
				t.Fatalf("got %v", err)
			}
			if c.inner != nil && !errors.Is(err, c.inner) {
				t.Fatalf("got %v, want %v inside", err, c.inner)
			}
			if _, ok := e.c.Current(); ok {
				t.Fatal("a list is in force")
			}
			if e.log.count("rewrap") != 0 || e.log.count("accept") != 0 || e.log.count("audit") != 0 {
				t.Fatalf("something ran: %v", e.log.get())
			}
			if len(e.alert.events) != 1 || e.alert.events[0].Kind != sealedkeys.EventStartRefused {
				t.Fatalf("alerts: %+v", e.alert.events)
			}
			if err := e.c.Update(context.Background(), e.signed(1, "a")); !errors.Is(err, sealedkeys.ErrNotStarted) {
				t.Fatalf("Update before Start: %v", err)
			}
		})
	}
}

// A version was accepted before, the process restarted, and the source gives nothing or a list that does not verify: the node holds no
// list in memory and the store has only a digest, so it does not start.
func TestStartRefusesAfterARestartWithoutAGoodList(t *testing.T) {
	e := newEnv(t)
	e.start(3, "a", "b")
	e.c = e.controller()
	if err := e.c.Start(context.Background(), nil); !errors.Is(err, sealedkeys.ErrNoAcceptedList) {
		t.Fatalf("got %v", err)
	}
	old := e.signed(2, "a")
	if err := e.c.Start(context.Background(), &old); !errors.Is(err, recipients.ErrVersionRollback) || !errors.Is(err, sealedkeys.ErrNoAcceptedList) {
		t.Fatalf("got %v", err)
	}
	if _, ok := e.c.Current(); ok {
		t.Fatal("a list is in force")
	}
}

func TestFirstListIsAppliedPersistedAndSaidTwice(t *testing.T) {
	e := newEnv(t)
	e.start(1, "a", "b")
	if got := e.log.get(); !slices.Equal(got, []string{"rewrap", "accept", "audit", "alert"}) {
		t.Fatalf("order: %v", got)
	}
	if e.version() != 1 || e.currentVersion() != 1 {
		t.Fatalf("version %d, current %d", e.version(), e.currentVersion())
	}
	for _, s := range []*sink{e.audit, e.alert} {
		ev := s.events[0]
		if ev.Kind != sealedkeys.EventListAccepted || ev.NewVersion != 1 || ev.OldVersion != 0 || names(ev.Added) != "a,b" || len(ev.Removed) != 0 || ev.Installation != inst {
			t.Fatalf("%s: %+v", s.name, ev)
		}
	}
}

// Decision 4, step 1 before the version is written: if the re-wrap fails, the version is not advanced and the last good list stays.
func TestRewrapRunsBeforeTheVersionIsPersisted(t *testing.T) {
	e := newEnv(t)
	e.start(1, "a")
	e.log.calls = nil
	e.rewrap.err = errors.New("seal block unreachable")
	err := e.c.Update(context.Background(), e.signed(2, "a", "b"))
	if !errors.Is(err, sealedkeys.ErrRewrap) {
		t.Fatalf("got %v", err)
	}
	if got := e.log.get(); !slices.Equal(got, []string{"rewrap", "alert"}) {
		t.Fatalf("order: %v", got)
	}
	if e.version() != 1 || e.currentVersion() != 1 {
		t.Fatalf("version advanced: store %d, current %d", e.version(), e.currentVersion())
	}
	if last := e.alert.events[len(e.alert.events)-1]; last.Kind != sealedkeys.EventRewrapFailed || last.Reason != "rewrap-failed" {
		t.Fatalf("alert: %+v", last)
	}
	// The same list again, after the seal block is back: the re-wrap runs again and the version moves.
	e.rewrap.err = nil
	e.log.calls = nil
	if err := e.c.Update(context.Background(), e.signed(2, "a", "b")); err != nil {
		t.Fatal(err)
	}
	if got := e.log.get(); !slices.Equal(got, []string{"rewrap", "accept", "audit", "alert"}) {
		t.Fatalf("order: %v", got)
	}
	if e.version() != 2 || e.currentVersion() != 2 {
		t.Fatalf("store %d, current %d", e.version(), e.currentVersion())
	}
}

// A stop between the re-wrap and the write leaves the old version, so the next start redoes the re-wrap.
func TestAStopAfterTheRewrapRedoesItAtTheNextStart(t *testing.T) {
	e := newEnv(t)
	e.start(1, "a")
	e.store.acceptErr = errors.New("disk full")
	err := e.c.Update(context.Background(), e.signed(2, "a", "b"))
	if !errors.Is(err, sealedkeys.ErrVersionStore) {
		t.Fatalf("got %v", err)
	}
	if e.currentVersion() != 1 || e.version() != 1 {
		t.Fatalf("store %d, current %d", e.version(), e.currentVersion())
	}
	if last := e.alert.events[len(e.alert.events)-1]; last.Kind != sealedkeys.EventPersistFailed {
		t.Fatalf("alert: %+v", last)
	}
	if e.audit.events[len(e.audit.events)-1].NewVersion != 1 {
		t.Fatal("an audit record of a change that was not made")
	}
	e.store.acceptErr = nil
	e.c = e.controller() // the restart
	e.log.calls = nil
	s := e.signed(2, "a", "b")
	if err := e.c.Start(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	if e.log.count("rewrap") != 1 || e.version() != 2 {
		t.Fatalf("calls %v, version %d", e.log.get(), e.version())
	}
}

// Decision 4, step 3: an audit event and an alert every time, whatever the change was.
func TestAuditAndAlertOnEveryRewrap(t *testing.T) {
	e := newEnv(t)
	e.start(1, "a", "b")
	steps := []struct {
		version       uint64
		nodes         []string
		added, remove string
	}{
		{2, []string{"a", "b", "c"}, "c", ""}, // a node added
		{3, []string{"a", "c"}, "", "b"},      // a node removed
		{4, []string{"a", "c"}, "", ""},       // a new version with the same recipients: still an event
		{5, []string{"d", "e"}, "d,e", "a,c"}, // everyone replaced
	}
	for _, s := range steps {
		if err := e.c.Update(context.Background(), e.signed(s.version, s.nodes...)); err != nil {
			t.Fatal(err)
		}
		a, l := e.audit.events[len(e.audit.events)-1], e.alert.events[len(e.alert.events)-1]
		for _, ev := range []sealedkeys.Event{a, l} {
			if ev.Kind != sealedkeys.EventListAccepted || ev.NewVersion != s.version || ev.OldVersion != s.version-1 || !ev.PreviousKnown ||
				names(ev.Added) != s.added || names(ev.Removed) != s.remove || len(ev.Recipients) != len(s.nodes) {
				t.Fatalf("version %d: %+v", s.version, ev)
			}
		}
	}
	if e.log.count("rewrap") != 5 || e.log.count("audit") != 5 || e.log.count("alert") != 5 {
		t.Fatalf("rewrap %d, audit %d, alert %d", e.log.count("rewrap"), e.log.count("audit"), e.log.count("alert"))
	}
	last := e.rewrap.lists[len(e.rewrap.lists)-1]
	if last.Version != 5 || len(last.Recipients) != 2 {
		t.Fatalf("the rewrap got %+v", last)
	}
	for _, ev := range e.alert.events {
		for _, r := range append(append([]sealedkeys.RecipientRef{}, ev.Recipients...), ev.Added...) {
			if len(r.Fingerprint) != 64 {
				t.Fatalf("not a fingerprint: %q", r.Fingerprint)
			}
		}
	}
}

// After a restart the process does not hold the previous list: the event says so and lists the whole set.
func TestEventAfterARestartSaysThePreviousListIsUnknown(t *testing.T) {
	e := newEnv(t)
	e.start(1, "a")
	e.c = e.controller()
	e.start(2, "a", "b")
	ev := e.audit.events[len(e.audit.events)-1]
	if ev.PreviousKnown || ev.OldVersion != 1 || ev.NewVersion != 2 || len(ev.Added) != 0 || len(ev.Recipients) != 2 {
		t.Fatalf("%+v", ev)
	}
}

// The list a node already has is not an event, at start or later.
func TestTheSameListIsNotAnEvent(t *testing.T) {
	e := newEnv(t)
	s := e.signed(1, "a")
	if err := e.c.Start(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	e.log.calls = nil
	if err := e.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	e.c = e.controller()
	if err := e.c.Start(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	if got := e.log.get(); len(got) != 0 {
		t.Fatalf("something ran: %v", got)
	}
	if e.currentVersion() != 1 {
		t.Fatal("the stored list is not in force")
	}
}

// Decision 3: an old list that still verifies would put a removed card back.
func TestRollbackIsRefusedAndTheLastGoodListStays(t *testing.T) {
	e := newEnv(t)
	e.start(1, "a", "b")
	old := e.signed(1, "a", "b")
	e.update(t, 2, "a")
	e.log.calls = nil
	nAlerts := len(e.alert.events)
	if err := e.c.Update(context.Background(), old); !errors.Is(err, recipients.ErrVersionRollback) {
		t.Fatalf("got %v", err)
	}
	if got := e.log.get(); !slices.Equal(got, []string{"alert"}) {
		t.Fatalf("calls: %v", got)
	}
	if len(e.alert.events) != nAlerts+1 || e.alert.events[nAlerts].Reason != "version-rollback" || e.alert.events[nAlerts].Kind != sealedkeys.EventListRefused {
		t.Fatalf("alert: %+v", e.alert.events[nAlerts:])
	}
	l, _ := e.c.Current()
	if l.Version != 2 || len(l.Recipients) != 1 || e.version() != 2 {
		t.Fatalf("current %+v, store %d", l, e.version())
	}
}

func (e *env) update(t *testing.T, version uint64, nodes ...string) {
	t.Helper()
	if err := e.c.Update(context.Background(), e.signed(version, nodes...)); err != nil {
		t.Fatal(err)
	}
}

func TestSameVersionWithDifferentBytesIsRefused(t *testing.T) {
	e := newEnv(t)
	e.start(2, "a")
	e.log.calls = nil
	other := recipientstest.Sign(t, e.main, recipientstest.List(inst, 2, e.card("a"), e.card("evil")))
	err := e.c.Update(context.Background(), other)
	if !errors.Is(err, recipients.ErrSameVersionOtherBytes) {
		t.Fatalf("got %v", err)
	}
	if got := e.log.get(); !slices.Equal(got, []string{"alert"}) {
		t.Fatalf("calls: %v", got)
	}
	if l, _ := e.c.Current(); len(l.Recipients) != 1 {
		t.Fatalf("current %+v", l)
	}
	// The same, after a restart: the store holds the digest.
	e.c = e.controller()
	if err := e.c.Start(context.Background(), &other); !errors.Is(err, recipients.ErrSameVersionOtherBytes) || !errors.Is(err, sealedkeys.ErrNoAcceptedList) {
		t.Fatalf("got %v", err)
	}
}

// Every list that cannot be verified: the last good list stays, one alert says why, no wrap changes, nothing is persisted.
func TestUnverifiableListsKeepTheLastGoodList(t *testing.T) {
	stranger := recipientstest.NewOperator(t)
	p256 := recipientstest.CardP256(t, "p256")
	cases := []struct {
		name   string
		make   func(e *env) recipients.Signed
		want   error
		reason string
	}{
		{"an installation that is not ours", func(e *env) recipients.Signed {
			return recipientstest.Sign(t, e.main, recipientstest.List("other", 9, e.card("x")))
		}, recipients.ErrWrongInstallation, "wrong-installation"},
		{"an unknown signer", func(e *env) recipients.Signed {
			s := recipientstest.Sign(t, stranger, recipientstest.List(inst, 9, e.card("x")))
			s.Signer = stranger.Fingerprint(t)
			return s
		}, recipients.ErrUnknownSigner, "unknown-signer"},
		{"a bad signature", func(e *env) recipients.Signed {
			s := e.signed(9, "x")
			s.Signature[len(s.Signature)-1] ^= 1
			return s
		}, recipients.ErrBadSignature, "bad-signature"},
		{"a fingerprint mismatch", func(e *env) recipients.Signed {
			r := e.card("x")
			r.Fingerprint = e.card("a").Fingerprint
			return recipientstest.Sign(t, e.main, recipientstest.List(inst, 9, r))
		}, recipients.ErrFingerprintMismatch, "fingerprint-mismatch"},
		{"a recipient key that is not P-384", func(e *env) recipients.Signed {
			return recipientstest.Sign(t, e.main, recipientstest.List(inst, 9, p256))
		}, recipients.ErrNotP384, "not-p384"},
		{"a document that does not parse", func(*env) recipients.Signed {
			return recipients.Signed{Document: []byte("not json"), Signature: []byte{1}}
		}, recipients.ErrMalformed, "malformed"},
		{"a lower version", func(e *env) recipients.Signed { return e.signed(1, "x") }, recipients.ErrVersionRollback, "version-rollback"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.start(5, "a", "b")
			e.log.calls = nil
			nAudit, nAlert := len(e.audit.events), len(e.alert.events)
			err := e.c.Update(context.Background(), c.make(e))
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if got := e.log.get(); !slices.Equal(got, []string{"alert"}) {
				t.Fatalf("calls: %v", got)
			}
			if len(e.audit.events) != nAudit || len(e.alert.events) != nAlert+1 {
				t.Fatalf("audit %d->%d, alert %d->%d", nAudit, len(e.audit.events), nAlert, len(e.alert.events))
			}
			ev := e.alert.events[nAlert]
			if ev.Kind != sealedkeys.EventListRefused || ev.Reason != c.reason || ev.OldVersion != 5 || ev.Installation != inst {
				t.Fatalf("alert: %+v", ev)
			}
			if l, ok := e.c.Current(); !ok || l.Version != 5 || len(l.Recipients) != 2 || e.version() != 5 {
				t.Fatalf("current %+v, store %d", l, e.version())
			}
		})
	}
}

// The signed list stays in force after a refusal: a good one still goes through.
func TestAGoodListAfterARefusalIsApplied(t *testing.T) {
	e := newEnv(t)
	e.start(1, "a")
	bad := e.signed(2, "a", "b")
	bad.Signature[0] ^= 1
	if err := e.c.Update(context.Background(), bad); !errors.Is(err, recipients.ErrBadSignature) {
		t.Fatal(err)
	}
	e.update(t, 2, "a", "b")
	if e.version() != 2 || e.currentVersion() != 2 {
		t.Fatal("not applied")
	}
}

// An audit or alert that cannot be delivered does not undo the change, and is not silent.
func TestAnEventThatCannotBeDeliveredIsReported(t *testing.T) {
	e := newEnv(t)
	e.start(1, "a")
	e.audit.err = errors.New("audit down")
	e.alert.err = errors.New("pager down")
	err := e.c.Update(context.Background(), e.signed(2, "a", "b"))
	if !errors.Is(err, sealedkeys.ErrEmit) {
		t.Fatalf("got %v", err)
	}
	if e.version() != 2 || e.currentVersion() != 2 {
		t.Fatal("the change was undone")
	}
	if got := e.log.get(); !slices.Equal(got[len(got)-4:], []string{"rewrap", "accept", "audit", "alert"}) {
		t.Fatalf("the alert is not tried after a failed audit: %v", got)
	}
	// A refusal whose alert cannot be delivered still returns the typed error.
	bad := e.signed(3, "a")
	bad.Signature[0] ^= 1
	err = e.c.Update(context.Background(), bad)
	if !errors.Is(err, recipients.ErrBadSignature) || !errors.Is(err, sealedkeys.ErrEmit) {
		t.Fatalf("got %v", err)
	}
}

func TestNewRequiresItsDependencies(t *testing.T) {
	if _, err := sealedkeys.New(sealedkeys.Config{}); err == nil {
		t.Fatal("an empty config was accepted")
	}
}
