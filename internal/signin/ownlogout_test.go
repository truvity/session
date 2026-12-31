package signin_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/signin"
)

// syncLog is the operational log of a test.
type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// lines counts the log lines of the level with the message.
func (l *syncLog) lines(level, msg string) int {
	n := 0
	for line := range strings.Lines(l.String()) {
		if strings.Contains(line, `"level":"`+level+`"`) && strings.Contains(line, `"msg":"`+msg) {
			n++
		}
	}
	return n
}

// ownSite is a site with one person signed in, whose tokens must not be seen in the log.
type ownSite struct {
	*issuersSite
	log *syncLog
	id  string
}

func newOwnSite(t *testing.T) *ownSite {
	t.Helper()
	// None of these tests is about the store's timeout: a long one keeps a slow machine from failing a read.
	s := &ownSite{issuersSite: newIssuersSiteWithin(t, 30*time.Second, 0, newFakeIssuer(t, true, http.StatusOK)), log: &syncLog{}}
	s.handler.SetLog(slog.New(slog.NewJSONHandler(s.log, nil)))
	s.handler.HurryLogouts(10*time.Second, time.Minute, 10*time.Millisecond)
	s.id = s.signInAlice(t)
	t.Cleanup(func() {
		for _, secret := range []string{s.id, "alice", "refresh-secret", "id-token-secret", "access-secret"} {
			if strings.Contains(s.log.String(), secret) {
				t.Errorf("the log names %q: %s", secret, s.log.String())
			}
		}
	})
	return s
}

func (s *ownSite) signInAlice(t *testing.T) string {
	t.Helper()
	id, err := s.core.Create(context.Background(), &core.Record{Subject: "alice", Issuer: s.fakes[0].srv.URL, SID: "sid-1",
		IDToken: "id-token-secret", AccessToken: "access-secret", RefreshToken: "refresh-secret"}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// alive is whether the session is there. A read that fails says neither, and fails the test.
func (s *ownSite) alive(t *testing.T, id string) bool {
	t.Helper()
	_, err := s.core.Load(context.Background(), id)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

// post is the person's logout of the session id, in a request that ends with ctx.
func (s *ownSite) post(ctx context.Context, id string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "https://docs.example.test"+core.PathLogout, nil).WithContext(ctx)
	r.Header.Set("Accept", "application/json")
	r.Header.Set(core.CSRFHeader, core.CSRFValue)
	r.Header.Set("Origin", "https://docs.example.test")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Cookie", s.core.CookieName()+"="+id)
	w := httptest.NewRecorder()
	s.handler.Logout(w, r)
	return w
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("waited for " + what)
		}
	}
}

// finished waits until nothing of a person's logout is left.
func (s *ownSite) finished(t *testing.T) {
	t.Helper()
	waitFor(t, "the end of the logouts", func() bool {
		running, held := s.handler.OwnLogouts()
		received, _ := s.handler.ReceivedLogouts()
		return running == 0 && held == 0 && received == 0
	})
}

// once checks that the logout was recorded once and the refresh token revoked once, and that the session is gone.
func (s *ownSite) once(t *testing.T) {
	t.Helper()
	s.finished(t)
	if n := s.logouts(); n != 1 {
		t.Fatalf("recorded %d times: %v", n, s.audit.kinds())
	}
	if rv := s.fakes[0].revocations(); len(rv) != 1 || rv[0].Get("token") != "refresh-secret" {
		t.Fatalf("revocations %v", rv)
	}
	if s.alive(t, s.id) {
		t.Fatal("the session is alive")
	}
	if n := s.core.Metrics().LogoutsUnfinished(); n != 0 {
		t.Fatalf("counted %d as unfinished", n)
	}
}

func (s *ownSite) logouts() int {
	n := 0
	for _, kind := range s.audit.kinds() {
		if kind == string(core.EventLogout)+":" {
			n++
		}
	}
	return n
}

// nothing checks that no logout was recorded and nothing revoked.
func (s *ownSite) nothing(t *testing.T) {
	t.Helper()
	if n, rv := s.logouts(), s.fakes[0].revocations(); n != 0 || len(rv) != 0 {
		t.Fatalf("recorded %d, revoked %v", n, rv)
	}
}

func signedOut(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "id_token_hint=id-token-secret") ||
		len(w.Result().Header.Values("Set-Cookie")) != 2 {
		t.Fatalf("%d %s %v", w.Code, w.Body.String(), w.Result().Header)
	}
}

func unavailable(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusServiceUnavailable || len(w.Result().Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("%d %s %v", w.Code, w.Body.String(), w.Result().Header)
	}
}

// The store answers: one read, one write, and nothing runs on after the answer.
func TestAPersonsLogoutWithAStoreThatAnswers(t *testing.T) {
	s := newOwnSite(t)
	gets, transacts := s.mem.Gets.Load(), s.mem.Transacts.Load()
	signedOut(t, s.post(context.Background(), s.id))
	if g, w := s.mem.Gets.Load()-gets, s.mem.Transacts.Load()-transacts; g != 1 || w != 1 {
		t.Fatalf("%d reads, %d writes", g, w)
	}
	if running, held := s.handler.OwnLogouts(); running != 0 || held != 0 || s.log.String() != "" {
		t.Fatalf("%d run, %d held, log %s", running, held, s.log.String())
	}
	s.once(t)
}

// A session that cannot be read is 503 with one line, and nothing goes on (decision 0074).
func TestAPersonsLogoutWhoseSessionCannotBeRead(t *testing.T) {
	s := newOwnSite(t)
	s.mem.Down.Store(true)
	unavailable(t, s.post(context.Background(), s.id))
	s.mem.Down.Store(false)
	s.finished(t)
	s.nothing(t)
	if s.log.lines("WARN", "person's logout: not done, the session could not be read") != 1 || !s.alive(t, s.id) ||
		s.core.Metrics().LogoutsUnfinished() != 0 {
		t.Fatalf("log %s", s.log.String())
	}
	signedOut(t, s.post(context.Background(), s.id))
	s.once(t)
}

// A delete whose answer is lost, or that fails once, is tried again, and the logout is recorded and the token revoked.
func TestAPersonsLogoutWhoseDeleteFailsOnce(t *testing.T) {
	for name, applied := range map[string]bool{"applied, the answer lost": true, "not applied": false} {
		t.Run(name, func(t *testing.T) {
			s := newOwnSite(t)
			s.mem.FailTransactOnce(func([]byte) bool { return true }, applied)
			signedOut(t, s.post(context.Background(), s.id))
			s.once(t)
			if s.log.lines("WARN", "person's logout: not done yet") != 1 || s.log.lines("INFO", "person's logout: done after") != 1 {
				t.Fatalf("log %s", s.log.String())
			}
		})
	}
}

// The person's retry after a 503 joins the work, or finds the session gone: one record, one revocation.
func TestAPersonsRetryAfterALostAnswer(t *testing.T) {
	s := newOwnSite(t)
	// The next try comes long after the first answer, also on a loaded machine.
	s.handler.HurryLogouts(20*time.Millisecond, time.Minute, 2*time.Second)
	s.mem.FailTransactOnce(func([]byte) bool { return true }, true)
	unavailable(t, s.post(context.Background(), s.id))
	waitFor(t, "a 200", func() bool { return s.post(context.Background(), s.id).Code == http.StatusOK })
	s.once(t)
}

// A browser that goes away during the first try does not end the work.
func TestAPersonsLogoutWhoseBrowserGoesAwayDuringTheDelete(t *testing.T) {
	s := newOwnSite(t)
	release := make(chan struct{})
	s.mem.HoldWrites.Store(&release)
	before := s.mem.Transacts.Load()
	ctx, cancel := context.WithCancel(context.Background())
	answer := make(chan *httptest.ResponseRecorder)
	go func() { answer <- s.post(ctx, s.id) }()
	waitFor(t, "the delete", func() bool { return s.mem.Transacts.Load() > before })
	cancel()
	unavailable(t, <-answer)
	close(release)
	s.once(t)
	if s.log.lines("WARN", "person's logout") != 0 {
		t.Fatalf("log %s", s.log.String())
	}
}

// A browser that goes away right after the delete does not lose the revocation.
func TestAPersonsLogoutWhoseBrowserGoesAwayAfterTheDelete(t *testing.T) {
	s := newOwnSite(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.audit.at = cancel // the record comes between the delete and the revocation
	s.post(ctx, s.id)
	s.once(t)
}

// Requests for one session while its logout runs join it.
func TestAPersonsLogoutsAtOnceAreOne(t *testing.T) {
	s := newOwnSite(t)
	release := make(chan struct{})
	s.mem.HoldWrites.Store(&release)
	const n = 5
	answers := make(chan *httptest.ResponseRecorder, n)
	for range n {
		go func() { answers <- s.post(context.Background(), s.id) }()
	}
	waitFor(t, "all requests", func() bool {
		running, held := s.handler.OwnLogouts()
		return running == 1 && held == n+1
	})
	close(release)
	for range n {
		signedOut(t, <-answers)
	}
	s.once(t)
}

// A request that is in before another one's work starts, and reads the session after that work deleted it, joins the work too.
func TestAPersonsLogoutThatReadsAfterTheDeleteJoins(t *testing.T) {
	s := newOwnSite(t)
	reading, release := make(chan struct{}), make(chan struct{})
	hold := func() { close(reading); <-release }
	s.mem.BeforeGet.Store(&hold)
	late := make(chan *httptest.ResponseRecorder)
	go func() { late <- s.post(context.Background(), s.id) }()
	<-reading
	signedOut(t, s.post(context.Background(), s.id))
	close(release)
	signedOut(t, <-late)
	s.once(t)
}

// A person who signs in again while the old logout goes on stays signed in.
func TestAPersonWhoSignsInAgainDuringALogoutStaysSignedIn(t *testing.T) {
	s := newOwnSite(t)
	s.handler.HurryLogouts(20*time.Millisecond, time.Minute, 10*time.Millisecond)
	s.mem.WritesDown.Store(true)
	unavailable(t, s.post(context.Background(), s.id))
	s.mem.WritesDown.Store(false)
	// The new session may be made before or after the next try of the old one's delete.
	again := s.signInAlice(t)
	s.once(t)
	if !s.alive(t, again) {
		t.Fatal("the logout ended the new session")
	}
}

// A logout that is given up is counted and logged, with no record and no revocation; the person's next try does both.
func TestAPersonsLogoutThatIsGivenUp(t *testing.T) {
	s := newOwnSite(t)
	s.handler.HurryLogouts(10*time.Second, 50*time.Millisecond, 10*time.Millisecond)
	s.mem.WritesDown.Store(true)
	unavailable(t, s.post(context.Background(), s.id))
	s.finished(t)
	s.nothing(t)
	if s.core.Metrics().LogoutsUnfinished() != 1 || s.log.lines("ERROR", "person's logout: given up") != 1 ||
		s.log.lines("WARN", "person's logout") != 1 || !s.alive(t, s.id) {
		t.Fatalf("counted %d, log %s", s.core.Metrics().LogoutsUnfinished(), s.log.String())
	}
	s.mem.WritesDown.Store(false)
	s.handler.HurryLogouts(10*time.Second, time.Minute, 10*time.Millisecond)
	signedOut(t, s.post(context.Background(), s.id))
	if s.logouts() != 1 || len(s.fakes[0].revocations()) != 1 || s.alive(t, s.id) {
		t.Fatalf("the next try: %v", s.audit.kinds())
	}
}

// A request that comes while another still holds the entry of a logout that was given up starts its own work.
func TestAPersonsLogoutAfterOneThatIsGivenUpAndStillHeld(t *testing.T) {
	s := newOwnSite(t)
	s.handler.HurryLogouts(10*time.Second, 50*time.Millisecond, 10*time.Millisecond)
	release := s.handler.HoldOwn(s.id)
	s.mem.WritesDown.Store(true)
	unavailable(t, s.post(context.Background(), s.id))
	waitFor(t, "the end of the run", func() bool { running, _ := s.handler.OwnLogouts(); return running == 0 })
	s.mem.WritesDown.Store(false)
	s.handler.HurryLogouts(10*time.Second, time.Minute, 10*time.Millisecond)
	signedOut(t, s.post(context.Background(), s.id))
	release()
	s.finished(t)
	if s.logouts() != 1 || len(s.fakes[0].revocations()) != 1 || s.alive(t, s.id) || s.core.Metrics().LogoutsUnfinished() != 1 {
		t.Fatalf("the next try: %v", s.audit.kinds())
	}
}

// One more than the limit is refused and counted.
func TestAPersonsLogoutAboveTheLimit(t *testing.T) {
	s := newOwnSite(t)
	s.handler.SetOwnRunning(signin.MaxLogouts)
	unavailable(t, s.post(context.Background(), s.id))
	s.handler.SetOwnRunning(0)
	s.nothing(t)
	if s.core.Metrics().LogoutsUnfinished() != 1 || s.log.lines("ERROR", "person's logout: too many") != 1 || !s.alive(t, s.id) {
		t.Fatalf("counted %d, log %s", s.core.Metrics().LogoutsUnfinished(), s.log.String())
	}
}

// A server that stops waits for a person's logout, and gives up the one that does not end in its time.
func TestAServerThatStopsAndAPersonsLogout(t *testing.T) {
	t.Run("finishes it", func(t *testing.T) {
		s := newOwnSite(t)
		release := make(chan struct{})
		s.mem.HoldWrites.Store(&release)
		ctx, cancel := context.WithCancel(context.Background())
		before := s.mem.Transacts.Load()
		answer := make(chan *httptest.ResponseRecorder)
		go func() { answer <- s.post(ctx, s.id) }()
		waitFor(t, "the delete", func() bool { return s.mem.Transacts.Load() > before })
		cancel()
		<-answer
		stopped := make(chan struct{})
		go func() { s.handler.FinishLogouts(t.Context()); close(stopped) }()
		select {
		case <-stopped:
			t.Fatal("the server did not wait")
		default:
		}
		close(release)
		<-stopped
		if s.logouts() != 1 || len(s.fakes[0].revocations()) != 1 || s.alive(t, s.id) {
			t.Fatalf("after the stop: %v", s.audit.kinds())
		}
	})
	t.Run("gives it up", func(t *testing.T) {
		s := newOwnSite(t)
		s.handler.HurryLogouts(time.Millisecond, time.Minute, time.Minute)
		s.mem.WritesDown.Store(true)
		unavailable(t, s.post(context.Background(), s.id))
		gone, cancel := context.WithCancel(context.Background())
		cancel()
		s.handler.FinishLogouts(gone)
		s.finished(t)
		s.nothing(t)
		if s.core.Metrics().LogoutsUnfinished() != 1 || s.log.lines("ERROR", "person's logout: given up") != 1 {
			t.Fatalf("counted %d, log %s", s.core.Metrics().LogoutsUnfinished(), s.log.String())
		}
	})
}

// A panic while a person's logout is worked on is a 503, not the end of the process.
func TestAPanicInAPersonsLogout(t *testing.T) {
	s := newOwnSite(t)
	s.handler.SetLog(slog.New(panicOn("person's logout: not done yet")))
	s.mem.WritesDown.Store(true)
	unavailable(t, s.post(context.Background(), s.id))
	s.finished(t)
	if n := s.core.Metrics().LogoutsUnfinished(); n != 1 {
		t.Fatalf("counted %d", n)
	}
}
