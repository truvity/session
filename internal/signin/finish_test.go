package signin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/signin"
)

// signedIn makes a session of alice at the site's first issuer, with the sid given, and a logout token for it.
func (s *issuersSite) signedIn(t *testing.T, sid string) (id, tok string) {
	t.Helper()
	f := s.fakes[0]
	// On a loaded machine under -race even the double can need longer than Rules.StoreTimeout.
	var err error
	for end := time.Now().Add(10 * time.Second); ; {
		id, err = s.core.Create(context.Background(), &core.Record{Subject: "alice", Issuer: f.srv.URL, SID: sid}, s.core.Now())
		if err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	return id, f.logoutToken(t, "session-corp", "alice", sid, "j-"+sid, s.core.Now())
}

func (s *issuersSite) endsSoon(t *testing.T, id string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); s.alive(id); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the session is still alive")
		}
	}
}

// idle waits until no logout is worked on.
func (s *issuersSite) idle(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); s.handler.RunningLogouts() > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a logout still runs")
		}
	}
}

// hangUp posts a logout token as an issuer that waits only so long.
func (s *issuersSite) hangUp(tok string, after time.Duration) int {
	ctx, cancel := context.WithTimeout(context.Background(), after)
	defer cancel()
	r := httptest.NewRequest(http.MethodPost, "https://docs.example.test"+core.PathBackChannel,
		strings.NewReader(url.Values{"logout_token": {tok}}.Encode())).WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.handler.BackChannel(w, r)
	return w.Code
}

// recorded counts the audit records of back-channel logouts with the reason given, empty for a logout that was done.
func (s *issuersSite) recorded(reason string) int {
	n := 0
	for _, kind := range s.audit.kinds() {
		if kind == string(core.EventBackChannelLogout)+":"+reason {
			n++
		}
	}
	return n
}

// An issuer that no longer waits does not cut the logout short (decision 0072).
func TestABackChannelLogoutIsFinishedAfterTheIssuerHangsUp(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	id, tok := s.signedIn(t, "sid-1")
	s.mem.Delay.Store(int64(200 * time.Millisecond))
	if code := s.hangUp(tok, 300*time.Millisecond); code != http.StatusServiceUnavailable {
		t.Fatalf("the answer to an issuer that is gone: %d", code)
	}
	s.mem.Delay.Store(0)
	s.endsSoon(t, id)
}

// A store that needs longer than Rules.StoreTimeout for the whole logout does not lose it, and the issuer has its answer in time.
func TestABackChannelLogoutOutlivesTheStoreTimeout(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	s.handler.HurryLogouts(time.Second, time.Minute, 10*time.Millisecond)
	id, tok := s.signedIn(t, "sid-1")
	s.mem.Delay.Store(int64(700 * time.Millisecond))
	begun := time.Now()
	if code := s.postLogout(t, tok); code != http.StatusServiceUnavailable {
		t.Fatalf("the answer before the work is done: %d", code)
	}
	if took := time.Since(begun); took > 3*time.Second {
		t.Fatalf("the issuer waited %s", took)
	}
	time.Sleep(core.DefaultStoreTimeout) // the store stays slow for longer than one StoreTimeout
	s.mem.Delay.Store(0)
	s.endsSoon(t, id)
}

// A session that is made after the logout arrived is not ended by a later try, also when the logout names the subject alone and the
// new sign-in began within LogoutSkew.
func TestALaterTryOfALogoutLeavesANewSessionAlone(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	s.handler.HurryLogouts(50*time.Millisecond, time.Minute, 200*time.Millisecond)
	f := s.fakes[0]
	id, _ := s.signedIn(t, "sid-1")
	time.Sleep(5 * time.Millisecond)
	s.mem.Down.Store(true)
	if code := s.postLogout(t, f.logoutToken(t, "session-corp", "alice", "", "j-subject", s.core.Now())); code != http.StatusServiceUnavailable {
		t.Fatalf("with the store down: %d", code)
	}
	s.mem.Down.Store(false)
	again, err := s.core.Create(context.Background(), &core.Record{Subject: "alice", Issuer: f.srv.URL, SID: "sid-2"}, s.core.Now())
	if err != nil {
		t.Fatal(err)
	}
	s.endsSoon(t, id)
	time.Sleep(300 * time.Millisecond)
	if !s.alive(again) {
		t.Fatal("the later try ended a session that was made after the logout")
	}
}

// A logout that is given up is counted, and the issuer may send it again.
func TestABackChannelLogoutThatIsGivenUpIsCounted(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	s.handler.HurryLogouts(time.Second, 50*time.Millisecond, 10*time.Millisecond)
	id, tok := s.signedIn(t, "sid-1")
	s.mem.Down.Store(true)
	if code := s.postLogout(t, tok); code != http.StatusServiceUnavailable {
		t.Fatalf("with the store down: %d", code)
	}
	if n := s.core.Metrics().LogoutsUnfinished(); n != 1 {
		t.Fatalf("counted %d", n)
	}
	s.mem.Down.Store(false)
	s.handler.HurryLogouts(time.Minute, time.Minute, 10*time.Millisecond)
	if !s.alive(id) {
		t.Fatal("the session ended on a logout that was given up")
	}
	if code := s.postLogout(t, tok); code != http.StatusOK || s.alive(id) {
		t.Fatalf("the issuer's next try: %d", code)
	}
}

// The same token that arrives while it is being worked on joins that work: both have its answer, and it is recorded once.
func TestALogoutTokenThatArrivesTwiceAtOnceIsOneLogout(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	id, tok := s.signedIn(t, "sid-1")
	s.mem.Delay.Store(int64(100 * time.Millisecond))
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Go(func() { codes[i] = s.postLogout(t, tok) })
	}
	wg.Wait()
	s.mem.Delay.Store(0)
	for _, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("answers %v", codes)
		}
	}
	if s.alive(id) {
		t.Fatal("the session is alive")
	}
	if n := s.recorded(""); n != 1 {
		t.Fatalf("recorded %d times", n)
	}
}

// The issuer's keys are fetched for the first token after a start. A slow fetch neither loses the logout nor holds the answer.
func TestALogoutIsNotLostWhileTheIssuersKeysAreFetched(t *testing.T) {
	for name, post := range map[string]func(s *issuersSite, tok string) int{
		"the issuer hangs up": func(s *issuersSite, tok string) int { return s.hangUp(tok, 100*time.Millisecond) },
		"the issuer waits": func(s *issuersSite, tok string) int {
			s.handler.HurryLogouts(100*time.Millisecond, time.Minute, 10*time.Millisecond)
			return s.hangUp(tok, time.Minute)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeIssuer(t, true, http.StatusOK)
			fetch := make(chan struct{})
			f.keys = func() int { <-fetch; return http.StatusOK }
			s := newIssuersSite(t, 0, f)
			id, tok := s.signedIn(t, "sid-1")
			if code := post(s, tok); code != http.StatusServiceUnavailable {
				t.Fatalf("before the keys are there: %d", code)
			}
			close(fetch)
			s.endsSoon(t, id)
		})
	}
}

// Keys that cannot be fetched are no verdict on the token: 503, which an issuer may send again, and no record of a refusal.
func TestALogoutWithoutTheIssuersKeysIsNotRefused(t *testing.T) {
	f := newFakeIssuer(t, true, http.StatusOK)
	var status atomic.Int64
	status.Store(http.StatusBadGateway)
	f.keys = func() int { return int(status.Load()) }
	s := newIssuersSite(t, 0, f)
	id, tok := s.signedIn(t, "sid-1")
	if code := s.postLogout(t, tok); code != http.StatusServiceUnavailable || s.recorded("token") != 0 {
		t.Fatalf("without the keys: %d, records %v", code, s.audit.kinds())
	}
	status.Store(http.StatusOK)
	// go-oidc publishes a failed fetch before it lets it go, so a request right after may still get the old failure.
	code := s.postLogout(t, tok)
	for end := time.Now().Add(10 * time.Second); code == http.StatusServiceUnavailable && time.Now().Before(end); code = s.postLogout(t, tok) {
		time.Sleep(10 * time.Millisecond)
	}
	if code != http.StatusOK || s.alive(id) {
		t.Fatalf("with the keys: %d", code)
	}
	other := newFakeIssuer(t, true, http.StatusOK)
	other.srv.URL = f.srv.URL // signs for the same issuer with a key that is not the issuer's
	if code := s.postLogout(t, other.logoutToken(t, "session-corp", "alice", "sid-1", "j2", s.core.Now())); code != http.StatusBadRequest {
		t.Fatalf("a bad signature: %d", code)
	}
}

// Two tokens with one jti that name different sessions do not share an answer: a 200 says that the token's own sessions have ended.
func TestTwoLogoutsWithOneJtiAreTwoRuns(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	f := s.fakes[0]
	sids := []string{"sid-1", "sid-2"}
	ids, codes := make([]string, 2), make([]int, 2)
	for i, sid := range sids {
		ids[i], _ = s.signedIn(t, sid)
	}
	s.mem.Delay.Store(int64(100 * time.Millisecond))
	var wg sync.WaitGroup
	for i, sid := range sids {
		tok := f.logoutToken(t, "session-corp", "alice", sid, "one-jti", s.core.Now())
		wg.Go(func() { codes[i] = s.postLogout(t, tok) })
	}
	wg.Wait()
	s.mem.Delay.Store(0)
	for i := range sids {
		if codes[i] == http.StatusOK && s.alive(ids[i]) {
			t.Fatalf("answers %v, and the session of %s is alive", codes, sids[i])
		}
	}
}

// A logout that ended its sessions is in the audit trail also when its claim never succeeds, and it does not count as unfinished.
func TestALogoutWhoseClaimNeverSucceedsIsRecorded(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	s.handler.HurryLogouts(time.Minute, 300*time.Millisecond, 10*time.Millisecond)
	id, tok := s.signedIn(t, "sid-1")
	s.audit.at = func() { s.mem.Down.Store(true) } // the record comes between the end of the sessions and the claim
	if code := s.postLogout(t, tok); code != http.StatusServiceUnavailable {
		t.Fatalf("without a claim: %d", code)
	}
	s.mem.Down.Store(false)
	if s.alive(id) || s.recorded("") != 1 || s.core.Metrics().LogoutsUnfinished() != 0 {
		t.Fatalf("alive %v, records %v, unfinished %d", s.alive(id), s.audit.kinds(), s.core.Metrics().LogoutsUnfinished())
	}
}

// A claim that another replica wrote first is a replay here, as before.
func TestALogoutThatAnotherReplicaClaimsFirst(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	id, tok := s.signedIn(t, "sid-1")
	var once sync.Once
	s.audit.at = func() {
		once.Do(func() {
			if _, err := s.core.ClaimOnce(context.Background(), s.fakes[0].srv.URL+"\x00j-sid-1", s.core.Now().Add(time.Hour)); err != nil {
				t.Error(err)
			}
		})
	}
	if code := s.postLogout(t, tok); code != http.StatusBadRequest || s.alive(id) || s.recorded("replay") != 1 {
		t.Fatalf("%d, records %v", code, s.audit.kinds())
	}
}

// One logout more than the limit is refused at once and counted.
func TestTheLogoutsThatRunAtOnceAreLimited(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	s.handler.HurryLogouts(time.Millisecond, time.Minute, time.Minute)
	f := s.fakes[0]
	s.mem.Down.Store(true)
	for i := range signin.MaxLogouts {
		s.postLogout(t, f.logoutToken(t, "session-corp", "alice", "sid", fmt.Sprintf("j%d", i), s.core.Now()))
	}
	for end := time.Now().Add(20 * time.Second); s.handler.RunningLogouts() < signin.MaxLogouts; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d run", s.handler.RunningLogouts())
		}
	}
	if code := s.postLogout(t, f.logoutToken(t, "session-corp", "alice", "sid", "one-more", s.core.Now())); code != http.StatusServiceUnavailable {
		t.Fatalf("one more: %d", code)
	}
	for end := time.Now().Add(10 * time.Second); s.core.Metrics().LogoutsUnfinished() != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("counted %d", s.core.Metrics().LogoutsUnfinished())
		}
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	s.handler.FinishLogouts(gone)
	// FinishLogouts returns a second after the stop also when some are left.
	for end := time.Now().Add(time.Minute); s.core.Metrics().LogoutsUnfinished() != 1+signin.MaxLogouts; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("a server that stops gives up those that run: counted %d", s.core.Metrics().LogoutsUnfinished())
		}
	}
}

// received waits until so many requests are worked on.
func (s *issuersSite) received(t *testing.T, want int) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(time.Millisecond) {
		n, _ := s.handler.ReceivedLogouts()
		if n == want {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d are worked on, want %d", n, want)
		}
	}
}

// Above maxUnverified the check of a token ends with its request; none is refused for it.
func TestLogoutTokensThatAreNotVerifiedAreHeldUpToALimit(t *testing.T) {
	f := newFakeIssuer(t, true, http.StatusOK)
	fetch := make(chan struct{})
	release := sync.OnceFunc(func() { close(fetch) })
	f.keys = func() int { <-fetch; return http.StatusOK }
	s := newIssuersSite(t, 0, f)
	t.Cleanup(release)
	held, tok := s.signedIn(t, "sid-1")
	gone, goneTok := s.signedIn(t, "sid-2")
	open, openTok := s.signedIn(t, "sid-3")
	var wg sync.WaitGroup
	for range signin.MaxUnverified {
		wg.Go(func() { s.hangUp(tok, 10*time.Millisecond) })
	}
	wg.Wait()
	s.received(t, signin.MaxUnverified)
	if _, n := s.handler.ReceivedLogouts(); n != signin.MaxUnverified {
		t.Fatalf("%d are held", n)
	}
	s.hangUp(goneTok, 100*time.Millisecond)
	s.received(t, signin.MaxUnverified) // its check has ended with its request
	if _, n := s.handler.ReceivedLogouts(); n != signin.MaxUnverified {
		t.Fatalf("%d are held after one more", n)
	}
	code := make(chan int, 1)
	go func() { code <- s.postLogout(t, openTok) }()
	s.received(t, signin.MaxUnverified+1)
	release()
	if c := <-code; c != http.StatusOK || s.alive(open) {
		t.Fatalf("a caller that waits, above the limit: %d", c)
	}
	s.endsSoon(t, held)
	s.received(t, 0)
	if _, n := s.handler.ReceivedLogouts(); n != 0 || !s.alive(gone) {
		t.Fatalf("%d are held, alive %v", n, s.alive(gone))
	}
}

// A request that joins a run ends when it has had its answer; the run goes on.
func TestARequestThatJoinedALogoutEndsWithItsAnswer(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	s.handler.HurryLogouts(50*time.Millisecond, time.Minute, 10*time.Millisecond)
	id, tok := s.signedIn(t, "sid-1")
	s.mem.Down.Store(true)
	for range 5 {
		if code := s.postLogout(t, tok); code != http.StatusServiceUnavailable {
			t.Fatalf("with the store down: %d", code)
		}
	}
	s.received(t, 1)
	if n := s.handler.RunningLogouts(); n != 1 {
		t.Fatalf("%d run", n)
	}
	s.mem.Down.Store(false)
	s.endsSoon(t, id)
	s.received(t, 0)
}

// The answer of the issuer's key endpoint does not fill the log.
func TestTheLogoutLineForKeysThatCannotBeFetchedIsShort(t *testing.T) {
	f := newFakeIssuer(t, true, http.StatusOK)
	f.keys = func() int { return http.StatusBadGateway }
	f.keysBody = strings.Repeat("é\r\n", 1<<20/4)
	s := newIssuersSite(t, 0, f)
	_, tok := s.signedIn(t, "sid-1")
	var log bytes.Buffer
	s.handler.SetLog(slog.New(slog.NewJSONHandler(&log, nil)))
	if code := s.postLogout(t, tok); code != http.StatusServiceUnavailable {
		t.Fatalf("%d", code)
	}
	var line struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(log.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	if len(line.Error) < 190 || len(line.Error) > 200 || !utf8.ValidString(line.Error) ||
		strings.ContainsAny(line.Error, "\r\n\ufffd") {
		t.Fatalf("%d bytes: %q", len(line.Error), line.Error)
	}
}

// panicOn is a log that panics on a line that starts with it.
type panicOn string

func (panicOn) Enabled(context.Context, slog.Level) bool { return true }
func (p panicOn) WithAttrs([]slog.Attr) slog.Handler     { return p }
func (p panicOn) WithGroup(string) slog.Handler          { return p }

func (p panicOn) Handle(_ context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, string(p)) {
		panic("a test's")
	}
	return nil
}

// A server that stops waits for the logouts that run.
func TestAServerThatStopsFinishesTheLogouts(t *testing.T) {
	s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
	id, tok := s.signedIn(t, "sid-1")
	s.mem.Delay.Store(int64(50 * time.Millisecond))
	s.hangUp(tok, 10*time.Millisecond)
	s.handler.FinishLogouts(t.Context())
	s.mem.Delay.Store(0)
	if s.alive(id) {
		t.Fatal("the session is alive after the server has stopped")
	}
}

// A panic while a logout is worked on is a 503, not the end of the process. It counts as unfinished, once, when the sessions had
// not ended.
func TestAPanicInALogoutEndsNothingElse(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil      func(s *issuersSite)
		unfinished int64
	}{
		"after the sessions have ended": {func(s *issuersSite) { s.audit.at = func() { panic("a test's") } }, 0},
		"before": {func(s *issuersSite) {
			s.mem.Down.Store(true)
			s.handler.SetLog(slog.New(panicOn("back-channel logout: not done yet")))
		}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
			_, tok := s.signedIn(t, "sid-1")
			tc.spoil(s)
			if code := s.postLogout(t, tok); code != http.StatusServiceUnavailable {
				t.Fatalf("%d", code)
			}
			s.received(t, 0)
			if n, run := s.core.Metrics().LogoutsUnfinished(), s.handler.RunningLogouts(); n != tc.unfinished || run != 0 {
				t.Fatalf("counted %d, %d run", n, run)
			}
		})
	}
}
