package signin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// signIns are the series of session_signins_total by reason, and the number of started sign-ins.
func signIns(c *core.Core) (ends map[string]int64, started int64) {
	ends = map[string]int64{}
	c.Metrics().Samples("docs", func(s core.Sample) {
		switch s.Name {
		case "session_signins_total":
			ends[s.Labels[1].Value+"/"+s.Labels[2].Value] = s.Value
		case "session_signins_started_total":
			started = s.Value
		}
	})
	return ends, started
}

// wantSignIns holds the counters to started and counts, every other series to 0.
func wantSignIns(t *testing.T, c *core.Core, when string, started int64, counts map[string]int64) {
	t.Helper()
	ends, n := signIns(c)
	if n != started {
		t.Errorf("%s: %d started, want %d", when, n, started)
	}
	for e, v := range ends {
		if v != counts[e] {
			t.Errorf("%s: %s is %d, want %d", when, e, v, counts[e])
		}
	}
	for e := range counts {
		if _, ok := ends[e]; !ok {
			t.Errorf("%s: no series %s", when, e)
		}
	}
}

// begin sends a browser to the first issuer, which then answers the code with a good ID token. It returns the binding cookie and the
// path of the callback.
func (s *issuersSite) begin(t *testing.T) (cookie, callback string) {
	t.Helper()
	login := s.get(core.PathLogin)
	if login.Code != http.StatusFound {
		t.Fatalf("login: %d", login.Code)
	}
	f := s.fakes[0]
	f.mu.Lock()
	defer f.mu.Unlock()
	par := f.pars[len(f.pars)-1]
	answer, err := json.Marshal(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": f.signClaims(t, map[string]any{
		"iss": f.srv.URL, "aud": "session-corp", "sub": "alice", "nonce": par.Get("nonce"), "iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Minute).Unix()})})
	if err != nil {
		t.Fatal(err)
	}
	f.token = answer
	b := login.Result().Cookies()[0]
	return b.Name + "=" + b.Value, core.PathCallback + "?" + url.Values{"state": {par.Get("state")}, "iss": {f.srv.URL}}.Encode()
}

// Every reason that a sign-in can end with has its own series: a reason that is new in the handler must get one in the core, or it
// would be counted as other.
func TestEveryReasonOfASignInHasItsSeries(t *testing.T) {
	src, err := os.ReadFile("signin.go")
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeIssuer(t, true, http.StatusOK)
	ends, _ := signIns(newIssuersSite(t, 0, f).core)
	has := map[string]bool{}
	for e := range ends {
		_, reason, _ := strings.Cut(e, "/")
		has[reason] = true
	}
	n := 0
	for _, re := range []string{`h\.fail(?:Waiting)?\(w, [\w.]+, "(?:login|callback)", "(\w+)"`, `failed\([\w.]+, "(\w+)"\)`, `leftAt\(ctx, "(\w+)"`} {
		for _, m := range regexp.MustCompile(re).FindAllSubmatch(src, -1) {
			n++
			if r := string(m[1]); !has[r] && r != "no_login_issuer" {
				t.Errorf("the reason %q has no series", r)
			}
		}
	}
	if n < 18 {
		t.Fatalf("%d reasons found in the handler: the search no longer fits it", n)
	}
}

// A sign-in is counted when the browser leaves, and once when it ends. The words of the issuer are in no label.
func TestSignInsAreCounted(t *testing.T) {
	f := newFakeIssuer(t, true, http.StatusOK)
	s := newIssuersSite(t, 0, f)
	wantSignIns(t, s.core, "at the start", 0, nil)
	cookie, callback := s.begin(t)
	wantSignIns(t, s.core, "the browser left", 1, nil)
	if code := s.get(callback+"&code=c", cookie).Code; code != http.StatusFound {
		t.Fatalf("callback: %d", code)
	}
	wantSignIns(t, s.core, "signed in", 1, map[string]int64{"ok/": 1})
	cookie, callback = s.begin(t)
	s.get(callback+"&error=alice+is+locked", cookie)
	s.get(callback+"&code=c", cookie)
	wantSignIns(t, s.core, "refused", 2, map[string]int64{"ok/": 1, "refused/issuer_error": 1, "refused/state": 1})
	f.srv.Close()
	if code := s.get(core.PathLogin).Code; code != http.StatusBadGateway {
		t.Fatalf("login at an issuer that is away: %d", code)
	}
	wantSignIns(t, s.core, "the issuer is away", 2, map[string]int64{"ok/": 1, "refused/issuer_error": 1, "refused/state": 1, "issuer/par": 1})
}

// A store that takes no write is counted at each step that writes, and an audit log that takes no record is told apart from it. A
// browser that goes away is neither, and the step that it waited for is counted. That is so only for a call that was cut off: what
// session refused, what the issuer answered and what took longer than a time limit keep their own reason.
func TestWhatStopsASignInIsToldApart(t *testing.T) {
	down := func(s *issuersSite, _ func()) { s.mem.Down.Store(true) }
	hangs := func(s *issuersSite, leave func()) {
		s.fakes[0].before = func(ctx context.Context) { leave(); <-ctx.Done() }
	}
	leavesAtTheRecord := func(s *issuersSite, leave func()) { s.audit.at = leave }
	for name, tc := range map[string]struct {
		login  bool // the login ends the sign-in, else the callback
		forged bool // the callback comes with a binding cookie of nobody
		fault  func(s *issuersSite, leave func())
		limit  time.Duration // a time limit of the request, as a proxy can set one
		want   string
	}{
		"the store at the login":    {login: true, fault: down, want: "unavailable/store"},
		"the store at the callback": {fault: down, want: "unavailable/store"},
		"the write of the session": {fault: func(s *issuersSite, _ func()) {
			s.mem.FailTransactOnce(func(k []byte) bool { return strings.Contains(string(k), "/s/") }, false)
		}, want: "unavailable/store"},
		"the audit log": {fault: func(s *issuersSite, _ func()) { s.audit.fail = true }, want: "unavailable/audit"},
		"the audit log, and the browser goes": {fault: func(s *issuersSite, leave func()) { s.audit.fail, s.audit.at = true, leave },
			want: "unavailable/audit"},
		"the browser goes at the login":                   {login: true, fault: func(_ *issuersSite, leave func()) { leave() }, want: "gone/store"},
		"the browser goes, the issuer hangs at PAR":       {login: true, fault: hangs, want: "gone/par"},
		"the browser goes, the issuer hangs at the token": {fault: hangs, want: "gone/token"},
		"the issuer hangs until a time limit is over": {fault: func(s *issuersSite, _ func()) {
			s.fakes[0].before = func(ctx context.Context) { <-ctx.Done() }
		}, limit: 300 * time.Millisecond, want: "issuer/token"},
		"a refusal of the binding, then the browser goes": {forged: true, fault: leavesAtTheRecord, want: "refused/binding"},
		"an answer of the issuer without a token, then the browser goes": {fault: func(s *issuersSite, leave func()) {
			s.fakes[0].token = []byte(`{"error":"invalid_grant"}`)
			s.audit.at = leave
		}, want: "issuer/token"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newIssuersSite(t, 0, newFakeIssuer(t, true, http.StatusOK))
			path, cookie, started := core.PathLogin, "", int64(0)
			if !tc.login {
				cookie, path = s.begin(t)
				path, started = path+"&code=c", 1
			}
			if tc.forged {
				cookie = "x=y"
			}
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			if tc.limit > 0 {
				var end context.CancelFunc
				ctx, end = context.WithTimeout(ctx, tc.limit)
				defer end()
			}
			tc.fault(s, leave)
			mux := http.NewServeMux()
			s.handler.Register(mux)
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://docs.example.test"+path, nil)
			r.Header.Set("Cookie", cookie)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code < http.StatusBadRequest {
				t.Errorf("answered %d", w.Code)
			}
			wantSignIns(t, s.core, name, started, map[string]int64{tc.want: 1})
			// A session that was made and not given to anybody is taken back, also when nobody waits for the answer.
			for _, k := range s.mem.Keys() {
				if strings.Contains(k, "/s/") {
					t.Errorf("a session is left in the store: %s", k)
				}
			}
		})
	}
}
