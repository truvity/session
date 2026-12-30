package signin_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/session/core"
)

// lostKeys is a sealer whose key store stops answering when lost is set: every call fails as the seal block's adapter marks it.
type lostKeys struct {
	core.Sealer
	lost atomic.Bool
}

func (s *lostKeys) err() error {
	return fmt.Errorf("%w: %w", core.ErrKeyStore, connect.NewError(connect.CodeUnavailable, context.DeadlineExceeded))
}

func (s *lostKeys) Seal(ctx context.Context, p string, aad, plain []byte) ([]byte, error) {
	if s.lost.Load() {
		return nil, s.err()
	}
	return s.Sealer.Seal(ctx, p, aad, plain)
}

func (s *lostKeys) Open(ctx context.Context, p string, aad, sealed []byte) ([]byte, error) {
	if s.lost.Load() {
		return nil, s.err()
	}
	return s.Sealer.Open(ctx, p, aad, sealed)
}

func (s *lostKeys) Mac(ctx context.Context, p string, data []byte) ([]byte, error) {
	if s.lost.Load() {
		return nil, s.err()
	}
	return s.Sealer.Mac(ctx, p, data)
}

// A sign-in, a sign-out and a check that fail for the key store say key_store, in the log and in the counters, and the answer to
// the browser is the one of every 503 (decision 0076).
func TestAKeyStoreThatIsLostIsNotCalledTheStore(t *testing.T) {
	f := newFakeIssuer(t, true, http.StatusOK)
	keys := newTestSigners(t)
	seal := &lostKeys{Sealer: keys.sealer}
	keys.sealer = seal
	c, h, err := newSignInAt(t, f.srv.URL, false, keys)
	if err != nil {
		t.Fatal(err)
	}
	log := &syncLog{}
	h.SetLog(slog.New(slog.NewJSONHandler(log, nil)))
	id, err := c.Create(context.Background(), &core.Record{Subject: "alice", Issuer: f.srv.URL, IDToken: "id", AccessToken: "access"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seal.lost.Store(true)

	answers := func(w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "key") {
			t.Fatalf("the answer: %d %s", w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	h.Login(w, httptest.NewRequest(http.MethodGet, "https://docs.example.test"+core.PathLogin, nil))
	answers(w)
	w = httptest.NewRecorder()
	h.Callback(w, httptest.NewRequest(http.MethodGet, "https://docs.example.test"+core.PathCallback+"?state="+core.NewID(), nil))
	answers(w)
	if ends, _ := signIns(c); ends["unavailable/key_store"] != 2 || ends["unavailable/store"] != 0 {
		t.Fatalf("the ends of the sign-ins: %v", ends)
	}
	for _, step := range []string{"login", "callback"} {
		want := fmt.Sprintf(`"msg":"sign-in path refused","step":%q,"reason":"key_store","status":503,"timeout":true}`, step)
		if !strings.Contains(log.String(), want) {
			t.Fatalf("no line %s in %s", want, log.String())
		}
	}

	r := httptest.NewRequest(http.MethodPost, "https://docs.example.test"+core.PathLogout, nil)
	r.Header.Set(core.CSRFHeader, core.CSRFValue)
	r.Header.Set("Origin", "https://docs.example.test")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Cookie", c.CookieName()+"="+id)
	w = httptest.NewRecorder()
	h.Logout(w, r)
	answers(w)
	if !strings.Contains(log.String(), `"step":"load","reason":"key_store"`) {
		t.Fatalf("the sign-out's line: %s", log.String())
	}

	d := c.Check(context.Background(), core.Request{Method: http.MethodGet, Host: "docs.example.test", Path: "/app",
		Header: http.Header{"Cookie": {c.CookieName() + "=" + id}}})
	if d.Outcome != core.Unavailable || d.Status != http.StatusServiceUnavailable || d.Reason != "key_store" {
		t.Fatalf("the check: %+v", d)
	}
	if n := c.Metrics().Checks("unavailable/key_store"); n != 1 {
		t.Fatalf("checks counted as key_store: %d", n)
	}
}
