package exchange_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/exchange"
)

// A refresh that fails for a while is told apart from a refusal and from a fault (decision 0083).
func TestWhichRefreshFailuresAreTemporary(t *testing.T) {
	const marker = "body-of-the-answer"
	cases := []struct {
		name      string
		status    int
		body      string
		temporary bool
		refused   string
	}{
		{"429", 429, marker, true, ""},
		{"429 with an OAuth error", 429, `{"error":"temporarily_unavailable"}`, true, ""},
		{"429 that says invalid_grant", 429, `{"error":"invalid_grant"}`, true, ""},
		{"500", 500, marker, true, ""},
		{"502", 502, marker, true, ""},
		{"503 with an OAuth error", 503, `{"error":"invalid_grant"}`, true, ""},
		{"599", 599, ``, true, ""},
		{"invalid_grant", 400, `{"error":"invalid_grant"}`, false, "invalid_grant"},
		{"invalid_client", 401, `{"error":"invalid_client"}`, false, "invalid_client"},
		{"a 4xx without a code", 400, marker, false, ""},
		{"not JSON", 200, marker, false, ""},
		{"no token", 200, `{"token_type":"Bearer"}`, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _, _ := newClient(t, &endpoint{status: tc.status, body: tc.body})
			_, err := c.Refresh(context.Background(), "rt-secret")
			if err == nil {
				t.Fatal("accepted")
			}
			var temp *core.TemporaryError
			var refused *core.RefusedError
			if got := errors.As(err, &temp); got != tc.temporary {
				t.Fatalf("temporary %v: %v", got, err)
			}
			if got := errors.As(err, &refused); got != (tc.refused != "") || got && refused.Code != tc.refused {
				t.Fatalf("refused %v: %v", got, err)
			}
			if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "rt-secret") {
				t.Fatalf("the error holds what it must not: %v", err)
			}
		})
	}
}

// A 429 is never a refusal, in no call: an exchange, a delegated one included, at a rate-limited issuer is an outage. Only a
// refresh has temporary failures (decision 0083).
func TestAnExchangeHasNoTemporaryFailure(t *testing.T) {
	e := &endpoint{status: 429, body: `{"error":"slow_down"}`}
	srv := e.start(t)
	c, err := exchange.New(context.Background(), exchange.Options{Issuer: srv.URL, ClientID: "c", Asserter: &asserter{},
		ActorToken: func() (string, error) { return "actor", nil }})
	if err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func(context.Context, string, string) (core.Token, error){
		"exchange": c.Exchange, "delegated": c.Delegate,
	} {
		_, err := call(context.Background(), "s", "billing")
		var temp *core.TemporaryError
		var refused *core.RefusedError
		if err == nil || errors.As(err, &temp) || errors.As(err, &refused) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

// An answer that is cut off is no answer: temporary, whatever its status says.
func TestACutOffAnswerIsTemporary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_`))
	}))
	defer srv.Close()
	c, err := exchange.New(context.Background(), exchange.Options{
		Issuer: srv.URL, TokenURL: srv.URL + "/token", ClientID: "c", Asserter: &asserter{}})
	if err != nil {
		t.Fatal(err)
	}
	var temp *core.TemporaryError
	if _, err := c.Refresh(context.Background(), "rt"); !errors.As(err, &temp) {
		t.Fatalf("error %v", err)
	}
}

// lateKey makes its assertion only when the time of the call has ended.
type lateKey struct{}

func (lateKey) ClientAssertion(ctx context.Context, _, _ string, _ time.Time) (string, error) {
	<-ctx.Done()
	return "assertion", nil
}

// An assertion that is ready only as the call's time ends: nothing was sent, so it is not the issuer's temporary failure.
func TestAnAssertionThatComesTooLateIsNotTemporary(t *testing.T) {
	c, err := exchange.New(context.Background(), exchange.Options{ //nolint:gosec // G101: a test address, no credential
		Issuer: "http://127.0.0.1:1", TokenURL: "http://127.0.0.1:1/token", ClientID: "c", Asserter: lateKey{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var temp *core.TemporaryError
	if _, err := c.Refresh(ctx, "rt"); err == nil || errors.As(err, &temp) {
		t.Fatalf("error %v", err)
	}
}

func TestTheRetryAfterOfARefresh(t *testing.T) {
	date := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(http.TimeFormat) }
	for name, tc := range map[string]struct {
		header string
		has    bool
		min    time.Duration
		max    time.Duration
	}{
		"missing":     {"", false, 0, 0},
		"zero":        {"0", true, 0, 0},
		"seconds":     {"5", true, 5 * time.Second, 5 * time.Second},
		"negative":    {"-5", false, 0, 0},
		"huge":        {"999999999999999999999999", true, 24 * time.Hour, 24 * time.Hour},
		"huge enough": {"9999999999", true, 24 * time.Hour, 24 * time.Hour},
		"a date":      {date(time.Minute), true, 50 * time.Second, time.Minute},
		"a past date": {date(-time.Hour), true, 0, 0},
		"rubbish":     {"soon", false, 0, 0},
		"a fraction":  {"1.5", false, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := &endpoint{status: 503}
			if tc.header != "" {
				e.header = http.Header{"Retry-After": {tc.header}}
			}
			c, _, _ := newClient(t, e)
			_, err := c.Refresh(context.Background(), "rt")
			var temp *core.TemporaryError
			if !errors.As(err, &temp) {
				t.Fatalf("error %v", err)
			}
			if temp.HasRetryAfter != tc.has || temp.RetryAfter < tc.min || temp.RetryAfter > tc.max {
				t.Fatalf("%q: %v %v", tc.header, temp.HasRetryAfter, temp.RetryAfter)
			}
		})
	}
}

// hanging is a token endpoint that does not answer until release is closed.
type hanging struct{ release chan struct{} }

func (h *hanging) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-h.release }))
	t.Cleanup(srv.Close)
	return srv.URL
}

type noKey struct{}

func (noKey) ClientAssertion(context.Context, string, string, time.Time) (string, error) {
	return "", errors.New("key driver down")
}

// No answer and a timeout are temporary; a client assertion that cannot be made is not.
func TestARefreshWithoutAnAnswer(t *testing.T) {
	gone, err := exchange.New(context.Background(), exchange.Options{ //nolint:gosec // G101: a test address, no credential
		Issuer: "http://127.0.0.1:1", TokenURL: "http://127.0.0.1:1/token", ClientID: "c", Asserter: &asserter{}})
	if err != nil {
		t.Fatal(err)
	}
	var temp *core.TemporaryError
	if _, err := gone.Refresh(context.Background(), "rt"); !errors.As(err, &temp) {
		t.Fatalf("no connection: %v", err)
	}
	hang := make(chan struct{})
	srv := (&hanging{hang}).start(t)
	defer close(hang)
	slow, err := exchange.New(context.Background(), exchange.Options{
		Issuer: srv, TokenURL: srv + "/token", ClientID: "c", Asserter: &asserter{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	temp = nil
	if _, err := slow.Refresh(ctx, "rt"); !errors.As(err, &temp) {
		t.Fatalf("a timeout: %v", err)
	}
	unsigned, err := exchange.New(context.Background(), exchange.Options{
		Issuer: srv, TokenURL: srv + "/token", ClientID: "c", Asserter: noKey{}})
	if err != nil {
		t.Fatal(err)
	}
	temp = nil
	if _, err := unsigned.Refresh(context.Background(), "rt"); err == nil || errors.As(err, &temp) {
		t.Fatalf("no assertion: %v", err)
	}
}
