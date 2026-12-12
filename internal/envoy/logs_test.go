package envoy_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/truvity/session/internal/envoy"
)

// syncBuffer is a log sink that the HTTP server's goroutines and the test can share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// The adapters read the request's headers, which carry the caller's secrets: a bearer token and the session cookie. None of them may
// reach the operational log at any level, on an allowed request or a refused one, through either adapter. The test turns the process
// logger to debug, drives both adapters with distinctive secret values, and looks for those values in everything that was logged.
func TestAdaptersNeverLogHeaderValues(t *testing.T) {
	// Not parallel: it replaces the process logger.
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	s := newSite(t)
	id := s.signIn(t)
	good := s.kit.Token(t, "robot-sub", nil)
	const (
		forgedToken = "forged-secret-token-7c1e9a52"
		otherCookie = "other-cookie-secret-3b8d40f6"
		forgedSID   = "forged-session-id-5e27a1c9"
	)
	// Every value a caller could have put in a header, each one distinctive enough to find by substring. The good token is checked whole
	// and by its signature, the last of its three dot-separated parts.
	secrets := []string{id, good, good[strings.LastIndex(good, ".")+1:], forgedToken, otherCookie, forgedSID}

	cookie := s.core.CookieName()
	type probe struct {
		name    string
		path    string
		headers map[string]string
		grpc    int32
		status  int
	}
	probes := []probe{
		{"an accepted bearer", "/robots/x", map[string]string{"authorization": "Bearer " + good}, int32(codes.OK), http.StatusOK},
		{"a refused bearer", "/robots/x", map[string]string{"authorization": "Bearer " + forgedToken}, int32(codes.PermissionDenied), http.StatusUnauthorized},
		{"a refused bearer beside a session", "/both/x", map[string]string{"authorization": "Bearer " + forgedToken, "cookie": cookie + "=" + id}, int32(codes.PermissionDenied), http.StatusUnauthorized},
		{"a good session", "/app", map[string]string{"cookie": otherCookie[:5] + "=" + otherCookie + "; " + cookie + "=" + id}, int32(codes.OK), http.StatusOK},
		{"an unknown session", "/app", map[string]string{"cookie": cookie + "=" + forgedSID}, int32(codes.PermissionDenied), http.StatusUnauthorized},
		{"a bearer on a browser route", "/api/x", map[string]string{"authorization": "Bearer " + good, "cookie": otherCookie[:5] + "=" + otherCookie}, int32(codes.PermissionDenied), http.StatusUnauthorized},
	}

	g := &envoy.GRPC{Core: s.core}
	srv := httptest.NewServer(&envoy.HTTP{Core: s.core, Prefix: "/check"})
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	for _, p := range probes {
		res, _ := g.Check(context.Background(), checkRequest("GET", p.path, p.headers))
		if got := res.GetStatus().GetCode(); got != p.grpc {
			t.Errorf("gRPC, %s: code %d, want %d: %v", p.name, got, p.grpc, res)
		}

		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/check"+p.path, nil)
		req.Host = "docs.example.test"
		for k, v := range p.headers {
			req.Header.Set(k, v)
		}
		hres, err := client.Do(req)
		if err != nil {
			t.Fatalf("HTTP, %s: %v", p.name, err)
		}
		_ = hres.Body.Close()
		if hres.StatusCode != p.status {
			t.Errorf("HTTP, %s: status %d, want %d", p.name, hres.StatusCode, p.status)
		}
	}

	// The sink is live: a line written the way the adapters would write one is seen, so an empty buffer below is not a dead capture.
	slog.Debug("probe", "marker", "capture-is-live")
	out := logs.String()
	if !strings.Contains(out, "capture-is-live") {
		t.Fatalf("the log capture saw nothing: %q", out)
	}
	for _, secret := range secrets {
		if strings.Contains(out, secret) {
			t.Errorf("the log carries a header value %q:\n%s", secret, out)
		}
	}
}
