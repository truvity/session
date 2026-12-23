package signin_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/truvity/session/core"
)

// The sign-out page (decision 0054): a GET ends nothing, is the same for everybody, cannot be framed, is not cached, and runs
// the one script its CSP names by hash.
func TestTheSignOutPageSignsNobodyOut(t *testing.T) {
	s := newLogoutSite(t, newFakeIssuer(t, true, http.StatusOK))
	id := s.signIn(t, "refresh-1")
	mux := http.NewServeMux()
	s.handler.Register(mux)
	get := func(target string, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "https://docs.example.test"+target, nil)
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	w := get(core.PathSignOut+"?return_to=https%3A%2F%2Fevil.example.test%2F", s.core.CookieName()+"="+id)
	body := w.Body.String()
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	if _, err := s.core.Load(context.Background(), id); err != nil {
		t.Fatalf("the GET ended the session: %v", err)
	}
	if n := len(s.issuer.revocations()); n != 0 {
		t.Fatalf("the GET revoked: %d", n)
	}
	if anonymous := get(core.PathSignOut, ""); anonymous.Code != http.StatusOK || anonymous.Body.String() != body {
		t.Fatalf("the page differs without a session: %d", anonymous.Code)
	}
	if strings.Contains(body, "alice") || strings.Contains(body, "evil.example.test") {
		t.Fatalf("the page says who, or echoes the request:\n%s", body)
	}
	_, rest, ok := strings.Cut(body, "<script>")
	script, _, closed := strings.Cut(rest, "</script>")
	if !ok || !closed || strings.Count(body, "<script") != 1 || strings.Contains(body, "<form") {
		t.Fatalf("one script and no form:\n%s", body)
	}
	sum := sha256.Sum256([]byte(script))
	csp := w.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "';",
		"connect-src 'self'", "form-action 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("no %q in the CSP %q", want, csp)
		}
	}
	for _, want := range []string{`fetch('/_session/logout'`, `'X-Requested-With': 'XMLHttpRequest'`, `method: 'POST'`} {
		if !strings.Contains(script, want) {
			t.Fatalf("no %s in the script", want)
		}
	}
	// The path takes no other method: a POST here is no way to sign out.
	r := httptest.NewRequest(http.MethodPost, "https://docs.example.test"+core.PathSignOut, nil)
	p := httptest.NewRecorder()
	mux.ServeHTTP(p, r)
	if p.Code != http.StatusMethodNotAllowed {
		t.Fatalf("a POST to the page: %d", p.Code)
	}
}

// The page's button makes the logout of S6, whose CSRF rule is as it was: a POST from another site, or without the header, is
// refused and the session stays.
func TestACrossSiteLogoutIsRefused(t *testing.T) {
	s := newLogoutSite(t, newFakeIssuer(t, true, http.StatusOK))
	id := s.signIn(t, "refresh-1")
	for name, h := range map[string]map[string]string{
		"a cross-site form":        {"Origin": "https://evil.example.test", "Sec-Fetch-Site": "cross-site"},
		"a cross-site fetch":       {core.CSRFHeader: core.CSRFValue, "Origin": "https://evil.example.test", "Sec-Fetch-Site": "cross-site"},
		"a sibling host":           {core.CSRFHeader: core.CSRFValue, "Origin": "https://other.example.test", "Sec-Fetch-Site": "same-site"},
		"a same-origin plain form": {"Origin": "https://docs.example.test", "Sec-Fetch-Site": "same-origin"},
		"a null origin":            {core.CSRFHeader: core.CSRFValue, "Origin": "null", "Sec-Fetch-Site": "same-origin"},
	} {
		r := httptest.NewRequest(http.MethodPost, "https://docs.example.test"+core.PathLogout, nil)
		r.Header.Set("Cookie", s.core.CookieName()+"="+id)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.handler.Logout(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s: %d", name, w.Code)
		}
		if _, err := s.core.Load(context.Background(), id); err != nil {
			t.Fatalf("%s ended the session: %v", name, err)
		}
	}
}

// A site of several issuers has the one page too: the logout behind it picks the session's own issuer (decision 0034).
func TestTheSignOutPageOfSeveralIssuers(t *testing.T) {
	s := newIssuersSite(t, 0, twoFakes(t)...)
	w := s.get(core.PathSignOut)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `id="sign-out"`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
