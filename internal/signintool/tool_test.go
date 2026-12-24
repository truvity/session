package signintool

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	for _, c := range []struct{ in, gone string }{
		{"Get https://id.example/auth?request_uri=urn:abc123&client_id=x: refused", "abc123"},
		{"waited at https://site.example/_session/callback?code=c0de&state=st4te", "c0de"},
		{"at /logout?id_token_hint=abc", "abc"},
		{"bearer eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln refused", "c2ln"},
		{"cookie __Host-app=s3cretvalue; Path=/", "s3cretvalue"},
		{"the password hunter2 was refused", "hunter2"},
	} {
		if got := Redact(c.in, "hunter2", ""); strings.Contains(got, c.gone) {
			t.Errorf("Redact(%q) = %q: %q is still there", c.in, got, c.gone)
		}
	}
}

func TestReportCode(t *testing.T) {
	var out bytes.Buffer
	r := NewReport(&out, map[string]string{"sign-out": "no sign-out yet"}, "hunter2")
	r.Run("sign-in", func() error { return nil })
	r.Run("sign-out", func() error { t.Fatal("a declared check ran"); return nil })
	if r.Code() != 0 {
		t.Fatalf("a declared BLOCKED fails the run: %d", r.Code())
	}
	r.Run("browser-click", func() error { return blocked("no browser") })
	if r.Code() != 2 {
		t.Fatalf("an undeclared BLOCKED: %d", r.Code())
	}
	r.Run("bearer-token", func() error { return errors.New("hunter2 refused") })
	if r.Code() != 1 || strings.Contains(out.String(), "hunter2") {
		t.Fatalf("code %d, output %s", r.Code(), out.String())
	}
}

func TestProductFile(t *testing.T) {
	t.Setenv("TEST_PERSON_PASSWORD", "from-env")
	ok := "site: https://app.example:443\nissuer: https://id.example/realms/demo\ncookie: __Host-app\napi: /api/x\nidentities:\n  user: {username: a, passwordEnv: TEST_PERSON_PASSWORD}\n"
	c, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if c.Site != "https://app.example" || c.Identities[RoleUser].Password != "from-env" {
		t.Fatalf("parsed: %s %+v", c.Site, c.Identities)
	}
	for _, bad := range []string{
		ok + "unknown: 1\n",
		ok + "blocked: {no-such-check: why}\n",
		strings.Replace(ok, "https://", "http://", 1),
		strings.Replace(ok, "/api/x", "api", 1),
		"site: https://app.example\napi: /x\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("taken: %q", bad)
		}
	}
}

// A site that lets everybody through must fail the smoke test.
func TestSmokeFailsOnAnOpenSite(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	var out bytes.Buffer
	rep := NewReport(&out, nil)
	signedOut(context.Background(), rep, srv.URL, "/api/x", srv.Client().Transport)
	if rep.Code() != 1 || rep.Results[CheckSignedOutAPI] != Fail || rep.Results[CheckSignedOutPage] != Fail {
		t.Fatalf("code %d: %s", rep.Code(), out.String())
	}
}

func TestMimicIsBlocked(t *testing.T) {
	_, err := providerOf(Identity{With: "mimic"}, "https://id.example")
	var b blocked
	if !errors.As(err, &b) {
		t.Fatalf("want blocked, got %v", err)
	}
}
