package signintool

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
)

const testCookie = "__Host-app"

func loginForm(action string) string {
	return `<form id="kc-form-login" action="` + action + `" method="post"></form>`
}

// A password goes to the issuer's origin only: not to a form of another origin, and not from the issuer's form to
// another origin.
func TestPasswordGoesOnlyToTheIssuer(t *testing.T) {
	var posted atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posted.Add(1)
		}
		_, _ = fmt.Fprint(w, loginForm("/take"))
	}))
	defer other.Close()
	var action atomic.Value
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, loginForm(action.Load().(string)))
	}))
	defer issuer.Close()
	to := func(target string) *httptest.Server {
		return httptest.NewTLSServer(http.RedirectHandler(target, http.StatusFound))
	}
	user := Identity{Username: "a", Password: "hunter2"}
	for name, c := range map[string]struct{ redirect, action string }{
		"another origin's form":       {other.URL + "/form", "/x"},
		"the issuer's form, away":     {issuer.URL + "/form", other.URL + "/take"},
		"the issuer's form, to plain": {issuer.URL + "/form", "http://id.example/take"},
	} {
		action.Store(c.action)
		site := to(c.redirect)
		rt := site.Client().Transport
		p := newPerson(context.Background(), site.URL, rt)
		if _, err := signIn(p, &Config{Issuer: issuer.URL, Cookie: testCookie}, user); err == nil {
			t.Errorf("%s: signed in", name)
		}
		site.Close()
	}
	if n := posted.Load(); n != 0 {
		t.Fatalf("the password left the issuer %d times", n)
	}
	// The same rule judges the page and the form that the browser shows.
	for _, c := range []struct{ page, action string }{
		{other.URL, issuer.URL},
		{issuer.URL, other.URL},
		{"http://id.example/", "http://id.example/"},
	} {
		if formOnIssuer(issuer.URL, c.page, c.action) == nil {
			t.Errorf("a form at %s posting to %s is taken", c.page, c.action)
		}
	}
	if err := formOnIssuer("http://127.0.0.1:8080/realms/demo", "http://127.0.0.1:8080/auth", "http://127.0.0.1:8080/login"); err != nil {
		t.Errorf("the stack's own issuer: %v", err)
	}
}

const product = "site: https://app.example\nissuer: https://id.example/realms/demo\ncookie: __Host-app\napi: /api/x\n" +
	"identities:\n  user: {username: a, password: hunter2}\n"

func TestPathsStayOnTheSite(t *testing.T) {
	if _, err := Parse([]byte(product)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{`"@other.example/x"`, `"//other.example/x"`, `"/\\other.example"`, "x"} {
		for name, file := range map[string]string{
			"button.page":    product + "button: {page: " + path + ", selector: '#a', request: /x}\n",
			"button.request": product + "button: {page: /, selector: '#a', request: " + path + "}\n",
			"token.route":    product + "token: {client: c, redirect: 'http://127.0.0.1/cb', route: " + path + "}\n",
			"change":         product + "change: " + path + "\n",
			"api":            strings.Replace(product, "/api/x", path, 1),
		} {
			if _, err := Parse([]byte(file)); err == nil {
				t.Errorf("%s: %s is taken", name, path)
			}
		}
	}
	if _, err := Smoke(context.Background(), &bytes.Buffer{}, "https://site.example", "@other.example/x", Options{}); err == nil {
		t.Error("smoke --api: taken")
	}
}

func TestCredentialsNeedHTTPS(t *testing.T) {
	admin := "backchannel: {url: 'http://id.example', realm: demo, username: admin, password: x}\n"
	for name, file := range map[string]string{
		"issuer":          strings.Replace(product, "https://id.example", "http://id.example", 1),
		"token.issuer":    product + "token: {issuer: 'http://id.example/realms/demo', client: c, redirect: 'http://127.0.0.1/cb'}\n",
		"backchannel.url": product + admin,
	} {
		if _, err := Parse([]byte(file)); err == nil {
			t.Errorf("%s: plain http is taken", name)
		}
	}

	var asked atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	defer other.Close()
	for _, endpoint := range []string{"authorization_endpoint", "token_endpoint"} {
		var issuer *httptest.Server
		issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			m := map[string]string{"authorization_endpoint": issuer.URL + "/auth", "token_endpoint": issuer.URL + "/token"}
			m[endpoint] = other.URL
			_, _ = fmt.Fprintf(w, `{"authorization_endpoint":%q,"token_endpoint":%q}`, m["authorization_endpoint"], m["token_endpoint"])
		}))
		_, err := accessToken(context.Background(), &TokenClient{Issuer: issuer.URL, Client: "c", Redirect: "http://127.0.0.1/cb"},
			Identity{Username: "a", Password: "hunter2"}, issuer.Client().Transport)
		if err == nil || !strings.Contains(err.Error(), endpoint) {
			t.Errorf("%s of another origin: %v", endpoint, err)
		}
		issuer.Close()
	}
	if asked.Load() != 0 {
		t.Error("another origin was asked")
	}
}

func TestClickCountsItsOwnCall(t *testing.T) {
	now := time.Now()
	sent := func(id, url string) *network.EventRequestWillBeSent {
		return &network.EventRequestWillBeSent{RequestID: network.RequestID(id), Request: &network.Request{URL: url, Method: "POST"}}
	}
	got := func(id string, status int64) *network.EventResponseReceived {
		return &network.EventResponseReceived{RequestID: network.RequestID(id), Response: &network.Response{Status: status}}
	}
	run := func(events ...any) (bool, error) {
		c, err := newCalls("https://app.example")
		if err != nil {
			t.Fatal(err)
		}
		c.event(sent("early", "https://app.example/api/links"), now)
		c.forget()
		c.event(got("early", 200), now)
		for _, e := range events {
			c.event(e, now)
		}
		return c.settled("/api/links", now.Add(quiet)), c.judge()
	}
	mine, beacon := sent("1", "https://app.example/api/links"), sent("2", "https://stats.example/api/links")

	if settled, _ := run(beacon, got("2", 200)); settled {
		t.Error("a beacon to another origin is the click's call")
	}
	if settled, _ := run(sent("3", "https://app.example/other"), got("3", 200)); settled {
		t.Error("a call to another path is the click's call")
	}
	if settled, _ := run(mine, got("1", 200), sent("3", "https://app.example/api/more")); settled {
		t.Error("settled with a call pending")
	}
	if _, err := run(mine, got("1", 200), sent("3", "https://app.example/api/more"), got("3", 403)); err == nil {
		t.Error("the second call was refused, and it passed")
	}
	if _, err := run(mine, &network.EventLoadingFailed{RequestID: "1"}); err == nil {
		t.Error("a failed call passed")
	}
	if settled, err := run(mine, got("1", 204)); !settled || err != nil {
		t.Errorf("a good call: %v %v", settled, err)
	}
}

func TestBearerNeedsAClosedRoute(t *testing.T) {
	const token = "aaa.bbb.ccc"
	check := func(admits func(string) bool) error {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !admits(r.Header.Get("Authorization")) {
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))
		defer srv.Close()
		return bearer(context.Background(), srv.URL, "/api/bearer/x", token, srv.Client().Transport)
	}
	if err := check(func(h string) bool { return h == "Bearer "+token }); err != nil {
		t.Errorf("a closed route: %v", err)
	}
	if check(func(string) bool { return true }) == nil {
		t.Error("an open route passes")
	}
	if check(func(h string) bool { return h != "" }) == nil {
		t.Error("a route that takes any token passes")
	}
}

// fakeSite is a site that is its own issuer and admin API.
type fakeSite struct {
	// deadOnReplay refuses a session cookie that comes without the browser's other cookie.
	deadOnReplay bool
	// secondDead refuses every session after the first from the start.
	secondDead bool
	sessions   atomic.Int32
}

func (f *fakeSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	session, err := r.Cookie(testCookie)
	alive := err == nil && (!f.secondDead || session.Value == "s1")
	cookie := func(name, value string, maxAge int) {
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true,
			SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
	}
	if _, err := r.Cookie("__Host-other"); err != nil && f.deadOnReplay {
		alive = false
	}
	switch {
	case r.URL.Path == "/_session/logout":
		if r.Header.Get("X-Requested-With") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		cookie(testCookie, "", -1)
		_ = json.NewEncoder(w).Encode(map[string]string{"logout_url": "https://" + r.Host + "/bye"})
	case r.URL.Path == "/login" && r.Method == http.MethodPost:
		if r.PostFormValue("password") != "hunter2" {
			_, _ = fmt.Fprint(w, loginForm("/login"))
			return
		}
		// A __Host- cookie of the product's own, set first and named before the session's.
		cookie("__Host-other", "1", 0)
		cookie(testCookie, fmt.Sprintf("s%d", f.sessions.Add(1)), 0)
		w.WriteHeader(http.StatusOK)
	case r.URL.Path == "/api/x":
		if !alive {
			w.WriteHeader(http.StatusUnauthorized)
		}
	case r.URL.Path == "/realms/master/protocol/openid-connect/token":
		_, _ = fmt.Fprint(w, `{"access_token":"admin"}`)
	case r.URL.Path == "/admin/realms/demo/users":
		_, _ = fmt.Fprint(w, `[{"id":"u1"}]`)
	case r.URL.Path == "/admin/realms/demo/users/u1/logout":
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/bye":
	case alive:
	case r.URL.Path == "/":
		_, _ = fmt.Fprint(w, loginForm("/login"))
	}
}

func checkFake(t *testing.T, f *fakeSite) string {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Config{Site: srv.URL, Issuer: srv.URL, Cookie: testCookie, API: "/api/x",
		Identities:  map[string]Identity{RoleUser: {Username: "a", Password: "hunter2"}},
		BackChannel: &Admin{URL: srv.URL, Realm: "demo", Username: "admin", Password: "x"}}
	var out bytes.Buffer
	if _, err := Check(context.Background(), &out, c, Options{Transport: Transport{CA: ca}}); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestDeadSessionsNeedALiveOneFirst(t *testing.T) {
	if out := checkFake(t, &fakeSite{deadOnReplay: true}); !strings.Contains(out, "FAIL    old-cookie-dead") {
		t.Errorf("a copy that never worked passes as dead:\n%s", out)
	}
	if out := checkFake(t, &fakeSite{secondDead: true}); !strings.Contains(out, "FAIL    back-channel-logout  (before the logout") {
		t.Errorf("a session that never worked passes as logged out:\n%s", out)
	}
}

func TestSessionCookieByName(t *testing.T) {
	srv := httptest.NewTLSServer(&fakeSite{})
	defer srv.Close()
	p := newPerson(context.Background(), srv.URL, srv.Client().Transport)
	if _, err := signIn(p, &Config{Issuer: srv.URL, Cookie: testCookie}, Identity{Username: "a", Password: "hunter2"}); err != nil {
		t.Fatal(err)
	}
	if ck := p.sessionCookie(testCookie); ck == nil || ck.Name != testCookie {
		t.Fatalf("cookie %v", ck)
	}
}

func TestSmokeLoginRedirect(t *testing.T) {
	for target, good := range map[string]bool{
		"https://id.example/auth?client_id=a&response_type=code": true,
		"https://id.example/auth?client_id=a&request_uri=urn:x":  true,
		"http://id.example/auth?client_id=a&response_type=code":  false,
		"https://www.example/":                false,
		"https://id.example/auth?client_id=a": false,
	} {
		srv := httptest.NewTLSServer(http.RedirectHandler(target, http.StatusFound))
		ca := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if _, err := Smoke(context.Background(), &out, srv.URL, "/api/x", Options{Transport: Transport{CA: ca}}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "PASS    "+smokeLoginRedirect) != good {
			t.Errorf("%s:\n%s", target, out.String())
		}
		srv.Close()
	}
}

func TestYAMLErrorNamesNoValue(t *testing.T) {
	for _, file := range []string{
		"site: https://app.example\nidentities:\n  user: hunter2\n",
		"site: https://app.example\nidentities:\n  user: {username: a, password: *hunter2}\n",
	} {
		_, err := Parse([]byte(file))
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%v", err)
		}
	}
}

func TestNothingPassedIsNotSuccess(t *testing.T) {
	r := NewReport(&bytes.Buffer{}, map[string]string{CheckSignIn: "not yet"})
	r.Run(CheckSignIn, func() error { return nil })
	if r.Code() == 0 {
		t.Fatal("a run where nothing passed exits 0")
	}
}
