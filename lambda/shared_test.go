package lambda_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/kctest"
	"github.com/truvity/session/internal/kmstest"
)

// checkHTTPAPI asks an authorizer function about GET /api/x with the cookies, as an HTTP API does on payload 2.0; the request
// carries an identity header of the caller's own, which the answer's replaces.
func checkHTTPAPI(t *testing.T, authorizer string, cookies []string) (map[string]any, string) {
	t.Helper()
	ev := httpEvent("GET", "/api/x", map[string]string{"x-session-identity": "forged"}, cookies)
	ev["type"], ev["routeArn"] = "REQUEST", "arn:aws:execute-api:eu-west-1:111122223333:api123/$default/GET/api/x"
	answer, fnError := invoke(t, authorizer, ev)
	var out map[string]any
	if fnError == "" {
		if err := json.Unmarshal(answer, &out); err != nil {
			t.Fatalf("%v: %s", err, answer)
		}
	}
	return out, fnError
}

// assertIdentity checks the context of an allow on a route of mode identity-header: every key the parameter mapping reads is
// there, and the identity is session's own, signed by a key of jwks.
func assertIdentity(t *testing.T, shape string, context map[string]any, jwks []byte, person kctest.Person) {
	t.Helper()
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(jwks, &set); err != nil {
		t.Fatal(err)
	}
	value := func(key string) string {
		t.Helper()
		v, ok := context[key].(string)
		if !ok {
			t.Fatalf("%s: the context has no string %q: %v", shape, key, context)
		}
		return v
	}
	subject, identity := value("subject"), value("identity")
	if subject == "" || identity == "" {
		t.Fatalf("%s: an empty subject or identity: %v", shape, context)
	}
	if v := value("authorization"); v != "" {
		t.Fatalf("%s: a token on a route that exchanges none: %q", shape, v)
	}
	if v := value("cookie"); v != "theme=dark" {
		t.Fatalf("%s: the site's cookies are %q", shape, v)
	}
	jws, err := jose.ParseSignedCompact(identity, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("%s: the identity is no JWS: %v", shape, err)
	}
	head := jws.Signatures[0].Protected
	keys := set.Key(head.KeyID)
	if len(keys) != 1 || head.ExtraHeaders["typ"] != core.IdentityType {
		t.Fatalf("%s: the identity's kid %q and typ %v", shape, head.KeyID, head.ExtraHeaders["typ"])
	}
	payload, err := jws.Verify(keys[0])
	if err != nil {
		t.Fatalf("%s: the identity is not signed by the site's key: %v", shape, err)
	}
	var claims struct {
		Iss, Aud, Sub, Email string
		Exp                  int64
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Iss != "https://"+siteHost || claims.Aud != "product" || claims.Sub != subject || claims.Email != person.Email ||
		claims.Exp <= time.Now().Unix() {
		t.Fatalf("%s: the identity's claims %s", shape, payload)
	}
}

// sharedStack is one `session serve` in a container and one authorizer in the emulator, on one table and one set of keys, as the
// recipe wrote it.
type sharedStack struct {
	Mode, Name, Mint, Serve, URL, Admin, Authorizer string
}

func script(t *testing.T, path string, args ...string) ([]byte, error) {
	t.Helper()
	return exec.Command(path, args...).CombinedOutput() //nolint:gosec // G204: a script the recipe wrote
}

// The shape of a first run: `session serve` signs people in and out, the authorizer checks, on one store and one set of keys, in
// both data key modes.
func TestServeInAContainerAndTheAuthorizerInTheEmulator(t *testing.T) {
	file := os.Getenv("SESSION_TEST_LAMBDA_SHARED")
	if file == "" {
		t.Skip("no Lambda emulator: run `just test-lambda` (SESSION_TEST_LAMBDA_SHARED is not set)")
	}
	f, err := os.Open(file) //nolint:gosec // G304: a file the recipe wrote
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var stacks []sharedStack
	for d := json.NewDecoder(f); d.More(); {
		var s sharedStack
		if err := d.Decode(&s); err != nil {
			t.Fatal(err)
		}
		stacks = append(stacks, s)
	}
	if len(stacks) != 2 {
		t.Fatalf("%d stacks, want one for each data key mode", len(stacks))
	}
	for _, s := range stacks {
		t.Run(s.Mode, func(t *testing.T) { shared(t, s) })
	}
}

func shared(t *testing.T, s sharedStack) {
	kc := kctest.Need(t)
	k := kmstest.New()
	k.AddRootKey("alias/session/app/root")
	k.AddAgreementKey("alias/session/app/wrapping")
	serveOn(t, os.Getenv("SESSION_TEST_LAMBDA_KMS"), kmstest.Handler(k))

	person := kctest.Person{Username: "alice", Password: kctest.Password(), Email: "alice@example.com", Groups: []string{"staff"}}
	kc.Realm(t, kctest.RealmSpec{Realm: "lambda-" + s.Mode, ClientID: "session-app", RedirectURI: "https://" + siteHost + "/_session/callback",
		PostLogoutURI: "https://" + siteHost + "/", JWKSURL: s.URL + "/_session/jwks", People: []kctest.Person{person}})

	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", s.Name).CombinedOutput() //nolint:gosec // G204: the recipe's name
			t.Logf("serve:\n%s", out)
		}
		_ = exec.Command("docker", "rm", "-f", "-v", s.Name).Run() //nolint:gosec // G204: the recipe's name
	})
	// Under the root, also the order in which a server comes first, as one that a platform starts again and again would: it writes
	// the item that says so, ends because no pair is made yet, and starts after `mint`.
	if s.Mode == "under-root" {
		if out, err := script(t, s.Serve, "--rm"); err == nil || !strings.Contains(string(out), "session mint") {
			t.Fatalf("serve before mint: %v\n%s", err, out)
		}
	}
	if out, err := script(t, s.Mint); err != nil {
		t.Fatalf("session mint: %v\n%s", err, out)
	}
	if out, err := script(t, s.Serve, "-d", "--name", s.Name); err != nil {
		t.Fatalf("session serve: %v\n%s", err, out)
	}

	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	up := false
	for end := time.Now().Add(60 * time.Second); !up && time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if res, err := client.Get(s.Admin + "/healthz"); err == nil { //nolint:noctx // a probe
			_ = res.Body.Close()
			up = res.StatusCode == http.StatusOK
		}
	}
	if !up {
		t.Fatal("session serve did not come up")
	}

	cookies := map[string]string{}
	// ask sends a request to serve as the site's host, with the cookies, and keeps what it sets.
	ask := func(method, path string, headers map[string]string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, s.URL+path, nil) //nolint:noctx // a test
		if err != nil {
			t.Fatal(err)
		}
		req.Host = siteHost
		for name, v := range headers {
			req.Header.Set(name, v)
		}
		if held := cookiePairs(cookies, nil); len(held) > 0 {
			req.Header.Set("Cookie", strings.Join(held, "; "))
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		cookiePairs(cookies, res.Header.Values("Set-Cookie"))
		return res, string(body)
	}

	login, body := ask("GET", "/_session/login?return_to=%2Fapp%2Fx", nil)
	if login.StatusCode != http.StatusFound {
		t.Fatalf("login: %d %s", login.StatusCode, body)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar, Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == siteHost {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	res, err := browser.Get(login.Header.Get("Location")) //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	res, err = kctest.SignIn(browser, res, person)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	back, err := res.Location()
	if err != nil || back.Host != siteHost || back.Path != "/_session/callback" {
		t.Fatalf("after the login form: %d %v %v", res.StatusCode, back, err)
	}
	cb, body := ask("GET", back.RequestURI(), nil)
	if cb.StatusCode != http.StatusFound || cb.Header.Get("Location") != "/app/x" || cookies["__Host-app"] == "" {
		t.Fatalf("callback: %d %q %s", cb.StatusCode, cb.Header.Get("Location"), body)
	}
	sent := cookiePairs(cookies, nil)

	// The keys that apps read are serve's; the authorizer's identity header verifies under one of them.
	keys, jwks := ask("GET", "/_session/jwks", nil)
	if keys.StatusCode != http.StatusOK {
		t.Fatalf("jwks: %d %s", keys.StatusCode, jwks)
	}
	out, fnError := checkHTTPAPI(t, s.Authorizer, append([]string{"theme=dark"}, sent...))
	context, _ := out["context"].(map[string]any)
	if fnError != "" || out["isAuthorized"] != true {
		t.Fatalf("authorizer with a session: %v %q", out, fnError)
	}
	assertIdentity(t, s.Mode, context, []byte(jwks), person)

	logout, body := ask("POST", "/_session/logout", map[string]string{"x-requested-with": "XMLHttpRequest",
		"origin": "https://" + siteHost, "accept": "application/json"})
	if logout.StatusCode != http.StatusOK {
		t.Fatalf("logout: %d %s", logout.StatusCode, body)
	}
	if out, fnError := checkHTTPAPI(t, s.Authorizer, sent); fnError != "Unauthorized" {
		t.Fatalf("authorizer after the logout: %v %q", out, fnError)
	}
}
