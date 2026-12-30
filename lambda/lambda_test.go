// Package lambda_test is the test of session's Lambda functions in AWS's runtime interface emulator: `just test-lambda` builds
// the zips, unpacks them into containers as Lambda lays them out (/var/task and /opt), and runs this test, which is the rest of
// the deployment: a small HTTP API in front of the two functions, and the KMS double. See docs/lambda.md for what an emulator
// does not show.
package lambda_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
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

const siteHost = "app.example.test"

type env struct {
	signin, authorizer string // the invoke URLs of the two emulators
	mint               string // a script that runs `session mint` once
	gateway, kms       string // the addresses this test listens on
}

func need(t *testing.T) env {
	t.Helper()
	e := env{signin: os.Getenv("SESSION_TEST_LAMBDA_SIGNIN"), authorizer: os.Getenv("SESSION_TEST_LAMBDA_AUTHORIZER"),
		mint: os.Getenv("SESSION_TEST_LAMBDA_MINT"), gateway: os.Getenv("SESSION_TEST_LAMBDA_GATEWAY"),
		kms: os.Getenv("SESSION_TEST_LAMBDA_KMS")}
	if e.signin == "" {
		t.Skip("no Lambda emulator: run `just test-lambda` (SESSION_TEST_LAMBDA_SIGNIN is not set)")
	}
	return e
}

func serveOn(t *testing.T, addr string, h http.Handler) {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.Serve(l) }()
	t.Cleanup(func() { _ = s.Close() })
}

// invoke sends an event to a function and returns its answer, or the message of the error it ended with.
func invoke(t *testing.T, fn string, event any) (answer []byte, fnError string) {
	t.Helper()
	b, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Timeout: 60 * time.Second}
	res, err := c.Post(fn, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	answer, err = io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	var e struct {
		ErrorMessage string `json:"errorMessage"`
	}
	if json.Unmarshal(answer, &e) == nil && e.ErrorMessage != "" {
		return nil, e.ErrorMessage
	}
	return answer, ""
}

// httpEvent is an HTTP API event on payload 2.0, as the proxy integration and the authorizer get it.
func httpEvent(method, path string, headers map[string]string, cookies []string) map[string]any {
	u, _ := url.Parse(path)
	h := map[string]string{"host": siteHost}
	for k, v := range headers {
		h[strings.ToLower(k)] = v
	}
	return map[string]any{
		"version": "2.0", "routeKey": "$default", "rawPath": u.EscapedPath(), "rawQueryString": u.RawQuery,
		"headers": h, "cookies": cookies, "isBase64Encoded": false,
		"requestContext": map[string]any{
			"accountId": "111122223333", "apiId": "api123", "domainName": siteHost, "domainPrefix": "app", "requestId": "r1",
			"routeKey": "$default", "stage": "$default", "time": "01/Jan/2026:00:00:00 +0000", "timeEpoch": time.Now().UnixMilli(),
			"http": map[string]any{"method": method, "path": u.Path, "protocol": "HTTP/1.1", "sourceIp": "192.0.2.1", "userAgent": "test"},
		},
	}
}

type response struct {
	StatusCode int               `json:"statusCode"`
	Headers    map[string]string `json:"headers"`
	Cookies    []string          `json:"cookies"`
	Body       string            `json:"body"`
	Base64     bool              `json:"isBase64Encoded"`
}

func (r response) header(name string) string {
	for k, v := range r.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// proxy sends a request to the sign-in function, through the Web Adapter in it.
func proxy(t *testing.T, e env, method, path string, headers map[string]string, cookies []string) response {
	t.Helper()
	answer, fnError := invoke(t, e.signin, httpEvent(method, path, headers, cookies))
	if fnError != "" {
		t.Fatalf("%s %s: the sign-in function failed: %s", method, path, fnError)
	}
	var r response
	if err := json.Unmarshal(answer, &r); err != nil {
		t.Fatalf("%s %s: %v: %s", method, path, err, answer)
	}
	if r.Base64 {
		b, err := base64.StdEncoding.DecodeString(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		r.Body = string(b)
	}
	return r
}

// cookiePairs adds the name=value of each Set-Cookie line to what a browser would send back; an expired one is removed.
func cookiePairs(jar map[string]string, set []string) []string {
	for _, line := range set {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			continue
		}
		if c.MaxAge < 0 || c.Value == "" {
			delete(jar, c.Name)
		} else {
			jar[c.Name] = c.Value
		}
	}
	var out []string
	for n, v := range jar {
		out = append(out, n+"="+v)
	}
	return out
}

func TestSignInAndAuthorizerInTheEmulator(t *testing.T) {
	e := need(t)
	kc := kctest.Need(t)

	k := kmstest.New()
	k.AddRootKey("alias/session/app/root")
	k.AddAgreementKey("alias/session/app/wrapping")
	serveOn(t, e.kms, kmstest.Handler(k))
	if out, err := exec.Command(e.mint).CombinedOutput(); err != nil { //nolint:gosec // G204: the script the recipe wrote
		t.Fatalf("session mint: %v\n%s", err, out)
	}

	// The issuer reads the client's keys at the site's /_session/jwks. The emulator takes one call at a time, and the issuer
	// asks while the function is in the middle of the sign-in, so this API answers from the copy it fetched before, as an API
	// with a cache would.
	var jwks []byte
	serveOn(t, e.gateway, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	person := kctest.Person{Username: "alice", Password: kctest.Password(), Email: "alice@example.com", Groups: []string{"staff"}}
	kc.Realm(t, kctest.RealmSpec{Realm: "lambda", ClientID: "session-app", RedirectURI: "https://" + siteHost + "/_session/callback",
		PostLogoutURI: "https://" + siteHost + "/", JWKSURL: "http://" + e.gateway + "/_session/jwks", People: []kctest.Person{person}})

	// No session: API Gateway's 401.
	noSession := httpEvent("GET", "/app/x", map[string]string{"accept": "text/html", "sec-fetch-mode": "navigate"}, nil)
	noSession["type"], noSession["routeArn"] = "REQUEST", "arn:aws:execute-api:eu-west-1:111122223333:api123/$default/GET/app/x"
	if answer, fnError := invoke(t, e.authorizer, noSession); fnError != "Unauthorized" {
		t.Fatalf("authorizer without a session: error %q, answer %s", fnError, answer)
	}

	keys := proxy(t, e, "GET", "/_session/jwks", nil, nil)
	if keys.StatusCode != http.StatusOK || !strings.Contains(keys.Body, `"keys"`) {
		t.Fatalf("jwks: %d %s", keys.StatusCode, keys.Body)
	}
	jwks = []byte(keys.Body)

	cookies := map[string]string{}
	login := proxy(t, e, "GET", "/_session/login?return_to=%2Fapp%2Fx", nil, nil)
	if login.StatusCode != http.StatusFound {
		t.Fatalf("login: %d %s", login.StatusCode, login.Body)
	}
	sent := cookiePairs(cookies, login.Cookies)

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
	res, err := browser.Get(login.header("Location"))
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

	cb := proxy(t, e, "GET", back.RequestURI(), nil, sent)
	if cb.StatusCode != http.StatusFound || cb.header("Location") != "/app/x" {
		t.Fatalf("callback: %d %q %s", cb.StatusCode, cb.header("Location"), cb.Body)
	}
	sent = cookiePairs(cookies, cb.Cookies)
	if cookies["__Host-app"] == "" {
		t.Fatalf("no session cookie after the callback: %v", cb.Cookies)
	}

	// What an allow carries, in both shapes. The integration's parameter mapping, which is API Gateway's and not run here,
	// overwrites the browser's headers with these keys, so each has to be there, and the identity has to be session's own.
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(jwks, &set); err != nil {
		t.Fatal(err)
	}
	allowed := func(shape string, context map[string]any) {
		t.Helper()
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
	withOwn := append([]string{"theme=dark"}, sent...)

	// The HTTP API's authorizer, payload 2.0.
	check := func(cookies []string) (map[string]any, string) {
		ev := httpEvent("GET", "/api/x", map[string]string{"x-session-identity": "forged"}, cookies)
		ev["type"], ev["routeArn"] = "REQUEST", "arn:aws:execute-api:eu-west-1:111122223333:api123/$default/GET/api/x"
		answer, fnError := invoke(t, e.authorizer, ev)
		var out map[string]any
		if fnError == "" {
			if err := json.Unmarshal(answer, &out); err != nil {
				t.Fatalf("%v: %s", err, answer)
			}
		}
		return out, fnError
	}
	out, fnError := check(withOwn)
	allowContext, _ := out["context"].(map[string]any)
	if fnError != "" || out["isAuthorized"] != true {
		t.Fatalf("authorizer with a session: %v %q", out, fnError)
	}
	allowed("HTTP API", allowContext)

	// The REST API's REQUEST authorizer.
	answer, fnError := invoke(t, e.authorizer, map[string]any{
		"type": "REQUEST", "methodArn": "arn:aws:execute-api:eu-west-1:111122223333:api123/prod/GET/api/x", "path": "/api/x",
		"httpMethod": "GET", "headers": map[string]string{"Host": siteHost, "Cookie": strings.Join(withOwn, "; "), "X-Session-Identity": "forged"},
		"requestContext": map[string]any{"stage": "prod", "httpMethod": "GET"},
	})
	var rest struct {
		PrincipalID    string         `json:"principalId"`
		Context        map[string]any `json:"context"`
		PolicyDocument struct {
			Statement []struct{ Effect string }
		} `json:"policyDocument"`
	}
	if fnError != "" || json.Unmarshal(answer, &rest) != nil || len(rest.PolicyDocument.Statement) != 1 ||
		rest.PolicyDocument.Statement[0].Effect != "Allow" || rest.PrincipalID == "" || rest.PrincipalID != rest.Context["subject"] {
		t.Fatalf("REST authorizer with a session: %s %q", answer, fnError)
	}
	allowed("REST API", rest.Context)

	// The logout, then the same cookie is no session.
	out2 := proxy(t, e, "POST", "/_session/logout", map[string]string{"x-requested-with": "XMLHttpRequest",
		"origin": "https://" + siteHost, "accept": "application/json"}, sent)
	if out2.StatusCode != http.StatusOK {
		t.Fatalf("logout: %d %s", out2.StatusCode, out2.Body)
	}
	if out, fnError := check(sent); fnError != "Unauthorized" {
		t.Fatalf("authorizer after the logout: %v %q", out, fnError)
	}
}
