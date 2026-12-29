package main

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
)

// The binary on PostgreSQL (`just test-socket-drivers`): `session mint` and then `session serve`, once on atoom's store-postgres thin
// main and once on atoom's store/postgres linked into the binary (decision 0064), over a PostgreSQL server and on its key/software thin main with the lab root, each on a UNIX socket. A person signs in at a test
// issuer, a protected request is allowed, the database is stopped (503, never an allow) and started again, and the minter and the
// service each fail on the other's key driver. It runs only with SESSION_TEST_PG_STORE_SOCKET, SESSION_TEST_KEY_SOCKET (the
// service's: the root with decrypt only), SESSION_TEST_MINT_SOCKET (the minter's: encrypt only), SESSION_TEST_SESSION_BIN,
// SESSION_TEST_PG_STOP and SESSION_TEST_PG_START (commands that stop and start the database). The in-process run also needs
// SESSION_TEST_PG_DSN, a connection string of the same server.
func TestSessionOnPostgres(t *testing.T) {
	storeSock, keySock := os.Getenv("SESSION_TEST_PG_STORE_SOCKET"), os.Getenv("SESSION_TEST_KEY_SOCKET")
	mintSock, bin := os.Getenv("SESSION_TEST_MINT_SOCKET"), os.Getenv("SESSION_TEST_SESSION_BIN")
	stopDB, startDB := os.Getenv("SESSION_TEST_PG_STOP"), os.Getenv("SESSION_TEST_PG_START")
	dsn := os.Getenv("SESSION_TEST_PG_DSN")
	if storeSock == "" || keySock == "" || mintSock == "" || bin == "" || stopDB == "" || startDB == "" || dsn == "" {
		t.Skip("run `just test-socket-drivers`: it starts PostgreSQL, atoom's store-postgres and key-software, and builds the binary")
	}
	dsnFile := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(dsnFile, []byte(dsn), 0o600); err != nil { //nolint:gosec // G703: a file of the test's own directory
		t.Fatal(err)
	}
	for name, store := range map[string][]string{
		"socket":     {"--store-socket", storeSock},
		"in-process": {"--postgres-dsn-file", dsnFile, "--postgres-schema", "session_in_process"},
	} {
		t.Run(name, func(t *testing.T) { sessionOnPostgres(t, bin, keySock, mintSock, stopDB, startDB, store) })
	}
}

func sessionOnPostgres(t *testing.T, bin, keySock, mintSock, stopDB, startDB string, store []string) {
	t.Helper()
	const host = "docs.example.test"
	listen := addr(freePort(t))
	issuer := newSigningIssuer(t, listen, host)
	dir := t.TempDir()
	file := strings.Replace(siteFile("docs", host, issuer.srv.URL, ""), "mode: session", "mode: identity-header", 1)
	if err := os.WriteFile(filepath.Join(dir, "site-docs.jws"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_REGION", "eu-west-1")
	flags := []string{"--config-dir", dir, "--audit-stdout", "--site", "docs", "--installation", "pg",
		"--root-installation", "devel/shared-session-pg", "--root-key", "socket"}
	flags = append(flags, store...)
	onMint, onServe := append(flags, "--key-socket", mintSock), append(flags[:len(flags):len(flags)], "--key-socket", keySock)

	// The split (decision 0052): the service's key driver only decrypts under the root, so nothing can be minted on it.
	if out, err := runSession(bin, append([]string{"mint"}, onServe...)...); err == nil || !strings.Contains(out, "failed site=docs") {
		t.Fatalf("mint on the service's key driver: %v\n%s", err, out)
	}
	out, err := runSession(bin, append([]string{"mint"}, onMint...)...)
	if err != nil || !strings.Contains(out, "minted site=docs") {
		t.Fatalf("mint: %v\n%s", err, out)
	}
	// And the minter's holds the root alone: the service does not start on it.
	if out, err := runSession(bin, append([]string{"serve", "--listen", addr(freePort(t)), "--admin", addr(freePort(t)),
		"--check-grpc", ""}, onMint...)...); err == nil || !strings.Contains(out, "wrapping-pg") {
		t.Fatalf("serve on the minter's key driver: %v\n%s", err, tail(out, 3000))
	}

	s := startSessionOn(t, bin, listen, onServe)
	signIn := func() *http.Cookie {
		t.Helper()
		res := browse(t, s.listen, host, core.PathLogin+"?return_to=%2Fapp")
		loc, err := url.Parse(res.Header.Get("Location"))
		if err != nil || res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), issuer.srv.URL+"/auth") {
			t.Fatalf("login: %d %q (the issuer refused: %v)", res.StatusCode, res.Header.Get("Location"), issuer.refused())
		}
		code, state := issuer.authorize(t, loc.Query().Get("request_uri"))
		res = browse(t, s.listen, host, core.PathCallback+"?"+url.Values{"code": {code}, "state": {state}}.Encode(), res.Cookies()...)
		if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/app" {
			t.Fatalf("callback: %d %q (the issuer refused: %v)", res.StatusCode, res.Header.Get("Location"), issuer.refused())
		}
		for _, c := range res.Cookies() {
			if c.Name == "__Host-docs" && c.Value != "" {
				return c
			}
		}
		t.Fatalf("the callback set no session cookie: %v", res.Header.Values("Set-Cookie"))
		return nil
	}
	check := func(cookies ...*http.Cookie) *http.Response {
		t.Helper()
		return browse(t, s.check, host, "/check/app/x", cookies...)
	}
	allowed := func(c *http.Cookie) {
		t.Helper()
		res := check(c)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("the check of a signed-in request: %d", res.StatusCode)
		}
		set, err := fetchJWKS(s.listen, host)
		if err != nil {
			t.Fatal(err)
		}
		jws, err := jose.ParseSignedCompact(res.Header.Get(core.IdentityHeader), []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatalf("the identity header: %v", err)
		}
		keys := set.Key(jws.Signatures[0].Header.KeyID)
		if len(keys) != 1 {
			t.Fatalf("the key of the identity header is not published: %v", kids(set))
		}
		if _, err := jws.Verify(keys[0].Public()); err != nil {
			t.Fatalf("the identity header does not verify: %v", err)
		}
	}

	cookie := signIn()
	allowed(cookie)
	if res := check(); res.StatusCode == http.StatusOK {
		t.Fatal("a request with no session was allowed")
	}

	sh := func(command string) {
		t.Helper()
		if b, err := exec.Command("sh", "-c", command).CombinedOutput(); err != nil { //nolint:gosec // G204: the recipe's own command
			t.Fatalf("%s: %v\n%s", command, err, b)
		}
	}
	sh(stopDB)
	for range 5 {
		if res := check(cookie); res.StatusCode != http.StatusServiceUnavailable || res.Header.Get(core.IdentityHeader) != "" {
			t.Fatalf("the check with the database stopped: %d, want 503 and no identity header", res.StatusCode)
		}
	}
	if res := browse(t, s.listen, host, core.PathLogin); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a sign-in with the database stopped: %d, want 503", res.StatusCode)
	}
	sh(startDB)
	// The service and the store driver are the same processes: they reach the database again by themselves.
	waitFor(t, 60*time.Second, "the check after the database came back", func() bool {
		res := check(cookie)
		if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("a signed-in request while the database comes back: %d", res.StatusCode)
		}
		return res.StatusCode == http.StatusOK
	})
	allowed(cookie)
	allowed(signIn())

	// A restart of the service: the session, the rings and the wrapping key are all outside the process.
	s.stop()
	s = startSessionOn(t, bin, listen, onServe)
	allowed(cookie)
}

// browse is one GET at the address for the host, with the cookies, following no redirect; the answer's body is read and closed.
func browse(t *testing.T, address, host, path string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+address+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for _, c := range cookies {
		req.Header.Add("Cookie", c.Name+"="+c.Value)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 10 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res
}
