package main

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
)

// The one root of an installation in OpenBao's Transit engine (`just test-openbao-root`, hack/openbao-root.sh): the built
// binary on PostgreSQL with --root-key socket --data-keys under-root, over atoom's built OpenBao key driver, one driver for
// `session mint` and one for `session serve`, each with its own token and policy, against a real OpenBao. It runs only with
// SESSION_TEST_OPENBAO_DIR (the script's directory: the binary wrapper, the sockets, the tokens), SESSION_TEST_OPENBAO_ADDR
// and SESSION_TEST_OPENBAO_PG_DSN.
//
// The key cache of 15 minutes is not waited out here, so what happens after it while OpenBao is away is not tested.
func TestSessionWithItsRootInOpenBao(t *testing.T) {
	work, address, dsn := os.Getenv("SESSION_TEST_OPENBAO_DIR"), os.Getenv("SESSION_TEST_OPENBAO_ADDR"),
		os.Getenv("SESSION_TEST_OPENBAO_PG_DSN")
	if work == "" || address == "" || dsn == "" {
		t.Skip("run `just test-openbao-root`: it starts OpenBao, atoom's OpenBao key driver and PostgreSQL")
	}
	bin := filepath.Join(work, "session-run")

	const host = "docs.example.test"
	listen := addr(freePort(t))
	issuer := newSigningIssuer(t, listen, host)
	dir := t.TempDir()
	file := strings.Replace(siteFile("docs", host, issuer.srv.URL, ""), "mode: session", "mode: identity-header", 1)
	if err := os.WriteFile(filepath.Join(dir, "site-docs.jws"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	dsnFile := filepath.Join(dir, "dsn")
	if err := os.WriteFile(dsnFile, []byte(dsn), 0o600); err != nil { //nolint:gosec // G703: a file of the test's own directory
		t.Fatal(err)
	}

	// The flags of one installation: its name, the root installation of the context, the database schema and the key socket.
	flags := func(installation, rootInstallation, schema, socket string) []string {
		return []string{"--config-dir", dir, "--audit-stdout", "--site", "docs", "--installation", installation,
			"--root-installation", rootInstallation, "--root-key", "socket", "--data-keys", "under-root",
			"--postgres-dsn-file", dsnFile, "--postgres-schema", schema, "--key-socket", filepath.Join(work, "run", socket+".sock")}
	}
	const rootA = "test/example-session-a"
	onMint, onServe := flags("a", rootA, "session_a", "mint-a"), flags("a", rootA, "session_a", "serve-a")

	// refused runs a command that has to fail, and to say want.
	refused := func(what, want string, args ...string) {
		t.Helper()
		out, err := runBounded(t, bin, 90*time.Second, args...)
		if err == nil || !strings.Contains(out, want) {
			t.Fatalf("%s: %v, want a failure that says %q\n%s", what, err, want, tail(out, 3000))
		}
		t.Logf("%s: refused: %s", what, lineWith(out, want))
	}
	serveOnce := func(f []string) []string {
		return append([]string{"serve", "--listen", addr(freePort(t)), "--admin", addr(freePort(t)), "--check-grpc", ""}, f...)
	}

	// Server and minter: neither does the other's work on the other's driver.
	refused("mint on the server's driver", "failed site=docs", append([]string{"mint"}, onServe...)...)
	out, err := runSession(bin, append([]string{"mint"}, onMint...)...)
	if err != nil || !strings.Contains(out, "minted site=docs") {
		t.Fatalf("mint: %v\n%s", err, tail(out, 3000))
	}
	refused("serve on the minter's driver", "as ROOT with data_key", serveOnce(onMint)...)

	s := startSessionOn(t, bin, listen, onServe)
	signIn := func() *http.Cookie {
		t.Helper()
		res := browse(t, s.listen, host, core.PathLogin+"?return_to=%2Fapp")
		loc, err := url.Parse(res.Header.Get("Location"))
		if err != nil || res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), issuer.srv.URL+"/auth") {
			t.Fatalf("login: %d %q (the issuer refused: %v)\n%s", res.StatusCode, res.Header.Get("Location"), issuer.refused(), serverSaid(t, s))
		}
		code, state := issuer.authorize(t, loc.Query().Get("request_uri"))
		res = browse(t, s.listen, host, core.PathCallback+"?"+url.Values{"code": {code}, "state": {state}}.Encode(), res.Cookies()...)
		if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/app" {
			t.Fatalf("callback: %d %q (the issuer refused: %v)\n%s", res.StatusCode, res.Header.Get("Location"), issuer.refused(),
				serverSaid(t, s))
		}
		for _, c := range res.Cookies() {
			if c.Name == "__Host-docs" && c.Value != "" {
				return c
			}
		}
		t.Fatalf("the callback set no session cookie: %v\n%s", res.Header.Values("Set-Cookie"), serverSaid(t, s))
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

	// The check redirects a browser with no session, and a sign-in goes through: the client assertion and the identity header are
	// signed with pairs that the minter's driver made and encrypted under the root, and that serve's driver decrypted.
	if res := browse(t, s.check, host, "/check/app/x"); res.StatusCode == http.StatusOK {
		t.Fatal("a request with no session was allowed")
	}
	cookie := signIn()
	allowed(cookie)
	t.Logf("signed in; the key set publishes %d keys", len(mustJWKS(t, s.listen, host).Keys))

	s.stop()
	s = startSessionOn(t, bin, listen, onServe)
	allowed(cookie)

	out, err = runSession(bin, append([]string{"data-keys", "rotate"}, onServe...)...)
	if err != nil || !strings.Contains(out, "rotated site=docs") {
		t.Fatalf("data-keys rotate: %v\n%s", err, tail(out, 3000))
	}
	allowed(cookie)
	allowed(signIn())

	// `session ring show` reads the rings over the server's driver.
	out, err = runSession(bin, append([]string{"ring", "show"}, onServe...)...)
	if err != nil || !strings.Contains(out, "identity-header") || !strings.Contains(out, "active") {
		t.Fatalf("ring show: %v\n%s", err, tail(out, 3000))
	}

	// The second installation mints and serves its own data, on its own keys and schema, and signs a person in. It takes the
	// address of the first one, where the test issuer reads the key set, for that long.
	onMintB, onServeB := flags("b", "test/example-session-b", "session_b", "mint-b"), flags("b", "test/example-session-b", "session_b", "serve-b")
	out, err = runSession(bin, append([]string{"mint"}, onMintB...)...)
	if err != nil || !strings.Contains(out, "minted site=docs") {
		t.Fatalf("mint of installation b: %v\n%s", err, tail(out, 3000))
	}
	s.stop()
	s = startSessionOn(t, bin, listen, onServeB)
	allowed(signIn())
	s.stop()
	s = startSessionOn(t, bin, listen, onServe)

	// What each token may do, asked of OpenBao itself. The policies are what keeps the server from minting, the minter from
	// reading and one installation from the other: these policies do not look at the context.
	policies(t, work, address)

	// The other installation's keys, on this installation's database. With its own --root-installation the marker refuses; with
	// this one's, what the database holds does not open under its keys, and it does not start.
	refused("installation b on a's database", "root installation", serveOnce(flags("b", "test/example-session-b", "session_a", "serve-b"))...)
	refused("installation b with a's root installation on a's database", "failed_precondition: blob",
		serveOnce(flags("b", rootA, "session_a", "serve-b"))...)

	// The context is bound: pairs minted under one --root-installation do not open under another, over the same Transit keys.
	out, err = runSession(bin, append([]string{"mint"}, flags("a", rootA, "session_context", "mint-a")...)...)
	if err != nil {
		t.Fatalf("mint: %v\n%s", err, tail(out, 3000))
	}
	// The server's flags are right in all but that name, and it is the driver's Decrypt that refuses: OpenBao opens a blob only
	// under the associated_data it was made with. The pairs are then none that the server can use, so it does not start.
	blobRefusals := func() int {
		t.Helper()
		b, err := exec.Command(filepath.Join(work, "serve-a-log")).CombinedOutput() //nolint:gosec // G204: the script's own
		if err != nil {
			t.Fatalf("the driver's log: %v", err)
		}
		return strings.Count(string(b), "method=Decrypt code=invalid_argument reason=blob")
	}
	before := blobRefusals()
	refused("serve with another --root-installation than the pairs were minted under", "no active generation",
		serveOnce(flags("a", "test/another-name", "session_context", "serve-a"))...)
	if after := blobRefusals(); after <= before {
		t.Fatalf("the server's key driver refused no Decrypt: %d before, %d after", before, after)
	}

	// OpenBao stopped: what is in memory goes on, nothing is minted, and a server does not start.
	script := func(name string) {
		t.Helper()
		if b, err := exec.Command(filepath.Join(work, name)).CombinedOutput(); err != nil { //nolint:gosec // G204: the script's own
			t.Fatalf("%s: %v\n%s", name, err, b)
		}
	}
	allowed(cookie)
	if said := serverSaid(t, s); strings.Contains(said, dataKeyNotOpened) {
		t.Fatalf("the server's start did not open its data keys, so a sign-in with OpenBao stopped cannot work:\n%s", said)
	}
	script("bao-stop")
	allowed(cookie)
	// This server was started again and has taken no sign-in since: its start opened what one needs (decision 0079).
	allowed(signIn())
	t.Logf("OpenBao stopped: a session in use is still allowed, and a new sign-in goes through")
	// A schema with no pairs yet: on the other one there is nothing left to mint today, and the run does not ask the root.
	refused("mint with OpenBao stopped", "the root layer of the key port did not serve the call",
		append([]string{"mint"}, flags("a", rootA, "session_down", "mint-a")...)...)
	// A server does not start either: it tries again, for two minutes (decision 0070), and listens to nobody meanwhile.
	waiting := launch(t, bin, onServe)
	waitFor(t, 60*time.Second, "a start that waits for OpenBao", func() bool {
		return strings.Contains(waiting.out.String(), "the key store is not available, trying again")
	})
	if got := get(waiting.admin, "/healthz", ""); got == http.StatusOK {
		t.Fatal("a server with no root is healthy")
	}

	script("bao-start")
	waitFor(t, 60*time.Second, "the start that waited", func() bool { return get(waiting.admin, "/healthz", "") == http.StatusOK })
	waiting.stop()
	waitFor(t, 60*time.Second, "a sign-in after OpenBao came back", func() bool {
		return browse(t, s.listen, host, core.PathLogin).StatusCode == http.StatusFound
	})
	allowed(cookie)
	allowed(signIn())
	s.stop()
	s = startSessionOn(t, bin, listen, onServe)
	allowed(cookie)
}

// serverSaid are the warnings, the errors and the refused sign-in paths of the server's log, for a failure to explain itself.
func serverSaid(t *testing.T, s *running) string {
	t.Helper()
	b, err := os.ReadFile(s.log)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, `"level":"WARN"`) || strings.Contains(l, `"level":"ERROR"`) || strings.Contains(l, "sign-in path refused") {
			said = append(said, l)
		}
	}
	return "the server said:\n" + tail(strings.Join(said, "\n"), 4000)
}

// launched is a `serve` that may not be up yet: its admin address, its output and its end.
type launched struct {
	admin string
	out   *lockedOutput
	stop  func()
}

type lockedOutput struct {
	mu sync.Mutex
	b  strings.Builder
}

func (o *lockedOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *lockedOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

func launch(t *testing.T, bin string, flags []string) *launched {
	t.Helper()
	s := &launched{admin: addr(freePort(t)), out: &lockedOutput{}}
	exited := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, append([]string{"serve", "--listen", addr(freePort(t)), "--check-grpc", "", //nolint:gosec // G204: the binary the script built
		"--admin", s.admin}, flags...)...)
	cmd.Stdout, cmd.Stderr = s.out, s.out
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	go func() { _ = cmd.Wait(); close(exited) }()
	s.stop = sync.OnceFunc(func() { cancel(); <-exited })
	t.Cleanup(s.stop)
	return s
}

// policies asks OpenBao with each token of installation a for what it may do and what it may not.
func policies(t *testing.T, work, address string) {
	t.Helper()
	token := func(name string) string {
		b, err := os.ReadFile(filepath.Join(work, "tokens", name)) //nolint:gosec // G304: the script's token file
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	call := func(who, method, path, body string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, address+"/v1/"+path, strings.NewReader(body)) //nolint:gosec // G704: the script's server
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Vault-Token", token(who))
		res, err := http.DefaultClient.Do(req) //nolint:gosec // G704: the script's server
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	const plain = `{"plaintext":"AAAA"}`
	const blob = `{"ciphertext":"vault:v1:AAAA"}`
	// What the server may: a data key (200), and to decrypt, which OpenBao refuses here for the blob and not for the right (400).
	if got := call("serve-a", http.MethodPost, "transit/datakey/plaintext/atoom-data-root-a", `{}`); got != http.StatusOK {
		t.Fatalf("the server's data key: %d", got)
	}
	if got := call("serve-a", http.MethodPost, "transit/decrypt/atoom-root-a", blob); got == http.StatusForbidden {
		t.Fatal("the server may not decrypt")
	}
	if got := call("mint-a", http.MethodPost, "transit/encrypt/atoom-root-a", plain); got != http.StatusOK {
		t.Fatalf("the minter's encrypt: %d", got)
	}
	// Neither token may make a key, change or export one of its own, rewrap under it, or encrypt under a name with no key.
	both := []string{"keys/a-key-not-made", "encrypt/a-key-not-made"}
	for _, key := range []string{"atoom-root-a", "atoom-data-root-a"} {
		both = append(both, "keys/"+key+"/config", "export/encryption-key/"+key, "rewrap/"+key)
	}
	for who, paths := range map[string][]string{
		"serve-a": {"encrypt/atoom-root-a", "encrypt/atoom-data-root-a", "datakey/plaintext/atoom-root-a",
			"decrypt/atoom-root-b", "decrypt/atoom-data-root-b", "datakey/plaintext/atoom-data-root-b"},
		"mint-a": {"decrypt/atoom-root-a", "decrypt/atoom-data-root-a", "encrypt/atoom-data-root-a",
			"datakey/plaintext/atoom-root-a", "datakey/plaintext/atoom-data-root-a", "encrypt/atoom-root-b"},
	} {
		for _, p := range append(paths, both...) {
			method, body := http.MethodPost, plain
			switch {
			case strings.HasPrefix(p, "decrypt/"), strings.HasPrefix(p, "rewrap/"):
				body = blob
			case strings.HasPrefix(p, "export/"):
				method, body = http.MethodGet, ""
			case strings.HasSuffix(p, "/config"):
				body = `{"deletion_allowed":true}`
			}
			if got := call(who, method, "transit/"+p, body); got != http.StatusForbidden {
				t.Fatalf("%s: %s transit/%s: %d, want 403", who, method, p, got)
			}
		}
	}
}

// runBounded is runSession for a command that might not end.
func runBounded(t *testing.T, bin string, limit time.Duration, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: the binary the script built
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("still running after %s: %q\n%s", limit, args, tail(string(out), 3000))
	}
	return string(out), err
}

func lineWith(out, want string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, want) {
			return tail(l, 600)
		}
	}
	return ""
}

func mustJWKS(t *testing.T, listen, host string) *jose.JSONWebKeySet {
	t.Helper()
	set, err := fetchJWKS(listen, host)
	if err != nil {
		t.Fatal(err)
	}
	return set
}
