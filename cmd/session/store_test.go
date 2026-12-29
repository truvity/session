package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/jackc/pgx/v5/pgproto3"

	"atoom.id/common/harden"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
)

// Decision 0064: exactly one store; PostgreSQL in the process, whose connection string is a secret; and the store in memory, for a
// developer's local run only.

// parseServe reads the flags of `session serve` as serveContext does.
func parseServe(t *testing.T, args ...string) serveFlags {
	t.Helper()
	var f serveFlags
	fs := newFlagSet("serve")
	commonFlags(fs, &f)
	fs.StringVar(&f.listen, "listen", ":8080", "")
	fs.StringVar(&f.checkGRPC, "check-grpc", ":9001", "")
	fs.StringVar(&f.checkHTTP, "check-http", "", "")
	fs.StringVar(&f.checkNginx, "check-nginx", "", "")
	fs.StringVar(&f.admin, "admin", "127.0.0.1:9090", "")
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return f
}

func wantError(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Fatalf("refused: %v", err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
		t.Fatalf("error %v, want %q", err, want)
	}
}

func TestOneStoreOfFive(t *testing.T) {
	const secret = "postgres://u:hunter2@db.example.test/x" //nolint:gosec // G101: a made-up value the refusal must not repeat
	for _, c := range []struct {
		name string
		args []string
		want string // empty: accepted
	}{
		{"the file", []string{"--postgres-dsn-file", "/run/dsn"}, ""},
		{"the variable", []string{"--postgres-dsn-env", "SESSION_DSN", "--postgres-schema", "docs"}, ""},
		{"memory", []string{"--memory-store-loses-everything"}, ""},
		{"file and variable", []string{"--postgres-dsn-file", "/run/dsn", "--postgres-dsn-env", "D"}, "name one store driver"},
		{"table and PostgreSQL", []string{"--dynamodb-table", "t", "--postgres-dsn-file", "/run/dsn"}, "name one store driver"},
		{"socket and memory", []string{"--store-socket", "/s", "--memory-store-loses-everything"}, "name one store driver"},
		{"a schema with the table", []string{"--dynamodb-table", "t", "--postgres-schema", "x"}, "--postgres-schema belongs"},
		{"a bad schema", []string{"--postgres-dsn-file", "/run/dsn", "--postgres-schema", "No-Such"}, "--postgres-schema:"},
		{"an endpoint with PostgreSQL", []string{"--postgres-dsn-file", "/run/dsn", "--dynamodb-endpoint", "http://x"}, "belongs to --dynamodb-table"},
		{"the string for the name", []string{"--postgres-dsn-env", secret}, "takes the NAME"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := parseServe(t, c.args...)
			err := f.storeChoice()
			wantError(t, err, c.want)
			if err != nil && strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("the error holds the secret: %v", err)
			}
		})
	}
}

func TestTheConnectionStringComesFromAFileOrTheEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(path, []byte("host=db.example.test user=u\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if dsn, err := (serveFlags{postgresDSNFile: path}).postgresDSN(); err != nil || dsn != "host=db.example.test user=u" {
		t.Fatalf("%q %v", dsn, err)
	}
	t.Setenv("SESSION_TEST_DSN_VAR", "host=other.example.test")
	if dsn, err := (serveFlags{postgresDSNEnv: "SESSION_TEST_DSN_VAR"}).postgresDSN(); err != nil || dsn != "host=other.example.test" {
		t.Fatalf("%q %v", dsn, err)
	}
	_, err := (serveFlags{postgresDSNEnv: "SESSION_TEST_DSN_UNSET"}).postgresDSN()
	wantError(t, err, "empty")
	// The string given where the path belongs is not repeated.
	_, err = (serveFlags{postgresDSNFile: "password=hunter2"}).postgresDSN()
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("%v", err)
	}
}

func TestPostgresErrorsHoldNothingOfTheConnectionString(t *testing.T) {
	for _, dsn := range []string{
		"host=127.0.0.1 port=1 user=leakuser password=hunter2 dbname=leakdb sslmode=disable",
		"postgres://leakuser:hunter2@127.0.0.1:1/leakdb?sslmode=disable",
		"postgres://leakuser:hunter2@127.0.0.1:notaport/leakdb",
		"host=127.0.0.1 password=hunter2 pool_max_conns=leakdb",
		"password=hunter2 sslmode=verify-full sslrootcert=/no/such/leakuser",
	} {
		_, err := atoomx.Postgres(context.Background(), atoomx.PostgresOptions{DSN: dsn, CheckOnly: true})
		if err == nil {
			t.Fatalf("%q was accepted", dsn)
		}
		for _, s := range []string{"hunter2", "leakuser", "leakdb", "127.0.0.1"} {
			if strings.Contains(err.Error(), s) {
				t.Fatalf("the error holds %q: %v", s, err)
			}
		}
	}
}

// devFlags are a developer's local run on the store in memory: everything on the loopback.
func devFlags(extra ...string) []string {
	return append([]string{"--memory-store-loses-everything", "--config-dir", "/etc/session", "--audit-stdout",
		"--root-installation", "local/session", "--root-key", "awskms", "--kms-endpoint", "http://127.0.0.1:4599",
		"--listen", "127.0.0.1:8080", "--check-grpc", "127.0.0.2:9001", "--admin", "[::1]:9090"}, extra...)
}

func TestTheStoreInMemoryIsRefusedWhereARealInstallationShows(t *testing.T) {
	for _, v := range realEnvironment {
		t.Setenv(v, "")
	}
	wantError(t, parseServe(t, devFlags()...).checkMemoryStore(), "")
	for _, c := range []struct {
		name  string
		extra []string
		want  string
	}{
		{"a writer", []string{"--audit-stdout=false", "--audit-socket", "/run/emit.sock"}, "without --audit-stdout"},
		{"AppConfig", []string{"--config-dir", "", "--source-appconfig", "a/b/c"}, "--source-appconfig"},
		{"AWS KMS itself", []string{"--kms-endpoint", ""}, "KMS emulator"},
		{"a KMS endpoint elsewhere", []string{"--kms-endpoint", "https://kms.example.test"}, "KMS emulator"},
		{"a root over a socket", []string{"--root-key", "socket", "--key-socket", "/run/key.sock"}, "KMS emulator"},
		{"sign-in paths on every address", []string{"--listen", ":8080"}, "--listen listens beyond"},
		{"a check on every address", []string{"--check-grpc", ":9001"}, "--check-grpc listens beyond"},
		{"an HTTP check on an address", []string{"--check-http", "192.0.2.1:1"}, "--check-http listens beyond"},
		{"the admin on every address", []string{"--admin", "0.0.0.0:9090"}, "--admin listens beyond"},
		{"the name localhost", []string{"--listen", "localhost:8080"}, "--listen listens beyond"},
		{"a KMS endpoint by name", []string{"--kms-endpoint", "http://localhost:4599"}, "KMS emulator"},
	} {
		t.Run(c.name, func(t *testing.T) {
			wantError(t, parseServe(t, devFlags(c.extra...)...).checkMemoryStore(), c.want)
		})
	}
	for _, v := range realEnvironment {
		t.Run(v, func(t *testing.T) {
			t.Setenv(v, "x")
			wantError(t, parseServe(t, devFlags()...).checkMemoryStore(), v+" is set")
		})
	}
}

func TestOnlyServeTakesTheStoreInMemory(t *testing.T) {
	args := []string{"--memory-store-loses-everything", "--config-dir", "/etc/session", "--audit-stdout",
		"--root-installation", "local/session", "--root-key", "awskms"}
	for name, err := range map[string]error{
		"mint":       mint(args, io.Discard),
		"authorizer": authorizer(args),
		"ring":       ring(append([]string{"show"}, args...), io.Discard),
		"site erase": siteErase(append([]string{"--erase-site", "docs"}, args[:4]...), io.Discard, io.Discard),
	} {
		if err == nil || !strings.Contains(err.Error(), "on a developer's machine only") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// startServe runs `session serve` with the flags until the test ends and waits for its health answer at admin.
func startServe(t *testing.T, admin string, logs *lockedBuffer, args []string) (stop func()) {
	t.Helper()
	for _, v := range realEnvironment {
		t.Setenv(v, "")
	}
	t.Setenv("AWS_REGION", "eu-west-1")
	oldProcess, oldHook := hardenProcess, hardenOnSwapLoss
	hardenProcess, hardenOnSwapLoss = func(harden.Options) (harden.Report, error) { return harden.Report{}, nil }, func(func(error)) {}
	oldLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	finished := false
	go func() { done <- serveContext(ctx, args) }()
	stop = func() {
		if finished {
			return
		}
		finished = true
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() {
		stop()
		hardenProcess, hardenOnSwapLoss = oldProcess, oldHook
		slog.SetDefault(oldLog)
	})
	waitFor(t, 30*time.Second, "the service", func() bool {
		select {
		case err := <-done:
			finished = true
			t.Fatalf("serve ended: %v\n%s", err, logs.String())
		default:
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+admin+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
	return stop
}

func TestABrokenSiteDoesNotStopTheStoreInMemory(t *testing.T) {
	const good, bad = "docs.example.test", "wiki.example.test"
	listen, admin := addr(freePort(t)), addr(freePort(t))
	issuer := newSigningIssuer(t, listen, good)
	dir, keyDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	for name, text := range map[string]string{"site-docs.jws": siteFile("docs", good, issuer.srv.URL, ""),
		"site-wiki.jws": "site: wiki\nhost: " + bad + "\nnot-a-key: 1\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	useKMS(t, kmstest.New())
	args := withRoot(t, []string{"--memory-store-loses-everything", "--config-dir", dir, "--key-dir", keyDir, "--audit-stdout",
		"--site", "docs", "--site", "wiki", "--installation", "dev", "--kms-endpoint", "http://127.0.0.1:1", "--listen", listen,
		"--admin", admin, "--check-grpc", ""})
	startServe(t, admin, &lockedBuffer{}, args)
	if res := browse(t, listen, good, "/_session/login"); res.StatusCode != http.StatusFound {
		t.Fatalf("the good site: %d", res.StatusCode)
	}
	if res := browse(t, listen, bad, "/_session/login"); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("the broken site: %d", res.StatusCode)
	}
}

// A developer's run starts with no `session mint` before it and no store beside it: the service makes its generations, says loudly
// that it loses everything, and signs a person in.
func TestServeOnTheStoreInMemory(t *testing.T) {
	const host = "docs.example.test"
	listen, admin := addr(freePort(t)), addr(freePort(t))
	issuer := newSigningIssuer(t, listen, host)
	dir, keyDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "site-docs.jws"), []byte(siteFile("docs", host, issuer.srv.URL, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	useKMS(t, kmstest.New())
	args := withRoot(t, []string{"--memory-store-loses-everything", "--config-dir", dir, "--key-dir", keyDir, "--audit-stdout",
		"--site", "docs", "--kms-endpoint", "http://127.0.0.1:1", "--listen", listen, "--admin", admin, "--check-grpc", ""})
	logs := &lockedBuffer{}
	stop := startServe(t, admin, logs, args)
	if res := browse(t, listen, host, "/_session/login?return_to=%2Fapp"); res.StatusCode != http.StatusFound ||
		!strings.HasPrefix(res.Header.Get("Location"), issuer.srv.URL) {
		t.Fatalf("login: %d %q (the issuer refused: %v)", res.StatusCode, res.Header.Get("Location"), issuer.refused())
	}
	if out := logs.String(); !strings.Contains(out, `"level":"WARN","msg":"THE STORE IS IN MEMORY`) {
		t.Fatalf("no loud start line:\n%s", out)
	}
	stop()
}

// fakePostgres accepts, lets a client log in and never answers a query.
func fakePostgres(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				b := pgproto3.NewBackend(c, c)
				if _, err := b.ReceiveStartupMessage(); err != nil {
					return
				}
				b.Send(&pgproto3.AuthenticationOk{})
				b.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
				b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
				if b.Flush() != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return "postgres://u:x@" + ln.Addr().String() + "/d?sslmode=disable"
}

func TestAServerThatNeverAnswersEndsTheStart(t *testing.T) {
	dsn := fakePostgres(t)
	for _, checkOnly := range []bool{false, true} {
		began := time.Now()
		_, err := atoomx.Postgres(context.Background(), atoomx.PostgresOptions{DSN: dsn, CheckOnly: checkOnly, Wait: time.Second})
		wantError(t, err, "deadline exceeded")
		if d := time.Since(began); d > 30*time.Second {
			t.Fatalf("check only %v: it took %v", checkOnly, d)
		}
	}
}

func TestRingAndSiteEraseMakeNoTables(t *testing.T) {
	prev := openStore
	t.Cleanup(func() { openStore = prev })
	stop := errors.New("the store was asked for")
	var checkOnly []bool
	openStore = func(_ context.Context, _ aws.Config, f serveFlags) (*atoomx.Store, error) {
		checkOnly = append(checkOnly, f.storeCheckOnly)
		return nil, stop
	}
	t.Setenv("AWS_REGION", "eu-west-1")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "site.jws"), []byte(siteFile("docs", "docs.example.test", "https://issuer.example.test", "")), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--config-dir", dir, "--postgres-dsn-env", "D", "--root-installation", "a/b", "--root-key", "awskms"}
	for _, err := range []error{ring(append([]string{"show"}, args...), io.Discard),
		ring(append([]string{"revoke", "--purpose", "identity-header", "--kid", "k"}, args...), io.Discard),
		siteErase([]string{"--config-dir", dir, "--postgres-dsn-env", "D", "--erase-site", "other"}, io.Discard, io.Discard)} {
		if !errors.Is(err, stop) {
			t.Fatal(err)
		}
	}
	if !slices.Equal(checkOnly, []bool{true, true, true}) {
		t.Fatalf("check only: %v", checkOnly)
	}
}

func TestUnexpectedArgumentsAreNotRepeated(t *testing.T) {
	// An unquoted connection string: the flag takes its first word and the rest are arguments.
	args := []string{"--postgres-dsn-env", "host=db.example.test", "user=u", "password=hunter2"}
	for name, err := range map[string]error{
		"serve":      serve(args),
		"authorizer": authorizer(args),
		"mint":       mint(args, io.Discard),
		"ring":       ring(append([]string{"show"}, args...), io.Discard),
		"site erase": siteErase(args, io.Discard, io.Discard),
	} {
		if err == nil || !strings.Contains(err.Error(), "unexpected arguments") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
