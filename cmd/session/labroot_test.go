package main

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/go-jose/go-jose/v4"

	"atoom.id/key/awskms"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
)

// Decision 0065: atoom's lab root, a file in --key-dir, as the root of a developer's local run on the store in memory, and of nothing
// else.

// labFlags are a developer's local run on the lab root: no KMS, everything on the loopback.
func labFlags(extra ...string) []string {
	return append([]string{"--memory-store-loses-everything", "--config-dir", "/etc/session", "--audit-stdout", "--key-dir", "/var/keys",
		"--root-installation", "local/session", "--root-key", "lab", "--listen", "127.0.0.1:8080", "--check-grpc", "127.0.0.2:9001",
		"--admin", "[::1]:9090"}, extra...)
}

func TestTheLabRootIsRefusedWithEveryOtherStoreAndCommand(t *testing.T) {
	for _, v := range realEnvironment {
		t.Setenv(v, "")
	}
	const only = "--root-key lab is for a developer's local run only"
	stores := map[string][]string{
		"DynamoDB":                 {"--dynamodb-table", "t"},
		"a store over a socket":    {"--store-socket", "/run/store.sock"},
		"PostgreSQL from a file":   {"--postgres-dsn-file", "/run/dsn"},
		"PostgreSQL from variable": {"--postgres-dsn-env", "D"},
	}
	opened := openStore
	t.Cleanup(func() { openStore = opened })
	openStore = func(context.Context, aws.Config, serveFlags) (*atoomx.Store, error) {
		t.Error("a store was opened for a refused command")
		return nil, context.Canceled
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			args := slices.Concat([]string{"--config-dir", "/etc/session", "--audit-stdout", "--key-dir", "/var/keys",
				"--root-installation", "local/session", "--root-key", "lab"}, store)
			for command, err := range map[string]error{
				"serve":       serve(args),
				"authorizer":  authorizer(args),
				"mint":        mint(args, io.Discard),
				"ring show":   ring(append([]string{"show"}, args...), io.Discard),
				"ring revoke": ring(append([]string{"revoke", "--purpose", "identity-header", "--kid", "k"}, args...), io.Discard),
				"site erase":  siteErase(append([]string{"--erase-site", "docs"}, args...), io.Discard, io.Discard),
			} {
				if err == nil || !strings.Contains(err.Error(), only) {
					t.Errorf("%s: %v", command, err)
				}
			}
		})
	}
	// With the store in memory the other commands refuse that store.
	args := labFlags()[:10]
	for command, err := range map[string]error{
		"authorizer": authorizer(args),
		"mint":       mint(args, io.Discard),
		"ring show":  ring(append([]string{"show"}, args...), io.Discard),
		"site erase": siteErase(append([]string{"--erase-site", "docs"}, args...), io.Discard, io.Discard),
	} {
		if err == nil || !strings.Contains(err.Error(), "on a developer's machine only") {
			t.Errorf("%s on the store in memory: %v", command, err)
		}
	}
}

func TestTheLabRootHasEveryRefusalOfTheStoreInMemory(t *testing.T) {
	for _, v := range realEnvironment {
		t.Setenv(v, "")
	}
	wantError(t, parseServe(t, labFlags()...).checkMemoryStore(), "")
	wantError(t, parseServe(t, labFlags("--kms-endpoint", "http://127.0.0.1:4599", "--key", "wrapping=awskms")...).checkMemoryStore(), "")
	for _, c := range []struct {
		name  string
		extra []string
		want  string
	}{
		{"a writer", []string{"--audit-stdout=false", "--audit-socket", "/run/emit.sock"}, "without --audit-stdout"},
		{"AppConfig", []string{"--config-dir", "", "--source-appconfig", "a/b/c"}, "--source-appconfig"},
		{"a KMS endpoint elsewhere", []string{"--kms-endpoint", "https://kms.example.test"}, "AWS KMS itself"},
		{"the wrapping key on AWS KMS", []string{"--key", "wrapping=awskms"}, "AWS KMS itself"},
		{"a named KMS key", []string{"--key", "wrapping=awskms:alias/x"}, "AWS KMS itself"},
		{"an overlap key", []string{"--overlap-key", "identity-header=awskms:alias/x"}, "AWS KMS itself"},
		{"sign-in paths on every address", []string{"--listen", ":8080"}, "--listen listens beyond"},
		{"a check on every address", []string{"--check-grpc", ":9001"}, "--check-grpc listens beyond"},
		{"an HTTP check on an address", []string{"--check-http", "192.0.2.1:1"}, "--check-http listens beyond"},
		{"an nginx check on an address", []string{"--check-nginx", "192.0.2.1:1"}, "--check-nginx listens beyond"},
		{"the admin on every address", []string{"--admin", "0.0.0.0:9090"}, "--admin listens beyond"},
		{"a key of the lab root", []string{"--root-key", "lab:x"}, "takes no key"},
		{"no directory", []string{"--key-dir", ""}, "needs --key-dir"},
	} {
		t.Run(c.name, func(t *testing.T) {
			wantError(t, parseServe(t, labFlags(c.extra...)...).checkMemoryStore(), c.want)
		})
	}
	for _, v := range realEnvironment {
		t.Run(v, func(t *testing.T) {
			t.Setenv(v, "x")
			wantError(t, parseServe(t, labFlags()...).checkMemoryStore(), v+" is set")
		})
	}
	// The lab root is a choice of --root-key only.
	_, err := atoomx.ParseKeyChoices([]string{"wrapping=lab"}, []atoomx.KeySlot{{Slot: "wrapping"}})
	wantError(t, err, "unknown key driver")
}

// A developer's run on the lab root needs no KMS at all: the service makes the root and its generations, signs the client assertion
// that the issuer verifies against the published keys, and signs a session's identity header. A second start on the same directory
// uses the root that is there, beside the wrapping key the first one made.
func TestServeOnTheLabRoot(t *testing.T) {
	const host = "docs.example.test"
	listen, admin := addr(freePort(t)), addr(freePort(t))
	issuer := newSigningIssuer(t, listen, host)
	dir, keyDir := t.TempDir(), filepath.Join(t.TempDir(), "keys")
	site := strings.Replace(siteFile("docs", host, issuer.srv.URL, ""), "mode: session", "mode: identity-header", 1)
	if err := os.WriteFile(filepath.Join(dir, "site-docs.jws"), []byte(site), 0o600); err != nil {
		t.Fatal(err)
	}
	prevKMS := openKMS
	openKMS = func(aws.Config, serveFlags) awskms.API {
		t.Error("a KMS client was made")
		return nil
	}
	prevBuild := buildApp
	t.Cleanup(func() { openKMS, buildApp = prevKMS, prevBuild })
	var built *app
	buildApp = func(ctx context.Context, f serveFlags, serve bool) (*app, error) {
		a, err := build(ctx, f, serve)
		built = a
		return a, err
	}
	args := []string{"--memory-store-loses-everything", "--config-dir", dir, "--key-dir", keyDir, "--audit-stdout", "--site", "docs",
		"--root-installation", "local/session", "--root-key", "lab", "--listen", listen, "--admin", admin, "--check-grpc", ""}
	logs := &lockedBuffer{}
	stop := startServe(t, admin, logs, args)
	if out := logs.String(); !strings.Contains(out, `"level":"WARN","msg":"THE ROOT KEY IS A FILE ON THIS MACHINE`) ||
		!strings.Contains(out, "NOT FOR REAL USE") {
		t.Fatalf("no warning of the lab root:\n%s", out)
	}
	rootFile := filepath.Join(keyDir, "root-docs.root")
	made, err := os.ReadFile(rootFile) //nolint:gosec // G304: the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(rootFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the root's file: %v %v", fi, err)
	}

	res := browse(t, listen, host, "/_session/login?return_to="+url.QueryEscape("/app"))
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), issuer.srv.URL+"/auth") {
		t.Fatalf("login: %d %q (the issuer refused: %v)", res.StatusCode, res.Header.Get("Location"), issuer.refused())
	}
	issuer.mu.Lock()
	verified := len(issuer.verified)
	issuer.mu.Unlock()
	if verified != 1 {
		t.Fatalf("the issuer verified %d client assertions, want 1", verified)
	}

	c := built.sites[0].core
	id, err := c.Create(t.Context(), &core.Record{Subject: "person-1", Issuer: issuer.srv.URL, SID: "sid-1", Claims: core.Claims{Name: "Person"},
		IDToken: "id-token", AccessToken: "access-token"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	d := built.table.Check(t.Context(), core.Request{Method: http.MethodGet, Host: host, Path: "/app",
		Header: http.Header{"Cookie": {c.CookieName() + "=" + id}}})
	if d.Outcome != core.Allow || d.Set[core.IdentityHeader] == "" {
		t.Fatalf("the check of a session: %+v", d)
	}
	jws, err := jose.ParseSignedCompact(d.Set[core.IdentityHeader], []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	set, err := fetchJWKS(listen, host)
	if err != nil {
		t.Fatal(err)
	}
	keys := set.Key(jws.Signatures[0].Header.KeyID)
	if len(keys) != 1 {
		t.Fatalf("the identity header's key is not published: %v", kids(set))
	}
	if _, err := jws.Verify(keys[0].Public()); err != nil {
		t.Fatal(err)
	}
	stop()

	// Again, on the same directory: the root is not made anew and gets no new version.
	startServe(t, admin, &lockedBuffer{}, args)
	again, err := os.ReadFile(rootFile) //nolint:gosec // G304: the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(made, again) {
		t.Fatal("the second start changed the root's file")
	}
}
