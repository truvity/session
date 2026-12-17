package main

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	keyv1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/software"
	"github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0044: the store and the keys are drivers that run as processes of their own, and session reaches each over a UNIX socket
// with the generated client it uses for every port.

func TestTheStoreIsOneSwitch(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		want string // empty: accepted
	}{
		{"the table", []string{"--dynamodb-table", "t"}, ""},
		{"the socket", []string{"--store-socket", "/run/store.sock"}, ""},
		{"neither", nil, "--dynamodb-table or --store-socket is required"},
		{"both", []string{"--dynamodb-table", "t", "--store-socket", "/run/store.sock"}, "name one store driver"},
		{"an endpoint with the socket", []string{"--store-socket", "/run/store.sock", "--dynamodb-endpoint", "http://127.0.0.1:8000"}, "belongs to --dynamodb-table"},
		{"an endpoint with the table", []string{"--dynamodb-table", "t", "--dynamodb-endpoint", "http://127.0.0.1:8000"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var f serveFlags
			fs := newFlagSet("serve")
			commonFlags(fs, &f)
			if err := fs.Parse(append([]string{"--config-dir", "/etc/session", "--audit-stdout"}, c.args...)); err != nil {
				t.Fatal(err)
			}
			err := f.required()
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestTheKeySocketIsTheDefaultOfEverySlotAndAKeyMayNameIt(t *testing.T) {
	parse := func(args ...string) error {
		var f serveFlags
		fs := newFlagSet("serve")
		commonFlags(fs, &f)
		if err := fs.Parse(append([]string{"--config-dir", "/etc/session", "--audit-stdout", "--store-socket", "/run/store.sock"}, args...)); err != nil {
			t.Fatal(err)
		}
		return f.required()
	}
	if err := parse("--key-socket", "/run/key.sock"); err != nil {
		t.Fatal(err)
	}
	if err := parse("--key-socket", "/run/key.sock", "--key", "wrapping=software", "--key-dir", "/var/lib/session"); err != nil {
		t.Fatal(err)
	}
	if err := parse("--key", "wrapping=socket"); err == nil || !strings.Contains(err.Error(), "--key-socket is not given") {
		t.Fatalf("a slot on the socket with no socket: %v", err)
	}
	if err := parse("--key-socket", "/run/key.sock", "--key", "wrapping=socket:alias/x"); err != nil {
		t.Fatalf("the value is read later, by ParseKeyChoices: %v", err)
	}
}

func TestThePurposesCommandWritesWhatAKeyDriverDeclares(t *testing.T) {
	var out bytes.Buffer
	if err := purposesCmd([]string{"--installation", "vendor", "--site", "docs", "--site", "wiki", "--anchor-client-assertion", "docs",
		"--slot", "wrapping-vendor=9d", "--slot", "client-assertion-docs-a=9a"}, &out); err != nil {
		t.Fatal(err)
	}
	set, err := purpose.Parse(&out)
	if err != nil {
		t.Fatalf("the output is not a declaration: %v", err)
	}
	// The anchor key of the one site on one, and the installation's wrapping key, whose purpose is wrapping-<installation>: the wrapped
	// rings hold no key of the key port (decision 0052).
	if set.Len() != 2 {
		t.Fatalf("%d purposes: %v", set.Len(), set.Names())
	}
	for _, n := range []string{"client-assertion-docs-a", "wrapping-vendor"} {
		if _, ok := set.Lookup(n); !ok {
			t.Errorf("no purpose %s in %v", n, set.Names())
		}
	}
	for _, n := range []string{"client-assertion-wiki-a", "client-assertion-docs-b", "identity-header-docs-a", "identity-header-wiki-b"} {
		if _, ok := set.Lookup(n); ok {
			t.Errorf("the retired purpose %s is declared", n)
		}
	}
	if d, _ := set.Lookup("wrapping-vendor"); d.Slot != "9d" || d.Algorithm != purpose.ECDHP384 {
		t.Errorf("wrapping-vendor: %+v", d)
	}
	if _, ok := set.Lookup("wrapping"); ok {
		t.Errorf("the plain purpose wrapping is declared: two installations on one driver would share the key")
	}
	if d, _ := set.Lookup("client-assertion-docs-a"); d.Slot != "9a" || d.Algorithm != purpose.ES256 {
		t.Errorf("client-assertion-docs-a: %+v", d)
	}
	// With no --installation the installation is the one site's name (as `session serve` takes it, decision 0039, D11).
	var one bytes.Buffer
	if err := purposesCmd([]string{"--site", "docs"}, &one); err != nil {
		t.Fatal(err)
	}
	if set, err := purpose.Parse(&one); err != nil {
		t.Fatal(err)
	} else if _, ok := set.Lookup("wrapping-docs"); !ok {
		t.Errorf("no wrapping-docs for the installation of one site in %v", set.Names())
	}
	for _, c := range [][]string{nil, {"--site", "Docs"}, {"--site", "docs", "--slot", "nothing=9a"}, {"--site", "docs", "--slot", "wrapping"},
		{"--site", "docs", "--slot", "wrapping-docs=9d", "--slot", "wrapping-docs=9e"}, {"--site", "docs", "extra"},
		{"--site", "docs", "--site", "wiki"}, {"--site", "docs", "--installation", "Bad_Name"}} {
		if err := purposesCmd(c, &bytes.Buffer{}); err == nil {
			t.Errorf("%v: accepted", c)
		}
	}
}

// serveKeys runs atoom's key/software on a UNIX socket in this process, as its thin main does, for the purposes of the
// installation and its sites.
func serveKeys(t *testing.T, installation string, sites ...string) string {
	t.Helper()
	return serveKeysWith(t, []string{"--anchor-client-assertion", sites[0]}, installation, sites...)
}

// serveKeysWith is serveKeys with the flags of `session purposes` it is given.
func serveKeysWith(t *testing.T, extra []string, installation string, sites ...string) string {
	t.Helper()
	var buf bytes.Buffer
	args := append([]string{"--installation", installation}, extra...)
	for _, s := range sites {
		args = append(args, "--site", s)
	}
	if err := purposesCmd(args, &buf); err != nil {
		t.Fatal(err)
	}
	set, err := purpose.Parse(&buf)
	if err != nil {
		t.Fatal(err)
	}
	dir := shortDir(t)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	svc, err := software.New(software.Options{StateDir: state, Purposes: set.List()})
	if err != nil {
		t.Fatal(err)
	}
	path, h := svc.Handler()
	return serveOnSocket(t, filepath.Join(dir, "key.sock"), path, h)
}

// shortDir is a directory whose path is short enough for a UNIX socket.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ss")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func serveOnSocket(t *testing.T, sock, path string, h http.Handler) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- socket.Serve(ctx, socket.Config{Socket: sock}, path, h) }()
	t.Cleanup(func() { cancel(); err := <-done; _ = err })
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err == nil {
			return sock
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the socket did not appear")
	return ""
}

func serveStore(t *testing.T, mem *storetest.Store) string {
	t.Helper()
	path, h := storev1alpha1connect.NewItemServiceHandler(mem)
	return serveOnSocket(t, filepath.Join(shortDir(t), "store.sock"), path, h)
}

// An installation started as `session serve` starts it, with --store-socket and --key-socket against drivers that run apart from
// it: the store double and the software key driver, each on a socket, which is what the rqlite and key thin mains are to it (the
// real ones are in `just test-socket-drivers`).
func TestAnInstallationOnSocketDrivers(t *testing.T) {
	issuer := discovery(t)
	mem := storetest.New(nil)
	storeSock := serveStore(t, mem)
	keySock := serveKeys(t, "vendor", "docs", "wiki")
	dir := t.TempDir()
	for name, text := range map[string]string{
		"site-docs": siteFile("docs", "docs.example.test", issuer, ""),
		"site-wiki": siteFile("wiki", "wiki.example.test", issuer, ""),
	} {
		if err := os.WriteFile(filepath.Join(dir, name+".jws"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("AWS_REGION", "eu-west-1")
	var f serveFlags
	fs := newFlagSet("serve")
	commonFlags(fs, &f)
	// The wrapping key and the anchor key are the socket driver's; the root is AWS KMS's (the software driver holds none), here the double.
	args := withRoot(t, []string{"--config-dir", dir, "--store-socket", storeSock, "--key-socket", keySock, "--audit-stdout",
		"--site", "docs", "--site", "wiki", "--installation", "vendor", "--anchor-client-assertion", "docs"})
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	if err := f.required(); err != nil {
		t.Fatal(err)
	}
	if err := runMint(context.Background(), f, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	a, err := build(context.Background(), f, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.close)
	if a.table.Served() != 2 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	// The keys are the driver's: the start made the wrapping key and the anchor key there, and this process has no directory of keys.
	keys := atoomx.KeySocket(keySock)
	for _, p := range []string{"wrapping-vendor", "client-assertion-docs-a"} {
		if _, err := keys.PublicKey(context.Background(), connect.NewRequest(&keyv1.PublicKeyRequest{Purpose: p})); err != nil {
			t.Errorf("no key of %s at the driver: %v", p, err)
		}
	}
	// The store is the driver's: a session made at one site is read back by a check, and the items are under the site's prefix.
	docs := a.sites[0].core
	if a.sites[0].name != "docs" {
		docs = a.sites[1].core
	}
	id, err := docs.Create(context.Background(), &core.Record{Subject: "alice", Issuer: issuer, SID: "s1",
		Claims: core.Claims{Name: "Alice"}, IDToken: "id-token", AccessToken: "access-token"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	d := a.table.Check(context.Background(), core.Request{Method: "GET", Host: "docs.example.test", Path: "/app",
		Header: http.Header{"Cookie": {docs.CookieName() + "=" + id}}})
	if d.Outcome != core.Allow {
		t.Fatalf("a signed-in check: %+v", d)
	}
	var seal, session int
	for _, k := range mem.Keys() {
		switch {
		case strings.HasPrefix(k, "docs/seal/"), strings.HasPrefix(k, "wiki/seal/"):
			seal++
		case strings.HasPrefix(k, "docs/"):
			session++
		}
	}
	if session == 0 || seal == 0 {
		t.Fatalf("the store driver holds %d session items and %d wraps: %v", session, seal, mem.Keys())
	}
}
