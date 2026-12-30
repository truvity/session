package main

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/sealer"
)

// mintOnASocket is a minter whose root is held by a key driver on the socket at the returned path, and serve, which starts that
// driver.
func mintOnASocket(t *testing.T) (m *mintStand, sock string, serve func()) {
	t.Helper()
	issuer := discovery(t)
	m = newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	sock = filepath.Join(shortDir(t), "key.sock")
	m.args = append(m.args, "--key-socket", sock, "--root-key", "socket")
	d := sealer.RootDeclaration("vendor", purpose.Encrypt)
	fake := kmstest.New()
	arn := fake.AddRootKey("alias/session/vendor/root")
	keys, err := atoomx.AWSKMSKeys(fake, []purpose.Declaration{d}, "session", map[string]string{d.Name: arn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Stop)
	path, h := keyv1alpha1connect.NewKeyStoreServiceHandler(keys.Keys)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	protocols.SetHTTP1(true)
	srv := &http.Server{Handler: mux, Protocols: protocols, ReadHeaderTimeout: 10 * time.Second}
	t.Cleanup(func() { _ = srv.Close() })
	return m, sock, func() {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sock)
		if err != nil {
			t.Error(err)
			return
		}
		go func() { _ = srv.Serve(l) }()
	}
}

// The key sidecar listens after the minter has started: the run waits for it and then makes its pairs (decision 0076).
func TestMintWaitsForTheKeyDriversSocket(t *testing.T) {
	m, _, serve := mintOnASocket(t)
	started := make(chan struct{})
	go func() {
		defer close(started)
		time.Sleep(500 * time.Millisecond)
		serve()
	}()
	out, err := m.run(t)
	<-started
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(minted(out)) == 0 {
		t.Fatalf("nothing was minted:\n%s", out)
	}
}

// The wait is bounded: a driver that never listens ends the run with the error of its one attempt.
func TestMintWaitsForTheKeyDriversSocketForABoundedTime(t *testing.T) {
	m, _, _ := mintOnASocket(t)
	prev := keySocketWait
	keySocketWait = 300 * time.Millisecond
	t.Cleanup(func() { keySocketWait = prev })
	began := time.Now()
	out, err := m.run(t)
	if err == nil {
		t.Fatalf("a run without a key driver ended well:\n%s", out)
	}
	if took := time.Since(began); took < keySocketWait || took > 20*time.Second {
		t.Fatalf("the run took %s, want the wait of %s and one attempt", took, keySocketWait)
	}
}
