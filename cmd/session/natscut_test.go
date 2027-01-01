package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	natsgo "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
)

// cutter passes connections on to a server. While armed, it ends a connection at the server's next answer and does not pass it on.
type cutter struct {
	armed atomic.Bool
	cuts  atomic.Int32
}

func (c *cutter) listen(t *testing.T, server string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", server) //nolint:gosec // G704: the address of the test's own server
			if err != nil {
				_ = in.Close()
				continue
			}
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() {
				defer func() { _ = in.Close(); _ = out.Close() }()
				b := make([]byte, 64<<10)
				for {
					n, err := out.Read(b)
					if err != nil {
						return
					}
					if c.armed.CompareAndSwap(true, false) {
						c.cuts.Add(1)
						return
					}
					if _, err := in.Write(b[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return "nats://" + ln.Addr().String()
}

// Against a real server (`just test-nats`): JetStream has stored a best-effort record, and the connection ends before session has the
// answer. session connects again and sends the record again, and the stream holds it once.
func TestARecordWhoseAnswerIsLostLandsOnceOnNATS(t *testing.T) {
	url, token := os.Getenv("SESSION_TEST_NATS"), os.Getenv("SESSION_TEST_NATS_TOKEN")
	if url == "" {
		t.Skip("SESSION_TEST_NATS is not set: run `just test-nats`, which starts a NATS server with JetStream in a container")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	run := hex.EncodeToString(b)
	stream, subject := "session-cut-"+run, "audit.cut."+run
	nc, err := natsgo.Connect(url, natsgo.Token(token))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	st, err := js.CreateStream(ctx, jetstream.StreamConfig{Name: stream, Subjects: []string{subject}, Storage: jetstream.MemoryStorage,
		Duplicates: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = js.DeleteStream(context.Background(), stream) }()

	tokenFile := filepath.Join(t.TempDir(), "nats.token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil { //nolint:gosec // a file in the test's own directory
		t.Fatal(err)
	}
	var cut cutter
	tr, stop, err := audit.NATS(audit.NATSOptions{URL: cut.listen(t, strings.TrimPrefix(url, "nats://")), Stream: stream, Subject: subject, TokenFile: tokenFile, Scope: "local"})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	// 1.9 seconds is less than the 2 that the NATS library waits by itself, with room for a loaded machine beyond session's 1 second.
	a, err := audit.New(audit.Options{Transport: tr, Pseudonyms: sealertest.New(t).(*sealer.Sealer), Release: "0.0.0-dev", Scope: "local",
		Timeout: 1900 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	const records = 3 // the wait before a new connection grows when several end one right after the other
	for i := range records {
		cut.armed.Store(i > 0) // the first one makes the connection's subscription
		if err := a.Emit(ctx, core.Event{Kind: core.EventBackChannelLogout, Site: "docs", Subject: "8f2b6d0c-person-subject",
			Issuer: "https://issuer.example.com/realms/docs"}); err != nil {
			t.Fatalf("the record %d: %v", i, err)
		}
	}
	info, err := st.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.State.Msgs != records || cut.cuts.Load() != records-1 || a.Lost() != 0 {
		t.Errorf("%d messages after %d cuts and %d lost, want %d, %d and 0", info.State.Msgs, cut.cuts.Load(), a.Lost(), records, records-1)
	}
}
