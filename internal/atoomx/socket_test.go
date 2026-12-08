package atoomx_test

import (
	"context"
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

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
)

// Decision 0044: a key driver in a process of its own, on a UNIX socket, holds the purposes its host declared, and session is one
// more client of it.

func TestKeyChoicesOnASocketDefault(t *testing.T) {
	slots := append(sealer.KeySlots("docs"), signin.KeySlots("docs")...)
	got, err := atoomx.ParseKeyChoicesOn([]string{"wrapping=software"}, slots, atoomx.DriverSocket)
	if err != nil {
		t.Fatal(err)
	}
	if got[sealer.WrappingPurpose("docs")].Driver != atoomx.DriverSoftware || got[caSlot].Driver != atoomx.DriverSocket || got[ihSlot].Driver != atoomx.DriverSocket {
		t.Fatalf("choices: %+v", got)
	}
	if _, err := atoomx.ParseKeyChoicesOn([]string{"wrapping=socket:alias/x"}, slots, atoomx.DriverSoftware); err == nil ||
		!strings.Contains(err.Error(), "takes no key") {
		t.Fatalf("a key for the socket driver: %v", err)
	}
	if _, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: slots, Choices: got}); err == nil {
		t.Fatal("a purpose on the socket with no socket opened")
	}
}

// socketKeys runs atoom's key/software on a socket for the slots, as its thin main does.
func socketKeys(t *testing.T, slots []atoomx.KeySlot) string {
	t.Helper()
	var decls []purpose.Declaration
	for _, k := range slots {
		decls = append(decls, k.Declaration)
	}
	dir, err := os.MkdirTemp("", "sk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	svc, err := software.New(software.Options{StateDir: state, Purposes: decls})
	if err != nil {
		t.Fatal(err)
	}
	path, h := svc.Handler()
	sock := filepath.Join(dir, "key.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- socket.Serve(ctx, socket.Config{Socket: sock}, path, h) }()
	t.Cleanup(func() { cancel(); err := <-done; _ = err })
	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			return sock
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the socket did not appear")
	return ""
}

func TestAPurposeOnTheKeySocketSignsThere(t *testing.T) {
	slots := signin.KeySlots("docs")
	sock := socketKeys(t, slots)
	choices, err := atoomx.ParseKeyChoicesOn(nil, slots, atoomx.DriverSocket)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: slots, Choices: choices, Socket: sock})
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Stop()
	if keys.Driver(caSlot) != atoomx.DriverSocket {
		t.Fatalf("driver %q", keys.Driver(caSlot))
	}
	ctx := context.Background()
	if _, err := keys.For(caSlot).Ensure(ctx, connect.NewRequest(&keyv1.EnsureRequest{Purpose: caSlot, Algorithm: "ES256"})); err != nil {
		t.Fatalf("ensure at the driver: %v", err)
	}
	digest := make([]byte, 32)
	if r, err := keys.For(caSlot).Sign(ctx, connect.NewRequest(&keyv1.SignRequest{Purpose: caSlot, Algorithm: "ES256", Digest: digest})); err != nil || len(r.Msg.GetSignatureDer()) == 0 {
		t.Fatalf("sign: %v", err)
	}
	// The driver serves only the purposes its host declared, and a purpose of another client is not session's.
	_, err = keys.For(caSlot).Ensure(ctx, connect.NewRequest(&keyv1.EnsureRequest{Purpose: "someone-elses", Algorithm: "ES256"}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("an undeclared purpose: %v", err)
	}
	// SocketKeys is the same set for a tool.
	if atoomx.SocketKeys(sock, slots).For(ihSlot) == nil {
		t.Fatal("no client for a slot")
	}
}
