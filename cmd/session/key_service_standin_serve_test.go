package main

import (
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

// TestKeyServiceStandInProgram is the stand-in of key_service_standin_test.go as a program, for `just test-one-machine`, which runs
// the built test binary beside its containers. With SESSION_TEST_KEY_SERVICE_STANDIN=DIR it writes ca.pem and then address into DIR
// and serves the site `app` to two callers until SIGTERM. SIGUSR1 makes it away, SIGUSR2 brings it back on the same address.
func TestKeyServiceStandInProgram(t *testing.T) {
	dir := os.Getenv("SESSION_TEST_KEY_SERVICE_STANDIN")
	if dir == "" {
		t.Skip("a program of `just test-one-machine`, not a test")
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGTERM)
	s := newKeyService(t)
	s.allow("minter-token", "minter", "seal pairs/app")
	s.allow("server-token", "server", "open pairs/app", "seal data/app", "open data/app")
	// The address last: the script waits for it.
	for _, f := range [][2]string{{"ca.pem", string(s.caPEM())}, {"address", s.addr}} {
		if err := os.WriteFile(filepath.Join(dir, f[0]), []byte(f[1]), 0o600); err != nil { //nolint:gosec // G703: the directory the recipe names
			t.Fatal(err)
		}
	}
	for sig := range signals {
		switch sig {
		case syscall.SIGUSR1:
			s.stop()
			t.Log("stand-in: away") // the script waits for this line, and for the next
		case syscall.SIGUSR2:
			s.start()
			t.Log("stand-in: back")
		default:
			return
		}
	}
}
