//go:build linux

// Command refusedumpable runs a program under the refusal that AWS Lambda gives to PR_SET_DUMPABLE: `just test-lambda` starts the
// emulator through it (internal/refusedumpable). Usage: refusedumpable PROGRAM [ARG ...]
package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/truvity/session/internal/refusedumpable"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: refusedumpable PROGRAM [ARG ...]")
		os.Exit(2)
	}
	if err := refusedumpable.Install(); err != nil {
		fmt.Fprintln(os.Stderr, "refusedumpable:", err)
		os.Exit(1)
	}
	err := syscall.Exec(os.Args[1], os.Args[1:], os.Environ()) //nolint:gosec // G204: the program the recipe names
	fmt.Fprintln(os.Stderr, "refusedumpable:", err)
	os.Exit(1)
}
