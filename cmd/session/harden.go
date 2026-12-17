package main

import (
	"fmt"
	"log/slog"

	"github.com/truvity/atoom/common/harden"
)

// The process hardening of atoom's record 0049 (github.com/truvity/atoom/common/harden): a process that holds keys, or opens them,
// is closed to dumps and ptrace, writes no core file, serves no debug endpoint and keeps its memory out of swap. `session serve`
// takes the steps after its flags are parsed and checked and before anything is read: the site file, the policy, a key, the store
// (atoom's record 0049 asks for the first thing in main; the flags are the only thing that comes first, and they read nothing). A
// step that fails stops the start with a non-zero status. There is no setting that skips a step.
//
// The two variables are the seams of the tests: a test must not harden the process that runs it.
var (
	hardenProcess    = harden.Process
	hardenOnSwapLoss = harden.OnSwapLoss
)

// hardenStart hardens the process for the command named by cmd and logs the start line. onSwapLoss is the host's wipe: the hook that
// atoom's watcher calls when the process runs without a memory lock and swap appears (the process then exits with status 70 right
// after the hook returns or a few seconds later). It is registered before the steps run, so that no window is open without it.
// The error of a failed step is returned as it is, behind a message that says the command did not start.
func hardenStart(cmd string, onSwapLoss func(reason error)) error {
	hardenOnSwapLoss(onSwapLoss)
	r, err := hardenProcess()
	if err != nil {
		return fmt.Errorf("%s: the process cannot be hardened, so it does not start (atoom record 0049): %w", cmd, err)
	}
	slog.Info("process hardened", "command", cmd, "steps", r.String(), "memory", r.MemoryPath)
	return nil
}
