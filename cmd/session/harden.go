package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"atoom.id/common/harden"

	"github.com/truvity/session/internal/atoomx"
)

// The process hardening of atoom's record 0049 (atoom.id/common/harden): a process that holds keys, or opens them,
// is closed to dumps and ptrace, writes no core file, serves no debug endpoint and keeps its memory out of swap. `session serve`
// takes the steps after its flags are parsed and checked and before anything is read: the site file, the policy, a key, the store
// (atoom's record 0049 asks for the first thing in main; the flags are the only thing that comes first, and they read nothing). A
// step that fails stops the start with a non-zero status.
//
// No step is skipped: every one is tried everywhere. There is one exception, atoom's record 0085 (decision 0066): AWS Lambda
// refuses the step "dumpable" with EPERM, and `serve` and `authorizer` go on without it when they run on Lambda and have
// --allow-memory-read-by-same-user, which is off by default. Then every other process of the function, every extension included,
// can read what the process holds. The other three steps stay required. A start that went on without the step opens no key on the
// software driver (refuseSoftwareKeys): its keys last long. `mint`, `data-keys rotate`, `ring` and `site erase` accept the flag and ignore it.
//
// The two variables are the seams of the tests: a test must not harden the process that runs it.
var (
	hardenProcess    = harden.ProcessWith
	hardenOnSwapLoss = harden.OnSwapLoss
)

// hardenStart hardens the process for the command named by cmd and logs the start line. o says where the process runs and what the
// person who installed it accepts there; the zero value accepts nothing. onSwapLoss is the host's wipe: the hook that atoom's
// watcher calls when the process runs without a memory lock and swap appears (the process then exits with status 70 right after
// the hook returns or a few seconds later). It is registered before the steps run, so that no window is open without it. The error
// of a failed step is returned as it is, behind a message that says the command did not start. A start with a step missing is
// logged as a warning that names it. The report says which steps are missing.
func hardenStart(cmd string, o harden.Options, onSwapLoss func(reason error)) (harden.Report, error) {
	hardenOnSwapLoss(onSwapLoss)
	r, err := hardenProcess(o)
	if err != nil {
		return r, fmt.Errorf("%s: the process cannot be hardened, so it does not start (atoom record 0049): %w", cmd, err)
	}
	level := slog.LevelInfo
	if len(r.Missing) > 0 {
		level = slog.LevelWarn
	}
	slog.Log(context.Background(), level, "process hardened", "command", cmd, "steps", r.String(), "missing", r.Missing,
		"memory", r.MemoryPath)
	return r, nil
}

// refuseSoftwareKeys refuses a start whose process is not closed to its user when a key it would open is on the software driver,
// named by --key or by default (atoom's record 0085: a program whose keys last long does not offer the setting). It is asked
// before any key is opened. A key on a driver over a socket is in that driver's process, which hardens itself.
func refuseSoftwareKeys(slots []atoomx.KeySlot, choices map[string]atoomx.KeyChoice) error {
	var on []string
	for _, k := range slots {
		// The lab root (decision 0065) is a file that the software driver holds. It is for the store in memory, which is refused on
		// Lambda, so it cannot come this far; it is refused here as well, so that this does not rest on that.
		if c, named := choices[k.ChoiceName()]; !named || c.Driver == atoomx.DriverSoftware || c.Driver == atoomx.DriverLab {
			on = append(on, k.Declaration.Name)
		}
	}
	if len(on) == 0 {
		return nil
	}
	return fmt.Errorf("--%s: this process is not closed to its user, so it opens no key on the software driver, and these are on it: %s "+
		"(a slot that --key does not name is on software, and the lab root is a file of that driver): put each on AWS KMS with --key SLOT=awskms "+
		"and --root-key awskms", harden.AllowFlag, strings.Join(on, ", "))
}
