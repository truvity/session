package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/truvity/atoom/common/harden"
)

// The process hardening of atoom's record 0049 (decision 0052): `session serve` takes the steps after its flags are parsed and
// before it reads anything. The tests replace the steps, because a test must not harden the process that runs it, and the build of
// the app, to see what has run when it is reached.

// serveFlagsOK are the flags of a serve that passes the checks of the flags and reads nothing yet.
func serveFlagsOK(dir string) []string {
	return []string{"--config-dir", dir, "--dynamodb-table", "t", "--listen", "127.0.0.1:0", "--admin", "127.0.0.1:0"}
}

// stubHarden replaces the steps and the build for one test and returns the events in the order they happen. The build stops the
// start with errStop, so that serve returns without listening.
func stubHarden(t *testing.T, process func() (harden.Report, error)) (events *[]string, errStop error) {
	t.Helper()
	oldProcess, oldHook, oldBuild := hardenProcess, hardenOnSwapLoss, buildApp
	t.Cleanup(func() { hardenProcess, hardenOnSwapLoss, buildApp = oldProcess, oldHook, oldBuild })
	errStop = errors.New("the build was reached")
	events = new([]string)
	hardenOnSwapLoss = func(func(error)) { *events = append(*events, "swap-hook") }
	hardenProcess = func() (harden.Report, error) {
		*events = append(*events, "harden")
		return process()
	}
	buildApp = func(context.Context, serveFlags, bool) (*app, error) {
		*events = append(*events, "build")
		return nil, errStop
	}
	return events, errStop
}

func TestServeHardensTheProcessBeforeItReadsAnything(t *testing.T) {
	events, errStop := stubHarden(t, func() (harden.Report, error) {
		return harden.Report{Steps: []string{"dumpable: 0"}, MemoryPath: harden.MemoryMlocked}, nil
	})
	err := serve(serveFlagsOK(t.TempDir()))
	if !errors.Is(err, errStop) {
		t.Fatalf("serve = %v, want the stop of the stubbed build", err)
	}
	// The hook of a swap loss is registered before the steps, so that no window is open without it.
	if want := []string{"swap-hook", "harden", "build"}; !slices.Equal(*events, want) {
		t.Fatalf("order of events = %v, want %v", *events, want)
	}
}

func TestAServeThatCannotBeHardenedDoesNotStartAndReadsNothing(t *testing.T) {
	errStep := &harden.StepError{Step: "memory-lock", Err: errors.New("swap is on and memlock is low")}
	events, _ := stubHarden(t, func() (harden.Report, error) { return harden.Report{}, errStep })
	err := serve(serveFlagsOK(t.TempDir()))
	if err == nil {
		t.Fatal("serve started although the process could not be hardened")
	}
	var step *harden.StepError
	if !errors.As(err, &step) || step.Step != "memory-lock" {
		t.Fatalf("serve = %v, want the failed step of atoom's harden in the error", err)
	}
	for _, want := range []string{"serve", "does not start", "memory-lock"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message %q does not say %q", err, want)
		}
	}
	if slices.Contains(*events, "build") {
		t.Fatalf("the app was built (the config, the keys and the store are read there) after the steps failed: %v", *events)
	}
}

// With the real build in place, a directory that does not exist is the error of the build: seeing the hardening error instead
// says the build, and so the read of the site file, never began.
func TestAFailedHardeningIsTheErrorEvenWhereTheConfigCouldNotBeRead(t *testing.T) {
	_, _ = stubHarden(t, func() (harden.Report, error) { return harden.Report{}, errors.New("the step failed") })
	buildApp = build
	err := serve(serveFlagsOK(t.TempDir() + "/nothing-here"))
	if err == nil || !strings.Contains(err.Error(), "the process cannot be hardened") || strings.Contains(err.Error(), "config dir") {
		t.Fatalf("serve = %v, want the hardening error and no error of the config", err)
	}
}

func TestAServeWithBadFlagsIsRefusedBeforeTheProcessIsHardened(t *testing.T) {
	events, _ := stubHarden(t, func() (harden.Report, error) { return harden.Report{}, nil })
	// No store driver: the flags are refused, and a refused start has nothing to protect yet.
	err := serve([]string{"--config-dir", t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "--dynamodb-table or --store-socket") {
		t.Fatalf("serve = %v, want the refusal of the flags", err)
	}
	if len(*events) != 0 {
		t.Fatalf("events = %v, want none: the flags are checked first", *events)
	}
}

func TestSwapFoundWhileRunningStopsTheServingContext(t *testing.T) {
	var hook func(error)
	_, errStop := stubHarden(t, func() (harden.Report, error) {
		return harden.Report{MemoryPath: harden.MemoryNoSwap}, nil
	})
	hardenOnSwapLoss = func(h func(error)) { hook = h }
	var before, after error
	buildApp = func(ctx context.Context, _ serveFlags, _ bool) (*app, error) {
		if hook == nil {
			t.Fatal("no hook was given to atoom's harden: a swap loss would exit without wiping anything")
		}
		before = ctx.Err()
		hook(errors.New("swap appeared"))
		after = ctx.Err()
		return nil, errStop
	}
	if err := serve(serveFlagsOK(t.TempDir())); !errors.Is(err, errStop) {
		t.Fatalf("serve = %v", err)
	}
	if before != nil {
		t.Fatal("the serving context ended before any swap was found")
	}
	if after == nil {
		t.Fatal("the hook did not stop the serving context")
	}
}

// harden.Process refuses a program whose default mux serves /debug/pprof/ or /debug/vars (a dependency that links net/http/pprof or
// expvar). The test binary links what the command links, so a dependency that starts to do it fails here and not at a start.
func TestTheCommandServesNoDebugEndpointOnTheDefaultMux(t *testing.T) {
	if err := harden.CheckNoDebug(http.DefaultServeMux); err != nil {
		t.Fatalf("the default mux serves a debug endpoint, and `session serve` would refuse to start: %v", err)
	}
}
