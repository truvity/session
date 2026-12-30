package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"atoom.id/common/harden"
)

// The process hardening of atoom's record 0049 (decision 0052): `session serve` takes the steps after its flags are parsed and
// before it reads anything. The tests replace the steps, because a test must not harden the process that runs it, and the build of
// the app, to see what has run when it is reached.

// serveFlagsOK are the flags of a serve that passes the checks of the flags and reads nothing yet.
func serveFlagsOK(dir string) []string {
	return []string{"--config-dir", dir, "--dynamodb-table", "t", "--listen", "127.0.0.1:0", "--admin", "127.0.0.1:0",
		"--root-installation", testRootInstallation, "--root-key", "awskms"}
}

// noListener runs a command that has no listener flags (the authorizer) with the flags of a serve less those.
func noListener(run func([]string) error) func([]string) error {
	return func(args []string) error {
		var out []string
		for i := 0; i < len(args); i++ {
			if args[i] == "--listen" || args[i] == "--admin" {
				i++
				continue
			}
			out = append(out, args[i])
		}
		return run(out)
	}
}

// A command that opens or makes the wrapped pairs does not start without the installation of the root's encryption context, and a
// refused start has nothing to protect yet: the flags are checked before the hardening, as for every other flag.
func TestACommandWithoutTheRootInstallationIsRefusedBeforeTheProcessIsHardened(t *testing.T) {
	events, _ := stubHarden(t, func() (harden.Report, error) { return harden.Report{}, nil })
	t.Setenv("AWS_LAMBDA_RUNTIME_API", "127.0.0.1:1")
	base := []string{"--config-dir", t.TempDir(), "--dynamodb-table", "t"}
	for name, run := range map[string]func([]string) error{
		"serve":            serve,
		"mint":             func(a []string) error { return mint(a, &bytes.Buffer{}) },
		"authorizer":       noListener(authorizer),
		"data-keys rotate": func(a []string) error { return dataKeysCommand(append([]string{"rotate"}, a...), &bytes.Buffer{}) },
	} {
		for _, c := range []struct {
			args []string
			want string
		}{
			{base, "--root-installation"},
			{append(slices.Clone(base), "--root-key", "awskms"), "--root-installation"},
			{append(slices.Clone(base), "--root-installation", testRootInstallation), "--root-key"},
			{append(slices.Clone(base), "--root-installation", testRootInstallation, "--root-key", "software"), "software"},
		} {
			err := run(c.args)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s %v: %v, want a refusal that names %q", name, c.args, err, c.want)
			}
		}
	}
	if len(*events) != 0 {
		t.Fatalf("events = %v, want none: the flags are checked first", *events)
	}
}

// `session mint` and `session authorizer` hold or open the pairs, and `session data-keys rotate` holds data keys, so they take the same
// steps as serve, after their flags and before they read anything; none starts when a step fails. A command with no hardening would let
// a root, a pair or a data key sit in swappable memory.
func TestTheOtherCommandsWithKeysAreHardenedBeforeTheyReadAnything(t *testing.T) {
	t.Setenv("AWS_LAMBDA_RUNTIME_API", "127.0.0.1:1")
	for name, run := range map[string]func([]string) error{
		"mint":             func(a []string) error { return mint(a, &bytes.Buffer{}) },
		"authorizer":       noListener(authorizer),
		"data-keys rotate": func(a []string) error { return dataKeysCommand(append([]string{"rotate"}, a...), &bytes.Buffer{}) },
	} {
		step := &harden.StepError{Step: "memory-lock", Err: errors.New("swap is on and memlock is low")}
		events, _ := stubHarden(t, func() (harden.Report, error) { return harden.Report{}, step })
		err := run(serveFlagsOK(t.TempDir()))
		if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "does not start") {
			t.Fatalf("%s = %v, want the failed step in a refusal to start", name, err)
		}
		if want := []string{"swap-hook", "harden"}; !slices.Equal(*events, want) {
			t.Fatalf("%s: events = %v, want %v and no build", name, *events, want)
		}
		// With the steps taken, the command goes on to read: the authorizer builds its app, the minter opens the installation.
		events, errStop := stubHarden(t, func() (harden.Report, error) {
			return harden.Report{Steps: []string{"dumpable: 0"}, MemoryPath: harden.MemoryMlocked}, nil
		})
		err = run(serveFlagsOK(t.TempDir()))
		if len(*events) < 2 || (*events)[0] != "swap-hook" || (*events)[1] != "harden" {
			t.Fatalf("%s: events = %v, want the hook, then the steps, first", name, *events)
		}
		if name == "authorizer" && !errors.Is(err, errStop) {
			t.Fatalf("authorizer = %v, want the stop of the stubbed build", err)
		}
		if name != "authorizer" && err == nil {
			t.Fatalf("%s read an installation that is not there", name)
		}
	}
}

// noHardening leaves the steps out for one test that runs a hardened command in the test's own process.
func noHardening(t *testing.T) {
	t.Helper()
	oldProcess, oldHook := hardenProcess, hardenOnSwapLoss
	t.Cleanup(func() { hardenProcess, hardenOnSwapLoss = oldProcess, oldHook })
	hardenProcess, hardenOnSwapLoss = func(harden.Options) (harden.Report, error) { return harden.Report{}, nil }, func(func(error)) {}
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
	hardenProcess = func(harden.Options) (harden.Report, error) {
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

// harden.Process refuses a program whose default mux serves /debug/pprof/ (a dependency that links net/http/pprof). The test
// binary links what the command links, so a dependency that starts to do it fails here and not at a start. /debug/vars (expvar) is
// linked by the libraries of the telemetry, and the pages of golang.org/x/net/trace by gRPC: harden.Process takes them off the default
// mux (TestTheHardeningTakesTheDebugPagesAway), and no listener of session serves that mux.
func TestTheCommandLinksNoProfilerOnTheDefaultMux(t *testing.T) {
	for _, path := range []string{"/debug/pprof/", "/debug/pprof/profile"} {
		if _, pattern := http.DefaultServeMux.Handler(httptest.NewRequest(http.MethodGet, path, nil)); pattern != "" {
			t.Fatalf("the default mux serves %s (pattern %q)", path, pattern)
		}
	}
}
