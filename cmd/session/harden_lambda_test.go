//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"atoom.id/common/harden"

	"github.com/truvity/session/internal/refusedumpable"
)

// The one step that AWS Lambda refuses (decision 0065), met for real: a child of this test takes a seccomp filter that makes the
// kernel answer EPERM to PR_SET_DUMPABLE, and runs `serve` or `authorizer` with the hardening as it is. Only the build of the app
// is replaced. The Lambda variables are set as the runtime sets them: nothing else says that a process is on Lambda.

const refusalChild = "SESSION_TEST_REFUSED_DUMPABLE"

// TestRefusedDumpableChild is the child. It is skipped in an ordinary run.
func TestRefusedDumpableChild(t *testing.T) {
	cmd := os.Getenv(refusalChild)
	if cmd == "" {
		t.Skip("the child of TestTheStepThatLambdaRefuses")
	}
	if err := refusedumpable.Install(); err != nil {
		fmt.Println("RESULT no filter:", err)
		return
	}
	buildApp = func(context.Context, serveFlags, bool) (*app, error) { return nil, errors.New("the build was reached") }
	args := serveFlagsOK(t.TempDir())
	if os.Getenv(refusalChild+"_ALLOW") != "" {
		args = append(args, "--"+harden.AllowFlag)
	}
	run := serve
	if cmd == "authorizer" {
		run = noListener(authorizer)
	}
	err := run(args)
	var step *harden.StepError
	if errors.As(err, &step) {
		fmt.Println("STEP", step.Step)
	}
	fmt.Println("RESULT", err)
}

func TestTheStepThatLambdaRefuses(t *testing.T) {
	for _, c := range []struct {
		name, cmd     string
		lambda, allow bool
		says          string // of a refusal; empty is accepted
	}{
		{"serve elsewhere", "serve", false, false, "seccomp"},
		{"serve elsewhere with the flag", "serve", false, true, "seccomp"},
		{"serve on Lambda without the flag", "serve", true, false, "--" + harden.AllowFlag},
		{"serve on Lambda with the flag", "serve", true, true, ""},
		{"authorizer on Lambda without the flag", "authorizer", true, false, "--" + harden.AllowFlag},
		{"authorizer on Lambda with the flag", "authorizer", true, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			child := exec.Command(os.Args[0], "-test.run=^TestRefusedDumpableChild$", "-test.v") //nolint:gosec // G204: this test binary
			child.Env = append(os.Environ(), refusalChild+"="+c.cmd, "AWS_LAMBDA_RUNTIME_API=", "_HANDLER=", "LAMBDA_TASK_ROOT=")
			if c.lambda {
				child.Env = append(child.Env, "AWS_LAMBDA_RUNTIME_API=127.0.0.1:1", "_HANDLER="+c.cmd)
			}
			if c.allow {
				child.Env = append(child.Env, refusalChild+"_ALLOW=1")
			}
			b, err := child.CombinedOutput()
			out := string(b)
			if err != nil {
				t.Fatalf("the child: %v\n%s", err, out)
			}
			if strings.Contains(out, "RESULT no filter:") {
				t.Skipf("this system takes no seccomp filter:\n%s", out)
			}
			if c.says != "" {
				if !strings.Contains(out, "STEP "+harden.StepDumpable+"\n") || !strings.Contains(out, c.says) ||
					strings.Contains(out, "the build was reached") {
					t.Fatalf("want a refusal at the step dumpable that says %q and reads nothing:\n%s", c.says, out)
				}
				return
			}
			// Accepted. The steps after it are real too: on a host with swap, where the child may not lock its memory, the start
			// ends at the memory step, which the flag does not accept.
			if strings.Contains(out, "STEP "+harden.StepMemoryLock+"\n") {
				t.Logf("dumpable was accepted; this host refuses the memory step, so the start line is not checked:\n%s", out)
				return
			}
			for _, want := range []string{"the build was reached", "process hardened", "MISSING " + harden.StepDumpable} {
				if !strings.Contains(out, want) {
					t.Fatalf("no %q:\n%s", want, out)
				}
			}
		})
	}
}
