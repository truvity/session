package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"

	"atoom.id/common/harden"
	sourcev1 "atoom.id/source/gen/atoom/source/v1alpha1"

	"github.com/truvity/session/internal/freezetest"
	"github.com/truvity/session/internal/policy"
	"github.com/truvity/session/internal/policy/policytest"
)

// standingClock is a clock that stands until the test moves it.
type standingClock struct{ t atomic.Pointer[time.Time] }

func (c *standingClock) set(t time.Time) { c.t.Store(&t) }
func (c *standingClock) now() time.Time  { return *c.t.Load() }

// Decision 0078: the handler that `session authorizer` gives to Lambda reads a policy document that is due before the check, also
// when the process stood still and no timer has fired; one that is not due is not read.
func TestTheAuthorizerReadsADuePolicyBeforeItDecides(t *testing.T) {
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", discovery(t),
		"policy:\n  document: policy-bundle\n")})
	var dir string
	for i, a := range m.args {
		if a == "--config-dir" {
			dir = m.args[i+1]
		}
	}
	write := func(policy string) {
		t.Helper()
		doc := policytest.Payload(t, map[string]string{"p": policy})
		if err := os.WriteFile(filepath.Join(dir, "policy-bundle.jws"), doc, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`permit (principal, action, resource);`)
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	clock := &standingClock{}
	clock.set(start)
	request, err := os.ReadFile("../../internal/apigateway/testdata/http-v2-request.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = stubHarden(t, func() (harden.Report, error) { return harden.Report{MemoryPath: harden.MemoryNoSwap}, nil })
	var engine *policy.Engine
	buildApp = func(ctx context.Context, f serveFlags, serve bool) (*app, error) {
		f.clock = clock.now
		a, err := build(ctx, f, serve)
		if err == nil {
			engine = a.sites[0].policy
			// Without the timer: it watches the directory here, and would read the change by itself.
			a.sites[0].runners = nil
		}
		return a, err
	}
	prev := startLambda
	t.Cleanup(func() { startLambda = prev })
	started := false
	// The app is closed when authorizer returns, so the handler is called here.
	startLambda = func(h any, _ ...lambda.Option) {
		started = true
		handle, ok := h.(func(context.Context, json.RawMessage) (any, error))
		if !ok {
			t.Fatalf("the handler is a %T", h)
		}
		digest := engine.Digest()
		write(`forbid (principal, action, resource);`)

		clock.set(freezetest.Frozen(start, time.Second))
		_, _ = handle(context.Background(), request)
		if engine.Digest() != digest {
			t.Fatal("a document that is not due was read")
		}
		clock.set(freezetest.Frozen(start, time.Hour))
		_, _ = handle(context.Background(), request)
		if engine.Digest() == digest {
			t.Fatal("the check decided by a document that was due and not read")
		}
	}
	t.Setenv("AWS_LAMBDA_RUNTIME_API", "127.0.0.1:1")
	if err := authorizer(append(m.args, "--audit-stdout")); err != nil {
		t.Fatal(err)
	}
	if !started {
		t.Fatal("the function did not start")
	}
}

// Decision 0078: the bound of a check holds at the AppConfig source too: its read ends with the caller's context.
func TestAReadOfAppConfigEndsWithItsCaller(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	cfg := aws.Config{Region: "eu-west-1", BaseEndpoint: aws.String(srv.URL), HTTPClient: srv.Client(), RetryMaxAttempts: 1,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "placeholder", SecretAccessKey: "placeholder"}, nil
		})}
	src, err := openSource(serveFlags{sourceAppConfig: "session/devel/docs-site"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := src.Source.Read(ctx, connect.NewRequest(&sourcev1.ReadRequest{Name: "policy-bundle"})); err == nil {
		t.Fatal("a read with no answer succeeded")
	}
	if held := time.Since(began); held > 5*time.Second {
		t.Errorf("the read held its caller for %v", held)
	}
}
