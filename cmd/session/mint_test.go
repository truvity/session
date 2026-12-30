package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"

	"atoom.id/common/harden"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0052: `session mint` makes the generations of the wrapped rings that are missing, once, and the service only reads them.

// mintStand is an installation to mint for: its site files, a key directory, a store double that outlives every run, and a KMS double
// with the installation's root.
type mintStand struct {
	args []string
	kms  *kmstest.KMS
}

// newMintStand writes the sites (name to file text) and returns the flags of `session mint` for them.
func newMintStand(t *testing.T, files map[string]string, extra ...string) *mintStand {
	t.Helper()
	dir, keyDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	args := []string{"--config-dir", dir, "--key-dir", keyDir, "--dynamodb-table", "t", "--installation", "vendor"}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, "site-"+name+".jws"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--site", name)
	}
	mem := storetest.New(nil)
	prev := openStore
	openStore = func(context.Context, aws.Config, serveFlags) (*atoomx.Store, error) {
		items, stop := mem.Client()
		return &atoomx.Store{Items: items, Stop: stop}, nil
	}
	t.Cleanup(func() { openStore = prev })
	t.Setenv("AWS_REGION", "eu-west-1")
	useKMS(t, kmstest.New())
	args = withRoot(t, append(args, extra...))
	return &mintStand{args: args, kms: activeKMS}
}

// run is one run of the work of `session mint`, after the hardening, and what it printed.
func (m *mintStand) run(t *testing.T) (string, error) {
	t.Helper()
	var f serveFlags
	fs := newFlagSet("mint")
	commonFlags(fs, &f)
	if err := fs.Parse(m.args); err != nil {
		t.Fatal(err)
	}
	if err := f.required(); err != nil {
		t.Fatal(err)
	}
	var w bytes.Buffer
	err := runMint(context.Background(), f, &w)
	return w.String(), err
}

// minted are the "minted" lines of the output, one for each pair made.
func minted(out string) []string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "minted ") {
			lines = append(lines, l)
		}
	}
	return lines
}

// A first run makes the generations of both rings of a site that people sign in at; a second run, at once after, makes none and
// says so, and exits ok: a scheduler may run the command at any time.
func TestMintMakesTheMissingGenerationsAndASecondRunMakesNone(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	first, err := m.run(t)
	if err != nil {
		t.Fatal(err)
	}
	made := minted(first)
	if len(made) < 2 {
		t.Fatalf("the first run made %d pairs:\n%s", len(made), first)
	}
	for _, purpose := range []string{"client-assertion", "identity-header"} {
		if !slices.ContainsFunc(made, func(l string) bool {
			return strings.Contains(l, "site=docs ") && strings.Contains(l, "purpose="+purpose+" ") && strings.Contains(l, " generation=")
		}) {
			t.Errorf("no pair of %s in:\n%s", purpose, first)
		}
	}
	before := len(m.kms.RootCalls())
	second, err := m.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if got := minted(second); len(got) != 0 {
		t.Fatalf("the second run made pairs:\n%s", second)
	}
	if !strings.Contains(second, "nothing to mint site=docs purpose=client-assertion") || !strings.Contains(second, "nothing to mint site=docs purpose=identity-header") {
		t.Fatalf("the second run did not say that nothing was to be made:\n%s", second)
	}
	if after := len(m.kms.RootCalls()); after != before {
		t.Fatalf("the second run called the root %d times, want none", after-before)
	}
}

// The minter makes pairs under the root and does nothing else with it: its calls are GenerateDataKeyPairWithoutPlaintext, each with
// the five keys of the encryption context and nothing more (the key policy reads them).
func TestMintOnlyMakesPairsUnderTheRoot(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	calls := m.kms.RootCalls()
	if len(calls) == 0 {
		t.Fatal("the minter called the root never")
	}
	for _, c := range calls {
		if c.Op != kmstest.OpGenerateDataKeyPairWithoutPlaintext {
			t.Errorf("the minter called %s on the root", c.Op)
		}
		if len(c.Context) != 5 || c.Context["installation"] != testRootInstallation || c.Context["scope"] != "docs" || c.Context["domain"] != "token" {
			t.Errorf("context %v", c.Context)
		}
	}
	// It finds the root with DescribeKey, and touches no other key: the role that the chart session-infra makes for it has these two
	// calls on the root and nothing on the wrapping key.
	if m.kms.Calls(kmstest.OpDescribeKey)["alias/session/vendor/root"] == 0 {
		t.Errorf("the minter did not look the root up: %v", m.kms.Calls(kmstest.OpDescribeKey))
	}
	for _, op := range []string{kmstest.OpDescribeKey, kmstest.OpGetPublicKey, kmstest.OpDeriveSharedSecret, kmstest.OpSign} {
		for id := range m.kms.Calls(op) {
			if id != "alias/session/vendor/root" {
				t.Errorf("the minter called %s on %s", op, id)
			}
		}
	}
}

// A site named by --anchor-client-assertion has its client assertion on the anchor key, so the minter makes no pair of it; a site of
// verify-only issuers has no client assertion at all. Both have a ring of the identity header, which the minter makes.
func TestMintMakesNoClientAssertionPairForAnAnchorOrAVerifyOnlySite(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{
		"docs":   siteFile("docs", "docs.example.test", issuer, ""),
		"robots": robotsSite("robots", "robots.example.test", issuer),
	}, "--anchor-client-assertion", "docs")
	out, err := m.run(t)
	if err != nil {
		t.Fatal(err)
	}
	made := minted(out)
	if len(made) == 0 {
		t.Fatalf("nothing was made:\n%s", out)
	}
	for _, l := range made {
		if !strings.Contains(l, "purpose=identity-header ") {
			t.Errorf("a pair that is not of the identity header: %s", l)
		}
	}
	for _, site := range []string{"docs", "robots"} {
		if !slices.ContainsFunc(made, func(l string) bool { return strings.Contains(l, "site="+site+" ") }) {
			t.Errorf("no pair of %s:\n%s", site, out)
		}
	}
}

// A ring that cannot be made is tried once in the run, said (on the output and in the log, with the request id of the call that
// failed), and the run goes on to the other ring and exits with an error that names the one that failed; the next run makes it.
func TestMintOneAttemptForARingAndTheOthersGoOn(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	logs := captureLog(t)
	// The first pair that the minter asks for fails: it is the client assertion's, the first ring of the site.
	m.kms.Fail(kmstest.OpGenerateDataKeyPairWithoutPlaintext, 1, errors.New("ThrottlingException: the double refuses one call"))
	out, err := m.run(t)
	if err == nil || !strings.Contains(err.Error(), "site docs") || !strings.Contains(err.Error(), "purpose client-assertion") ||
		strings.Contains(err.Error(), "purpose identity-header") {
		t.Fatalf("the run ended with %v, want an error that names the client-assertion ring alone", err)
	}
	calls := func(purpose string) (out []kmstest.RootCall) {
		for _, c := range m.kms.RootCalls() {
			if c.Op == kmstest.OpGenerateDataKeyPairWithoutPlaintext && c.Context["purpose"] == purpose {
				out = append(out, c)
			}
		}
		return out
	}
	failedCalls := calls("client-assertion")
	if len(failedCalls) != 1 {
		t.Fatalf("the failed ring was tried %d times, want 1:\n%s", len(failedCalls), out)
	}
	for _, want := range []string{"failed site=docs purpose=client-assertion generation=" + failedCalls[0].Context["generation"],
		"request_id=" + failedCalls[0].RequestID} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	// The other ring was made.
	if len(minted(out)) == 0 || !slices.ContainsFunc(minted(out), func(l string) bool { return strings.Contains(l, "purpose=identity-header ") }) {
		t.Fatalf("the identity header's ring was not made after the other one failed:\n%s", out)
	}
	if slices.ContainsFunc(minted(out), func(l string) bool { return strings.Contains(l, "purpose=client-assertion ") }) {
		t.Fatalf("a pair of the ring that failed is said to be made:\n%s", out)
	}
	rec := logs.records("mint failed")
	if len(rec) != 1 || rec[0].level != slog.LevelError || rec[0].attrs["site"] != "docs" || rec[0].attrs["purpose"] != "client-assertion" ||
		rec[0].attrs["generation"] != failedCalls[0].Context["generation"] || rec[0].attrs["request_id"] != failedCalls[0].RequestID {
		t.Fatalf("the log of the failure: %+v", rec)
	}

	// The next run makes the ring, and only that: the other is made.
	before := len(m.kms.RootCalls())
	second, err := m.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(minted(second), func(l string) bool { return strings.Contains(l, "purpose=client-assertion ") }) {
		t.Fatalf("the next run did not make the ring:\n%s", second)
	}
	for _, c := range m.kms.RootCalls()[before:] {
		if c.Context["purpose"] != "client-assertion" {
			t.Errorf("the next run called the root for %s, which was made", c.Context["purpose"])
		}
	}
}

// Every pair the minter makes is logged at INFO with its generation, purpose and site, and the request id of the KMS call that made it,
// which is the one the root's own record has for the call: one line for one call, so that the line joins CloudTrail.
func TestMintLogsEachPairWithTheRequestIDOfItsKMSCall(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	logs := captureLog(t)
	out, err := m.run(t)
	if err != nil {
		t.Fatal(err)
	}
	var calls []kmstest.RootCall
	for _, c := range m.kms.RootCalls() {
		if c.Op == kmstest.OpGenerateDataKeyPairWithoutPlaintext {
			calls = append(calls, c)
		}
	}
	rec := logs.records("minted")
	if len(rec) == 0 || len(rec) != len(calls) {
		t.Fatalf("%d lines for %d calls of the root:\n%s", len(rec), len(calls), out)
	}
	for _, r := range rec {
		i := slices.IndexFunc(calls, func(c kmstest.RootCall) bool {
			return c.Context["purpose"] == r.attrs["purpose"] && c.Context["generation"] == r.attrs["generation"] && c.Context["scope"] == r.attrs["site"]
		})
		if r.level != slog.LevelInfo || i < 0 || r.attrs["request_id"] != calls[i].RequestID || calls[i].RequestID == "" || r.attrs["site"] != "docs" ||
			r.attrs["kid"] == "" {
			t.Errorf("the line %+v does not match a call of the root %+v", r, calls)
		}
		if !strings.Contains(out, "request_id="+r.attrs["request_id"]) {
			t.Errorf("the output does not carry the request id %s:\n%s", r.attrs["request_id"], out)
		}
	}
}

// The command takes the steps of atoom's record 0049 after its flags and before it reads anything, and goes on to make the
// generations when they pass; the same command with the root's flags left out is refused (the hardening tests).
func TestMintCommandHardensThenMakesTheGenerations(t *testing.T) {
	issuer := discovery(t)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	events, _ := stubHarden(t, func() (harden.Report, error) {
		return harden.Report{Steps: []string{"dumpable: 0"}, MemoryPath: harden.MemoryMlocked}, nil
	})
	var w bytes.Buffer
	if err := mint(m.args, &w); err != nil {
		t.Fatal(err)
	}
	if want := []string{"swap-hook", "harden"}; !slices.Equal(*events, want) {
		t.Fatalf("events = %v, want %v", *events, want)
	}
	if len(minted(w.String())) < 2 {
		t.Fatalf("the command made nothing:\n%s", w.String())
	}
}
