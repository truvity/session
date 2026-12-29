package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"atoom.id/common/harden"
	"atoom.id/key/purpose"

	"github.com/truvity/session/internal/atoomx"
)

// --allow-memory-read-by-same-user (decision 0066) on the commands that do not serve, and the software keys it rules out.

// `mint`, `ring` and `site erase` take the service's flags as they are: they accept the flag and ignore it.
func TestTheCommandsThatDoNotServeIgnoreTheFlag(t *testing.T) {
	issuer := discovery(t)
	flag := "--" + harden.AllowFlag
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")})
	var taken []harden.Options
	_, _ = stubHarden(t, func() (harden.Report, error) { return harden.Report{MemoryPath: harden.MemoryMlocked}, nil })
	stubbed := hardenProcess
	hardenProcess = func(o harden.Options) (harden.Report, error) {
		taken = append(taken, o)
		return stubbed(o)
	}
	if err := mint(append(slices.Clone(m.args), flag), &bytes.Buffer{}); err != nil {
		t.Fatalf("mint: %v", err)
	}
	if len(taken) != 1 || taken[0] != (harden.Options{}) {
		t.Fatalf("mint hardened with %+v, want no leave at all", taken)
	}
	if err := ring(append(append([]string{"show"}, m.args...), "--audit-stdout", flag), &bytes.Buffer{}); err != nil {
		t.Fatalf("ring show: %v", err)
	}
	st := erasable(t, "docs", "wiki")
	if _, _, err := st.erase(t, "--erase-site", "docs", "--site", "wiki", flag); err != nil {
		t.Fatalf("site erase: %v", err)
	}
}

// A start that went on without the step opens no key on the software driver, named or by default, and says which.
func TestASoftwareKeyIsRefusedWhenTheMemoryIsNotClosed(t *testing.T) {
	issuer := discovery(t)
	missing := func() (harden.Report, error) {
		return harden.Report{Missing: []string{harden.StepDumpable}, MemoryPath: harden.MemoryMlocked}, nil
	}
	for name, run := range map[string]func([]string) error{"serve": serve, "authorizer": noListener(authorizer)} {
		for _, c := range []struct {
			name string
			keys []string
		}{
			{"by default", nil},
			{"named", []string{"--key", "wrapping=software"}},
		} {
			t.Run(name+" "+c.name, func(t *testing.T) {
				m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")}, c.keys...)
				_, _ = stubHarden(t, missing)
				buildApp = build
				t.Setenv("AWS_LAMBDA_RUNTIME_API", "127.0.0.1:1")
				args := newServeStand(t, m).args
				if name == "authorizer" {
					args = append(slices.Clone(m.args), "--audit-stdout")
					run = authorizer
				}
				err := run(args)
				if err == nil || !strings.Contains(err.Error(), "--"+harden.AllowFlag) || !strings.Contains(err.Error(), "software") ||
					!strings.Contains(err.Error(), "wrapping") {
					t.Fatalf("%v, want the refusal of the software wrapping key", err)
				}
				if left, rerr := os.ReadDir(flagValue(m.args, "--key-dir")); rerr != nil || len(left) != 0 {
					t.Fatalf("the software driver was opened: %v %v", left, rerr)
				}
			})
		}
	}
	// With the wrapping key on AWS KMS the start goes on: it ends later, at the generations that nobody made.
	t.Run("on KMS", func(t *testing.T) {
		m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", issuer, "")}, "--key", "wrapping=awskms")
		m.kms.AddAgreementKey("alias/session/vendor/wrapping")
		_, _ = stubHarden(t, missing)
		buildApp = build
		err := serveContext(t.Context(), newServeStand(t, m).args)
		if err == nil || !strings.Contains(err.Error(), "session mint") {
			t.Fatalf("serve = %v, want the start to reach the check of the generations", err)
		}
	})
}

func TestRefuseSoftwareKeys(t *testing.T) {
	slots := []atoomx.KeySlot{{Declaration: purpose.Declaration{Name: "a"}}, {Declaration: purpose.Declaration{Name: "b"}}}
	kms, sock := atoomx.KeyChoice{Driver: atoomx.DriverAWSKMS}, atoomx.KeyChoice{Driver: atoomx.DriverSocket}
	if err := refuseSoftwareKeys(slots, map[string]atoomx.KeyChoice{"a": kms, "b": sock}); err != nil {
		t.Fatal(err)
	}
	// A slot with no choice is on the software driver, as atoomx.OpenKeys takes it.
	for _, choices := range []map[string]atoomx.KeyChoice{{"a": kms}, {"a": kms, "b": {Driver: atoomx.DriverSoftware}},
		{"a": kms, "b": {Driver: atoomx.DriverLab}}} {
		if err := refuseSoftwareKeys(slots, choices); err == nil || !strings.Contains(err.Error(), "on it: b ") {
			t.Fatalf("%v: %v", choices, err)
		}
	}
}
