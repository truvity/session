package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/truvity/session/internal/audit"
)

// A bad --audit-scope ends every command that takes it when the flags are read: nothing else of these starts would work (no
// directory, table or key is there), so the refusal comes before any of them is touched.
func TestABadAuditScopeIsRefusedAtTheStart(t *testing.T) {
	// Should a command pass the check, it reaches no account of whoever runs the test.
	for k, v := range map[string]string{"AWS_LAMBDA_RUNTIME_API": "", "AWS_ENDPOINT_URL": "http://127.0.0.1:1", "AWS_REGION": "eu-west-1",
		"AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test", "AWS_SESSION_TOKEN": "", "AWS_PROFILE": "",
		"AWS_CONFIG_FILE": os.DevNull, "AWS_SHARED_CREDENTIALS_FILE": os.DevNull, "AWS_EC2_METADATA_DISABLED": "true"} {
		t.Setenv(k, v)
	}
	dir := t.TempDir()
	args := func(scope string, more ...string) []string {
		return append([]string{"--config-dir", dir, "--dynamodb-table", "t", "--audit-stdout", "--root-installation", testRootInstallation,
			"--root-key", "awskms", "--audit-scope", scope}, more...)
	}
	commands := map[string]func(scope string) error{
		"serve":            func(s string) error { return serve(args(s)) },
		"authorizer":       func(s string) error { return authorizer(args(s)) },
		"ring show":        func(s string) error { return ring(append([]string{"show"}, args(s)...), &bytes.Buffer{}) },
		"mint":             func(s string) error { return mint(args(s), &bytes.Buffer{}) },
		"data-keys rotate": func(s string) error { return dataKeysRotate(args(s), &bytes.Buffer{}) },
		"site erase": func(s string) error {
			return siteErase(args(s, "--erase-site", "docs", "--confirm", "docs"), &bytes.Buffer{}, &bytes.Buffer{})
		},
	}
	for name, run := range commands {
		for _, scope := range []string{"   ", strings.Repeat("a", 65), "a/b", "a b", ".a", "a@b"} {
			err := run(scope)
			if err == nil || !strings.Contains(err.Error(), "--audit-scope") || !strings.Contains(err.Error(), "for example production") {
				t.Errorf("%s with %q: %v", name, scope, err)
			}
		}
	}
	for _, scope := range []string{"", "local", "production", strings.Repeat("a", 64)} {
		if err := (serveFlags{auditScope: scope}).auditScopeChoice(); err != nil {
			t.Errorf("%q: %v", scope, err)
		}
	}
}

// The version of a build without flags, of the Lambda build of CI and of the images of master and of a snapshot is a release that
// the emitter takes, so a developer's build starts.
func TestTheVersionsOfTheBuildsAreReleases(t *testing.T) {
	tr, stop := audit.NewLines(&bytes.Buffer{}).Mount()
	defer stop()
	for _, release := range []string{version, "0.0.0-dev", "0.16.2", "0.0.0-master.0123456789ab", "0.0.0-snapshot.4f3f4f83dabc"} {
		if _, err := audit.New(audit.Options{Transport: tr, Pseudonyms: noPseudonyms{}, Release: release, Scope: auditScope("")}); err != nil {
			t.Errorf("%q: %v", release, err)
		}
	}
}
