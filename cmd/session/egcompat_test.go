package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `session from-securitypolicy` writes the five files, and its site file passes `session check`.
func TestFromSecurityPolicyWritesFilesThatPassTheCheck(t *testing.T) {
	for _, c := range []string{"oidc-only", "oidc-jwt", "jwt-only", "level2"} {
		t.Run(c, func(t *testing.T) {
			out := t.TempDir()
			var stdout bytes.Buffer
			in := filepath.Join("..", "..", "internal", "egcompat", "testdata", c, "input.yaml")
			if err := fromSecurityPolicy([]string{"--out-dir", out, "--client-id", "session-docs", in}, strings.NewReader(""), &stdout); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"site.yaml", "extauth-securitypolicy.yaml", "session-routes.yaml", "client-registration.txt", "report.md"} {
				if st, err := os.Stat(filepath.Join(out, f)); err != nil || st.Size() == 0 {
					t.Fatalf("%s: %v", f, err)
				}
			}
			if !strings.Contains(stdout.String(), "report:") || !strings.Contains(stdout.String(), "report.md") {
				t.Fatalf("stdout: %s", stdout.String())
			}
			if err := check([]string{"--site", filepath.Join(out, "site.yaml")}); err != nil {
				t.Fatalf("session check: %v", err)
			}
		})
	}
}

func TestFromSecurityPolicyPrintsEverythingWithoutAnOutDirAndReadsStandardInput(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "egcompat", "testdata", "oidc-only", "input.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if err := fromSecurityPolicy([]string{"-"}, bytes.NewReader(b), &stdout); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"site.yaml", "extauth-securitypolicy.yaml", "session-routes.yaml", "client-registration.txt", "report.md"} {
		if !strings.Contains(stdout.String(), "# ===== "+name+" =====") {
			t.Errorf("no %s in the output", name)
		}
	}
}

func TestFromSecurityPolicyNeedsAFileAndRefusesBadInput(t *testing.T) {
	var stdout bytes.Buffer
	if err := fromSecurityPolicy(nil, strings.NewReader(""), &stdout); err == nil {
		t.Fatal("no file")
	}
	if err := fromSecurityPolicy([]string{"-"}, strings.NewReader("kind: HTTPRoute\nmetadata: {name: x}\n"), &stdout); err == nil ||
		!strings.Contains(err.Error(), "no SecurityPolicy") {
		t.Fatalf("no policy: %v", err)
	}
	if err := fromSecurityPolicy([]string{"-"}, strings.NewReader("a: [unterminated"), &stdout); err == nil {
		t.Fatal("not YAML")
	}
	if err := fromSecurityPolicy([]string{filepath.Join(t.TempDir(), "missing.yaml")}, strings.NewReader(""), &stdout); err == nil {
		t.Fatal("a missing file")
	}
}
