package charts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/truvity/session/charts"
)

// renderReused renders the chart as `helm upgrade --reuse-values` from 0.15.3 does: with that release's values.yaml in place of
// the chart's own, so that no default that came later is there.
func renderReused(t *testing.T, values string, args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, charts.Files); err != nil {
		t.Fatal(err)
	}
	released, err := charts.Files.ReadFile("testdata/released/values-v0.15.3.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "session", "values.yaml"), released, 0o600); err != nil {
		t.Fatal(err)
	}
	all := append([]string{
		"template", "session", filepath.Join(dir, "session"), "--namespace", "session",
		"--values", filepath.Join(dir, "testdata", values+".yaml"), "--set", "images.session.digest=" + digest,
	}, args...)
	out, err := exec.Command("helm", all...).CombinedOutput() //nolint:gosec // the arguments are this test's own

	return string(out), err
}

// The default image of the store driver is in values.yaml and moves with atoom: a reused one is the older, by design.
var driverImage = regexp.MustCompile(`ghcr\.io/opwerm/atoom-store-rqlite:\S+`)

// With the values of 0.15.3 the chart renders what it rendered then: the committed renders.
func TestTheValuesOfTheReleaseRenderTheSameObjects(t *testing.T) {
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := renderReused(t, name)
			if err != nil {
				t.Fatalf("the chart does not render: %v\n%s", err, got)
			}
			want, err := os.ReadFile(filepath.Join("testdata", "golden", name+".yaml")) //nolint:gosec // a committed file of this package
			if err != nil {
				t.Fatal(err)
			}
			if driverImage.ReplaceAllString(got, "DRIVER") != driverImage.ReplaceAllString(string(want), "DRIVER") {
				t.Errorf("the render differs from the committed one:\n%s", got)
			}
		})
	}
}

// The same with NATS, which no committed render has, and with one of the later values set on top of the old ones.
func TestLaterValuesOnTheValuesOfTheRelease(t *testing.T) {
	const token = natsAudit + ",audit.nats.serviceAccountToken.enabled=true,audit.nats.serviceAccountToken.audience=nats"
	for name, c := range map[string]struct {
		set        string
		want, none []string
	}{
		"NATS without a token":       {natsAudit, []string{"--audit-nats=tls://nats.example.com:4222"}, []string{"nats-token"}},
		"a token without a lifetime": {token, []string{"expirationSeconds: 3600"}, nil},
		"no attempt but the first":   {"mint.backoffLimit=0", []string{"backoffLimit: 0", "startingDeadlineSeconds: 1800"}, []string{"backoffLimit: 3"}},
		"maxUnavailable":             {"podDisruptionBudget.minAvailable=null,podDisruptionBudget.maxUnavailable=1", []string{"maxUnavailable: 1\n  selector"}, []string{"minAvailable"}},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := renderReused(t, "dynamodb", "--set", c.set)
			if err != nil {
				t.Fatalf("the chart does not render: %v\n%s", err, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("no %q", w)
				}
			}
			for _, n := range c.none {
				if strings.Contains(out, n) {
					t.Errorf("%q is there", n)
				}
			}
		})
	}
}

// The schema holds on reused values too: an absent key passes it, and a wrong one is refused.
func TestTheSchemaOnReusedValues(t *testing.T) {
	for set, want := range map[string]string{
		"mint.startingDeadlineSeconds=9":       "/mint/startingDeadlineSeconds",
		"mint.startingDeadlineSeconds=0":       "/mint/startingDeadlineSeconds",
		"podDisruptionBudget.maxUnavailable=1": "/podDisruptionBudget", // the release's minAvailable is still there
	} {
		for how, f := range map[string]func() (string, error){
			"reused": func() (string, error) { return renderReused(t, "dynamodb", "--set", set) },
			"fresh": func() (string, error) {
				return render(t, "dynamodb", "--set", "images.session.digest="+digest, "--set", set+",podDisruptionBudget.minAvailable=1")
			},
		} {
			if out, err := f(); err == nil || !strings.Contains(out, want) {
				t.Errorf("%s, --set %s: want a refusal at %s: %v\n%s", how, set, want, err, out)
			}
		}
	}
}
