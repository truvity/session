package charts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/truvity/session/charts"
)

// objects are the documents of a render of one kind.
func objects(t *testing.T, out, kind string) []map[string]any {
	t.Helper()
	var found []map[string]any
	for _, doc := range strings.Split(out, "\n---\n") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatal(err)
		}
		if o["kind"] == kind {
			found = append(found, o)
		}
	}

	return found
}

// The alerts, as promtool reads them: the rules are valid, and they fire on what they are for and on nothing else
// (charts/testdata/alerts).
func TestTheAlerts(t *testing.T) {
	for file, args := range map[string][]string{
		"tests.yaml":          nil,
		"after-the-move.yaml": {"--set", "monitoring.rules.skippedRingEntries=3"},
	} {
		t.Run(file, func(t *testing.T) {
			dir := rules(t, args...)
			test, err := charts.Files.ReadFile("testdata/alerts/" + file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, file), test, 0o600); err != nil {
				t.Fatal(err)
			}
			promtool(t, dir, "check", "rules", "--lint=all", "--lint-fatal", "rules.yaml")
			promtool(t, dir, "test", "rules", file)
		})
	}
}

// rules renders the chart with the alerts and writes them as a rule file, rules.yaml, into a new directory.
func rules(t *testing.T, args ...string) string {
	t.Helper()
	out, err := render(t, "monitoring", append([]string{"--set", "images.session.digest=" + digest}, args...)...)
	if err != nil {
		t.Fatalf("the chart does not render: %v\n%s", err, out)
	}
	found := objects(t, out, "PrometheusRule")
	if len(found) != 1 {
		t.Fatalf("want one PrometheusRule, got %d", len(found))
	}
	spec, err := yaml.Marshal(found[0]["spec"])
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rules.yaml"), spec, 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

func promtool(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("promtool", args...) //nolint:gosec // the arguments are this test's own
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("promtool %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// Each alert says what it is, and its runbook is a section of docs/install.md that exists.
func TestEveryAlertHasItsRunbook(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "docs", "install.md"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(rules(t), "rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []struct {
			Rules []struct {
				Alert       string            `yaml:"alert"`
				Labels      map[string]string `yaml:"labels"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, g := range file.Groups {
		for _, r := range g.Rules {
			seen++
			for _, a := range []string{"summary", "description", "runbook_url"} {
				if r.Annotations[a] == "" {
					t.Errorf("%s: no %s", r.Alert, a)
				}
			}
			if s := r.Labels["severity"]; s != "warning" && s != "critical" {
				t.Errorf("%s: severity %q", r.Alert, s)
			}
			if !strings.HasSuffix(r.Annotations["runbook_url"], "/docs/install.md#"+strings.ToLower(r.Alert)) {
				t.Errorf("%s: the runbook is %s", r.Alert, r.Annotations["runbook_url"])
			}
			if !regexp.MustCompile(`(?m)^#+ ` + r.Alert + `$`).Match(doc) {
				t.Errorf("docs/install.md has no section %s", r.Alert)
			}
		}
	}
	if seen == 0 {
		t.Error("no alert")
	}
}

// Every series of session that an alert reads is one that the service writes: the names are in the source of /metrics.
func TestTheAlertsReadWhatTheServiceWrites(t *testing.T) {
	var source strings.Builder
	for _, name := range []string{"core/metrics.go", "internal/sites/sites.go"} {
		b, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		source.Write(b)
	}
	b, err := os.ReadFile(filepath.Join(rules(t), "rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	names := regexp.MustCompile(`\bsession_[a-z_]+`).FindAllString(string(b), -1)
	if len(names) == 0 {
		t.Fatal("no series")
	}
	for _, name := range names {
		if !regexp.MustCompile(`\b` + name + `\b`).MatchString(source.String()) {
			t.Errorf("an alert reads %s, which /metrics does not have", name)
		}
	}
}

// The scrape reaches the pods and gets through the NetworkPolicy: the PodMonitor names a port of the server's container and
// selects the server alone, and the policy lets the named scraper to that port.
func TestTheScrapeGetsThrough(t *testing.T) {
	out, err := render(t, "monitoring", "--set", "images.session.digest="+digest)
	if err != nil {
		t.Fatalf("the chart does not render: %v\n%s", err, out)
	}
	monitors := objects(t, out, "PodMonitor")
	if len(monitors) != 1 {
		t.Fatalf("want one PodMonitor, got %d", len(monitors))
	}
	spec, _ := monitors[0]["spec"].(map[string]any)
	port, _ := at(spec, "podMetricsEndpoints", 0)["port"].(string)
	selector, _ := yaml.Marshal(spec["selector"])
	number := 0
	for _, o := range objects(t, out, "Deployment") {
		ports, _ := at(podSpec(o), "containers", 0)["ports"].([]any)
		for _, p := range ports {
			if m, _ := p.(map[string]any); m["name"] == port {
				number, _ = m["containerPort"].(int)
			}
		}
		dspec, _ := o["spec"].(map[string]any)
		if want, _ := yaml.Marshal(dspec["selector"]); string(want) != string(selector) {
			t.Errorf("the PodMonitor selects\n%s, the Deployment\n%s", selector, want)
		}
	}
	if number == 0 {
		t.Fatalf("no container port %q", port)
	}
	admitted := false
	for _, o := range objects(t, out, "NetworkPolicy") {
		nspec, _ := o["spec"].(map[string]any)
		ingress, _ := nspec["ingress"].([]any)
		for i := range ingress {
			rule := at(nspec, "ingress", i)
			from, _ := yaml.Marshal(rule["from"])
			if at(rule, "ports", 0)["port"] == number && strings.Contains(string(from), "monitoring") {
				admitted = true
			}
		}
	}
	if !admitted {
		t.Errorf("no NetworkPolicy admits the scraper to port %d", number)
	}
}

// Both are off by default, each has a switch of its own, and what cannot work is refused.
func TestTheMonitoringSwitches(t *testing.T) {
	for name, c := range map[string]struct {
		values         string
		args           []string
		monitor, rules int
	}{
		"the default":          {"dynamodb", nil, 0, 0},
		"the monitor alone":    {"monitoring", []string{"--set", "monitoring.rules.enabled=false"}, 1, 0},
		"no policy":            {"dynamodb", []string{"--set", "monitoring.podMonitor.enabled=true,networkPolicy.enabled=false"}, 1, 0},
		"a scrape of your own": {"dynamodb", []string{"--set", "monitoring.rules.enabled=true,monitoring.rules.job=mine"}, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := render(t, c.values, append([]string{"--set", "images.session.digest=" + digest}, c.args...)...)
			if err != nil {
				t.Fatalf("the chart does not render: %v\n%s", err, out)
			}
			if m, r := len(objects(t, out, "PodMonitor")), len(objects(t, out, "PrometheusRule")); m != c.monitor || r != c.rules {
				t.Errorf("want %d PodMonitor and %d PrometheusRule, got %d and %d", c.monitor, c.rules, m, r)
			}
			if c.rules == 1 && !strings.Contains(out, `job="mine"`) {
				t.Error("the alerts do not read the named job")
			}
		})
	}
	out, err := render(t, "monitoring", "--set", "images.session.digest="+digest, "--set", "monitoring.rules.mint.enabled=false")
	if err != nil || strings.Contains(out, "kube_cronjob") {
		t.Errorf("the alert on mint is not off: %v", err)
	}
	for want, args := range map[string][]string{
		"networkPolicy.metricsFrom is required": {"--set", "monitoring.podMonitor.enabled=true"},
		"monitoring.rules.enabled needs":        {"--set", "monitoring.rules.enabled=true"},
		"/monitoring/rules/mint/maxAgeHours":    {"--set", "monitoring.rules.mint.maxAgeHours=23"},
		"/monitoring/podMonitor/interval":       {"--set", "monitoring.podMonitor.interval=often"},
		"/monitoring/rules/unavailablePercent":  {"--set", "monitoring.rules.unavailablePercent=100"},
	} {
		out, err := render(t, "dynamodb", append([]string{"--set", "images.session.digest=" + digest}, args...)...)
		if err == nil || !strings.Contains(out, want) {
			t.Errorf("%v: want a refusal with %q: %v\n%s", args, want, err, out)
		}
	}
}
