package charts_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/truvity/session/charts"
	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/sites"
	"github.com/truvity/session/internal/storetest"
	"github.com/truvity/session/internal/telemetry"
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
		"longest-mint.yaml":   {"--set", "monitoring.rules.mint.maxAgeHours=22"},
		"ten-percent.yaml":    {"--set", "monitoring.rules.unavailablePercent=10,monitoring.rules.job=scrape: session"},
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

// alertPages is where the runbook pages are, one for each alert.
const alertPages = "../docs/how-to/alerts"

// Each alert says what it is, has its page in the form of a runbook, and keeps its entry in docs/install.md, where the alerts of
// released charts link. A page that no alert has says in which release its alert was removed.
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
	alerts := map[string]bool{}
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
			name := strings.ToLower(r.Alert)
			alerts[name+".md"] = true
			if !strings.HasSuffix(r.Annotations["runbook_url"], "/blob/master/docs/how-to/alerts/"+name+".md") {
				t.Errorf("%s: the runbook is %s", r.Alert, r.Annotations["runbook_url"])
			}
			entry := `(?m)^#+ ` + r.Alert + `\n\n[^#]*\nRunbook: \[` + r.Alert + `\]\(how-to/alerts/` + name + `\.md\)\.$`
			if !regexp.MustCompile(entry).Match(doc) {
				t.Errorf("docs/install.md has no section %s that links its runbook", r.Alert)
			}
			page, err := os.ReadFile(filepath.Join(alertPages, name+".md")) //nolint:gosec // a committed file of this repository
			if err != nil {
				t.Errorf("%s: %v", r.Alert, err)
				continue
			}
			if !strings.HasPrefix(string(page), "# "+r.Alert+"\n") {
				t.Errorf("%s: the page does not start with its name", r.Alert)
			}
			for _, h := range []string{"Purpose", "Preconditions", "Before you start", "Steps", "Afterwards"} {
				if !regexp.MustCompile(`(?m)^## [0-9]\. ` + h + `$`).Match(page) {
					t.Errorf("%s: the page has no heading %q", r.Alert, h)
				}
			}
		}
	}
	if seen == 0 {
		t.Error("no alert")
	}
	pages, err := os.ReadDir(alertPages)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pages {
		if alerts[p.Name()] {
			continue
		}
		page, err := os.ReadFile(filepath.Join(alertPages, p.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(page), "Removed in") {
			t.Errorf("%s: no alert has this page, and it does not say \"Removed in\"", p.Name())
		}
	}
}

// The runbook of an alert is the page of the release that the chart is of. A chart from git or from a snapshot build has no tag.
func TestRunbooksAreOfTheRelease(t *testing.T) {
	for version, ref := range map[string]string{"1.2.3": "v1.2.3", "0.0.0": "master", "0.0.0-snapshot.abc1234": "master"} {
		t.Run(version, func(t *testing.T) {
			// helm template takes no --version for a chart in a directory: the copy gets the version, as a release does.
			dir := t.TempDir()
			if err := os.CopyFS(dir, charts.Files); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "session", "Chart.yaml")
			b, err := os.ReadFile(path) //nolint:gosec // a temporary directory of this test
			if err != nil {
				t.Fatal(err)
			}
			b = regexp.MustCompile(`(?m)^version: .*$`).ReplaceAll(b, []byte("version: "+version))
			if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // G703: a temporary directory of this test
				t.Fatal(err)
			}
			out, err := exec.Command("helm", "template", "session", filepath.Join(dir, "session"), "--namespace", "session", //nolint:gosec // the arguments are this test's own
				"--set", "images.session.digest="+digest, "--values", filepath.Join("testdata", "monitoring.yaml")).CombinedOutput()
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, out)
			}
			links := regexp.MustCompile(`runbook_url: (\S+)`).FindAllStringSubmatch(string(out), -1)
			if len(links) == 0 {
				t.Fatal("no runbook_url")
			}
			want := "https://github.com/truvity/session/blob/" + ref + "/docs/how-to/alerts/"
			for _, l := range links {
				if !strings.HasPrefix(l[1], want) {
					t.Errorf("the runbook is %s, not under %s", l[1], want)
				}
			}
		})
	}
}

// Every series of session that an alert reads is one that the service writes, with the label values that the alert names: a real
// core answers one check of each outcome, and its /metrics has them.
func TestTheAlertsReadWhatTheServiceWrites(t *testing.T) {
	written := metrics(t)
	b, err := os.ReadFile(filepath.Join(rules(t), "rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	read := regexp.MustCompile(`\b(session_[a-z_]+)\{([^}]*)\}`).FindAllStringSubmatch(string(b), -1)
	if len(read) == 0 {
		t.Fatal("no series")
	}
	for _, r := range read {
		if !strings.Contains(written, "\n"+r[1]+"{") && !strings.Contains(written, "\n"+r[1]+" ") {
			t.Errorf("an alert reads %s, which /metrics does not have", r[1])
		}
		// A value that an alert leaves out (!=) must exist too, or it leaves out nothing.
		for _, m := range regexp.MustCompile(`(\w+)!?=("[^"]*")`).FindAllStringSubmatch(r[2], -1) {
			if m[1] == "namespace" || m[1] == "job" {
				continue // the scrape sets them
			}
			if !regexp.MustCompile(`(?m)^` + r[1] + `\{[^}]*\b` + m[1] + `=` + m[2]).MatchString(written) {
				t.Errorf("an alert reads %s with %s=%s, which /metrics does not have", r[1], m[1], m[2])
			}
		}
	}
	for _, label := range []string{"site", "reason", "kind"} {
		if !strings.Contains(written, label+`="`) {
			t.Errorf("the alerts group by %s, which /metrics does not have", label)
		}
	}
}

// anySignature takes every token as signed by the issuer.
type anySignature struct{}

func (anySignature) Verify(_ context.Context, raw string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.Split(raw, ".")[1])
}

// metrics is the /metrics of one site after a check that passes, a bearer that is accepted, a check that is refused, one whose caller
// went away, and one while the store is down.
func metrics(t *testing.T) string {
	t.Helper()
	const issuer = "https://issuer.example.test"
	store := storetest.New(time.Now)
	items, stop := store.Client()
	t.Cleanup(stop)
	c, err := core.New(core.Options{
		Rules: core.Rules{
			Site: "docs", Host: "docs.example.test",
			Issuers: []core.SiteIssuer{{ID: "corp", Identifier: issuer}},
			Routes: []core.Route{
				{Prefix: "/assets/", Mode: core.ModePublic},
				{Name: "robots", Prefix: "/robots/", Mode: core.ModeSession, Callers: core.CallersBearer, Bearer: core.BearerRoute{Audience: "robots"}},
				{Prefix: "/", Mode: core.ModeSession},
			},
		},
		Items:  items,
		Seal:   sealertest.New(t),
		Bearer: map[string]core.BearerVerifier{issuer: anySignature{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	table, err := sites.New([]*sites.Site{{Name: "docs", Host: "docs.example.test", Core: c}}, sites.Options{})
	if err != nil {
		t.Fatal(err)
	}
	site, ok := table.Site("docs.example.test")
	if !ok {
		t.Fatal("no site")
	}
	site.Rings("identity-header")
	now := time.Now().Unix()
	token := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"`+core.BearerTypATJWT+`"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"iss":%q,"sub":"robot","aud":"robots","iat":%d,"exp":%d}`, issuer, now, now+60)) + ".c2ln"
	check := func(ctx context.Context, path string, want core.Outcome) {
		t.Helper()
		r := core.Request{Method: http.MethodGet, Host: "docs.example.test", Path: path, Header: http.Header{
			"Cookie": {c.CookieName() + "=" + core.NewID()}, "Authorization": {"Bearer " + token},
		}}
		if d := table.Check(ctx, r); d.Outcome != want {
			t.Fatalf("%s: outcome %v, want %v (%s)", path, d.Outcome, want, d.Reason)
		}
	}
	check(t.Context(), "/assets/logo.svg", core.Allow)
	check(t.Context(), "/robots/x", core.Allow)
	check(t.Context(), "/api/x", core.Deny)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	check(gone, "/api/x", core.Unavailable)
	store.Down.Store(true)
	check(t.Context(), "/api/x", core.Unavailable)
	var b strings.Builder
	// The page of /metrics as serve writes it, without telemetry.
	var off *telemetry.Telemetry
	if err := off.WritePage(t.Context(), &b, table.WriteMetrics, telemetry.Families(), table.Samples); err != nil {
		t.Fatal(err)
	}

	return b.String()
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
	for _, c := range []struct{ values, set, want string }{
		{"dynamodb", "monitoring.podMonitor.enabled=true", "networkPolicy.metricsFrom is required"},
		{"dynamodb", "monitoring.rules.enabled=true", "monitoring.rules.enabled needs"},
		{"dynamodb", "monitoring.rules.mint.maxAgeHours=23", "/monitoring/rules/mint/maxAgeHours"},
		{"dynamodb", "monitoring.podMonitor.interval=often", "/monitoring/podMonitor/interval"},
		{"dynamodb", "monitoring.podMonitor.interval=0s", "/monitoring/podMonitor/interval"},
		{"dynamodb", "monitoring.rules.unavailablePercent=100", "/monitoring/rules/unavailablePercent"},
		{"monitoring", "monitoring.podMonitor.interval=5m", "monitoring.podMonitor.interval must be 1m or less"},
		{"monitoring", "monitoring.podMonitor.interval=61s", "monitoring.podMonitor.interval must be 1m or less"},
	} {
		out, err := render(t, c.values, "--set", "images.session.digest="+digest, "--set", c.set)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: want a refusal with %q: %v\n%s", c.set, c.want, err, out)
		}
	}
	for _, set := range []string{"monitoring.podMonitor.interval=1m", "monitoring.podMonitor.interval=", "monitoring.podMonitor.interval=null", "monitoring.podMonitor.interval=5m,monitoring.rules.enabled=false"} {
		if out, err := render(t, "monitoring", "--set", "images.session.digest="+digest, "--set", set); err != nil {
			t.Errorf("%s is refused: %v\n%s", set, err, out)
		}
	}
}
