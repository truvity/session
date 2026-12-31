package charts_test

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// NATS over TLS with no credential yet, for the values of the token.
const natsAudit = "audit.transport=nats,audit.nats.url=tls://nats.example.com:4222,audit.nats.stream=audit,audit.nats.subject=audit.session"

func mustRender(t *testing.T, values string, args ...string) string {
	t.Helper()
	out, err := render(t, values, append([]string{"--set", "images.session.digest=" + digest}, args...)...)
	if err != nil {
		t.Fatalf("the chart does not render: %v\n%s", err, out)
	}

	return out
}

// marshal is one object as text, to look for what it holds.
func marshal(t *testing.T, o any) string {
	t.Helper()
	b, err := yaml.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// Each optional value set to its default, or to empty, renders byte for byte what the chart renders without it. The committed
// renders are the other half: they did not change when the values came.
func TestTheNewValuesAtTheirDefaultsChangeNothing(t *testing.T) {
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			got := mustRender(t, name,
				"--set-json", "commonLabels={}",
				"--set", "audit.nats.serviceAccountToken.enabled=false,audit.nats.serviceAccountToken.audience=nats",
				"--set-json", "networkPolicy.egress.serverRules=[]",
				"--set-json", "networkPolicy.egress.mintRules=[]",
				"--set-json", "networkPolicy.egress.dnsCIDRs=[]",
				"--set", "mint.backoffLimit=3,mint.startingDeadlineSeconds=1800",
				"--set-string", "mint.timeZone=",
				"--set", "podDisruptionBudget.minAvailable=1")
			want, err := os.ReadFile(filepath.Join("testdata", "golden", name+".yaml")) //nolint:gosec // a committed file of this package
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("the render differs from the committed one")
			}
		})
	}
}

// A projected token of the server's ServiceAccount is the NATS token: the server mounts it and the minter does not.
func TestTheProjectedNATSToken(t *testing.T) {
	const on = natsAudit + ",audit.nats.serviceAccountToken.enabled=true,audit.nats.serviceAccountToken.audience=nats"
	out := mustRender(t, "dynamodb", "--set", on, "--set", "audit.nats.serviceAccountToken.expirationSeconds=900")
	server := marshal(t, objects(t, out, "Deployment"))
	for _, w := range []string{"--audit-nats-token-file=/etc/session-nats/token/file", "mountPath: /etc/session-nats/token",
		"serviceAccountToken:", "audience: nats", "expirationSeconds: 900", "path: file"} {
		if !strings.Contains(server, w) {
			t.Errorf("the server's pods have no %q", w)
		}
	}
	// The file is readable: the server runs as uid 65532 and the volume is root's.
	volumes, _ := podSpec(objects(t, out, "Deployment")[0])["volumes"].([]any)
	var mode any
	for _, v := range volumes {
		if m, _ := v.(map[string]any); m["name"] == "nats-token" {
			projected, _ := m["projected"].(map[string]any)
			mode = projected["defaultMode"]
		}
	}
	if mode != 0o444 {
		t.Errorf("the mode of the token is %v, want 0444", mode)
	}
	for _, kind := range []string{"CronJob", "Job"} {
		if mint := marshal(t, objects(t, out, kind)); strings.Contains(mint, "nats") {
			t.Errorf("the %s has something of NATS:\n%s", kind, mint)
		}
	}
	if without := mustRender(t, "dynamodb", "--set", natsAudit); strings.Contains(without, "serviceAccountToken") ||
		strings.Contains(without, "--audit-nats-token-file") {
		t.Errorf("a token that was not asked for")
	}
}

// The egress rules of one component reach its policy only, the shared ones both, and DNS goes to the given addresses.
func TestTheEgressOfEachComponent(t *testing.T) {
	out := mustRender(t, "dynamodb", "--set", "networkPolicy.egress.enabled=true",
		"--set-json", `networkPolicy.egress.rules=[{"ports":[{"port":1111}]}]`,
		"--set-json", `networkPolicy.egress.serverRules=[{"ports":[{"port":2222}]}]`,
		"--set-json", `networkPolicy.egress.mintRules=[{"ports":[{"port":3333}]}]`,
		"--set-json", `networkPolicy.egress.dnsCIDRs=["192.0.2.10/32","192.0.2.11/32"]`)
	policies := objects(t, out, "NetworkPolicy")
	if len(policies) != 2 {
		t.Fatalf("want 2 policies, got %d", len(policies))
	}
	for i, c := range []struct{ name, own, other string }{{"session-server", "port: 2222", "port: 3333"}, {"session-mint", "port: 3333", "port: 2222"}} {
		text := marshal(t, policies[i])
		if !strings.Contains(text, "name: "+c.name) || !strings.Contains(text, "port: 1111") || !strings.Contains(text, c.own) || strings.Contains(text, c.other) {
			t.Errorf("%s: the rules are wrong:\n%s", c.name, text)
		}
		spec, _ := policies[i]["spec"].(map[string]any)
		dns := at(spec, "egress", 0)
		to := marshal(t, dns["to"])
		if !strings.Contains(to, "cidr: 192.0.2.10/32") || !strings.Contains(to, "cidr: 192.0.2.11/32") || !strings.Contains(marshal(t, dns["ports"]), "port: 53") {
			t.Errorf("%s: DNS is not limited:\n%s", c.name, text)
		}
	}
	// Without the addresses DNS goes anywhere.
	out = mustRender(t, "dynamodb", "--set", "networkPolicy.egress.enabled=true")
	for _, p := range objects(t, out, "NetworkPolicy") {
		spec, _ := p["spec"].(map[string]any)
		if at(spec, "egress", 0)["to"] != nil {
			t.Errorf("DNS is limited without dnsCIDRs")
		}
	}
}

// The minter's CronJob takes the three figures; the first Job keeps its own attempts.
func TestTheFiguresOfTheMinter(t *testing.T) {
	out := mustRender(t, "dynamodb", "--set", "mint.backoffLimit=0,mint.timeZone=Etc/UTC,mint.startingDeadlineSeconds=600")
	spec, _ := objects(t, out, "CronJob")[0]["spec"].(map[string]any)
	template, _ := spec["jobTemplate"].(map[string]any)
	job, _ := template["spec"].(map[string]any)
	if spec["timeZone"] != "Etc/UTC" || spec["startingDeadlineSeconds"] != 600 || job["backoffLimit"] != 0 {
		t.Errorf("the CronJob has %v, %v, %v", spec["timeZone"], spec["startingDeadlineSeconds"], job["backoffLimit"])
	}
	if first, _ := objects(t, out, "Job")[0]["spec"].(map[string]any); first["backoffLimit"] != 6 {
		t.Errorf("the first Job has backoffLimit %v", first["backoffLimit"])
	}
}

// The budget takes maxUnavailable in place of minAvailable.
func TestMaxUnavailableOfTheBudget(t *testing.T) {
	for set, want := range map[string]map[string]any{
		"podDisruptionBudget.maxUnavailable=1":   {"maxUnavailable": 1},
		"podDisruptionBudget.maxUnavailable=0":   {"maxUnavailable": 0},
		"podDisruptionBudget.maxUnavailable=50%": {"maxUnavailable": "50%"},
		"podDisruptionBudget.minAvailable=0":     {"minAvailable": 0},
		"podDisruptionBudget.enabled=true":       {"minAvailable": 1},
	} {
		spec, _ := objects(t, mustRender(t, "dynamodb", "--set", set), "PodDisruptionBudget")[0]["spec"].(map[string]any)
		delete(spec, "selector")
		if !reflect.DeepEqual(spec, want) {
			t.Errorf("--set %s: the budget says %v", set, spec)
		}
	}
}

// commonLabels are on every object and pod and in no selector; a label of the object's own wins.
func TestTheCommonLabels(t *testing.T) {
	out := mustRender(t, "monitoring", "--set", `commonLabels.app\.kubernetes\.io/part-of=web,commonLabels.team=one`,
		"--set", "podLabels.team=pods", "--set", "monitoring.podMonitor.labels.team=monitor", "--set", "monitoring.rules.labels.team=rules",
		"--set", "networkPolicy.egress.enabled=true")
	kinds := map[string]bool{}
	var labelled func(at string, o map[string]any)
	labelled = func(at string, o map[string]any) {
		for k, v := range o {
			m, isMap := v.(map[string]any)
			switch {
			case k == "selector" || k == "podSelector" || k == "labelSelector" || k == "matchLabels":
				if s := marshal(t, v); strings.Contains(s, "part-of") || strings.Contains(s, "team:") {
					t.Errorf("%s: a common label is in a selector:\n%s", at, s)
				}
			case k == "metadata" && isMap:
				l, _ := m["labels"].(map[string]any)
				if l["app.kubernetes.io/part-of"] != "web" || l["team"] == nil {
					t.Errorf("%s: metadata without the common labels: %v", at, l)
				}
			case isMap:
				labelled(at+"."+k, m)
			}
		}
	}
	for _, doc := range strings.Split(out, "\n---\n") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatal(err)
		}
		if o == nil {
			continue
		}
		kind, _ := o["kind"].(string)
		kinds[kind] = true
		if o["metadata"] == nil {
			t.Errorf("%s has no metadata", kind)
		}
		labelled(kind, o)
		team := map[string]string{"PodMonitor": "monitor", "PrometheusRule": "rules"}[kind]
		if team == "" {
			team = "one"
		}
		if m, _ := o["metadata"].(map[string]any); marshal(t, m["labels"]) == "" || !strings.Contains(marshal(t, m["labels"]), "team: "+team+"\n") {
			t.Errorf("%s: the label team is not %q: %v", kind, team, m["labels"])
		}
		if pod := marshal(t, o["spec"]); podSpec(o) != nil && !strings.Contains(pod, "team: pods\n") {
			t.Errorf("%s: podLabels do not win in the pods", kind)
		}
	}
	for _, k := range []string{"ConfigMap", "Deployment", "CronJob", "Job", "NetworkPolicy", "PodDisruptionBudget", "PodMonitor",
		"PrometheusRule", "Service", "ServiceAccount"} {
		if !kinds[k] {
			t.Errorf("no %s was looked at", k)
		}
	}
}

// What the new values refuse.
func TestWhatTheNewValuesRefuse(t *testing.T) {
	token := natsAudit + ",audit.nats.serviceAccountToken.enabled=true,audit.nats.serviceAccountToken.audience=nats"
	cases := map[string]struct{ set, want string }{
		"a token without an audience":   {natsAudit + ",audit.nats.serviceAccountToken.enabled=true", "audience is required"},
		"a token and a token Secret":    {token + ",audit.nats.tokenSecret.name=s,audit.nats.tokenSecret.key=k", "one credential for NATS"},
		"a token and a credentials one": {token + ",audit.nats.credsSecret.name=s,audit.nats.credsSecret.key=k", "one credential for NATS"},
		"a token that lives too short":  {token + ",audit.nats.serviceAccountToken.expirationSeconds=60", "expirationSeconds"},
		"both figures of the budget":    {"podDisruptionBudget.minAvailable=1,podDisruptionBudget.maxUnavailable=1", "/podDisruptionBudget"},
		"an address that is no CIDR":    {"networkPolicy.egress.dnsCIDRs[0]=dns.example.com", "/networkPolicy/egress/dnsCIDRs"},
		"a negative backoffLimit":       {"mint.backoffLimit=-1", "/mint/backoffLimit"},
	}
	for _, k := range []string{`app\.kubernetes\.io/name`, `app\.kubernetes\.io/instance`, `app\.kubernetes\.io/component`,
		`app\.kubernetes\.io/version`, `app\.kubernetes\.io/managed-by`, `helm\.sh/chart`} {
		cases["the chart's own label "+k] = struct{ set, want string }{"commonLabels." + k + "=x", "the chart sets this label itself"}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := render(t, "dynamodb", "--set", "images.session.digest="+digest, "--set", c.set)
			if err == nil || !strings.Contains(out, c.want) {
				t.Errorf("want a refusal with %q: %v\n%s", c.want, err, out)
			}
		})
	}
}

// What docs/how-to/move-to-the-chart.md says of the chart's pods: the name label that an old selector finds, the ports, none on
// the minter's pods, and nameOverride takes the pods out of such a selector.
func TestWhatTheMovePageSaysOfThePods(t *testing.T) {
	for override, name := range map[string]string{"": "session", "session-chart": "session-chart"} {
		out := mustRender(t, "dynamodb", "--set", "nameOverride="+override, "--set", "checks.http=true,checks.nginx=true")
		for _, kind := range []string{"Deployment", "CronJob"} {
			o := objects(t, out, kind)[0]
			spec, _ := o["spec"].(map[string]any)
			if kind == "CronJob" {
				job, _ := spec["jobTemplate"].(map[string]any)
				spec, _ = job["spec"].(map[string]any)
			}
			template, _ := spec["template"].(map[string]any)
			metadata, _ := template["metadata"].(map[string]any)
			labels, _ := metadata["labels"].(map[string]any)
			if labels["app.kubernetes.io/name"] != name {
				t.Errorf("%q, %s: the name label is %v", override, kind, labels["app.kubernetes.io/name"])
			}
			var ports []string
			list, _ := at(podSpec(o), "containers", 0)["ports"].([]any)
			for _, p := range list {
				ports = append(ports, strings.Join(strings.Fields(marshal(t, p)), " "))
			}
			var want []string
			if kind == "Deployment" {
				want = []string{"containerPort: 8080 name: http", "containerPort: 9001 name: check-grpc", "containerPort: 9002 name: check-http",
					"containerPort: 9003 name: check-nginx", "containerPort: 9090 name: admin"}
			}
			if !slices.Equal(ports, want) {
				t.Errorf("%s: the ports are %v", kind, ports)
			}
		}
	}
}
