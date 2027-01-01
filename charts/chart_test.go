package charts_test

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/truvity/session/charts"
	"github.com/truvity/session/internal/audit"
)

// The digest a release would put in, made up so that the renders do not change from build to build.
const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

var cases = []string{"dynamodb", "monitoring", "postgres", "socket", "telemetry", "under-root"}

func render(t *testing.T, values string, args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, charts.Files); err != nil {
		t.Fatal(err)
	}
	all := append([]string{
		"template", "session", filepath.Join(dir, "session"), "--namespace", "session",
		"--values", filepath.Join(dir, "testdata", values+".yaml"),
	}, args...)
	out, err := exec.Command("helm", all...).CombinedOutput() //nolint:gosec // the arguments are this test's own

	return string(out), err
}

// The committed renders: what a change to a template does is read in the diff of these files. `just golden` writes them.
func TestWhatTheChartRenders(t *testing.T) {
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := render(t, name, "--set", "images.session.digest="+digest)
			if err != nil {
				t.Fatalf("the chart does not render: %v\n%s", err, out)
			}
			golden := filepath.Join("testdata", "golden", name+".yaml")
			if os.Getenv("UPDATE_GOLDEN") != "" {
				if err := os.MkdirAll(filepath.Dir(golden), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, []byte(out), 0o600); err != nil {
					t.Fatal(err)
				}

				return
			}
			want, err := os.ReadFile(golden) //nolint:gosec // a committed file of this package
			if err != nil {
				t.Fatal(err)
			}
			if out != string(want) {
				t.Errorf("the render differs from %s: run `just golden` and read the diff", golden)
			}
		})
	}
}

// An image is taken by digest and by nothing else.
func TestTheImageIsRequiredByDigest(t *testing.T) {
	for _, args := range [][]string{nil, {"--set", "images.session.tag=0.11.0"}} {
		out, err := render(t, "dynamodb", args...)
		if err == nil || !strings.Contains(out, "images.session.digest is required") {
			t.Errorf("rendered without a digest (%v): %v\n%s", args, err, out)
		}
	}
}

// The schema is strict: a misspelled key fails the render and is not ignored.
func TestAnUnknownValueIsRefused(t *testing.T) {
	for _, set := range []string{"replicaCout=3", "images.session.tga=x", "store.dynamodb.tabel=x", "networkPolicy.proxyfrom=x"} {
		out, err := render(t, "dynamodb", "--set", "images.session.digest="+digest, "--set", set)
		if err == nil {
			t.Errorf("--set %s was accepted\n%s", set, out)
		}
	}
}

// A driver sidecar is taken by digest too, and the default driver images are used only when a driver is chosen.
func TestTheDriverImages(t *testing.T) {
	out, err := render(t, "socket", "--set", "images.session.digest="+digest, "--set", "keys.socket.serveSidecar.image=example.com/key-driver:1")
	if err == nil || !strings.Contains(out, "keys.socket.serveSidecar.image is required, by digest") {
		t.Errorf("a sidecar by tag was accepted: %v\n%s", err, out)
	}
	out, err = render(t, "dynamodb", "--set", "images.session.digest="+digest)
	if err != nil || strings.Contains(out, "atoom-") {
		t.Errorf("a driver image without a driver sidecar: %v\n%s", err, out)
	}
}

// What must fail the install, and with which words.
func TestWhatIsRefused(t *testing.T) {
	software := []string{"--set", "keys.wrapping=software", "--set", "keys.software.existingClaim=keys"}
	for name, c := range map[string]struct {
		values string
		args   []string
		want   string
	}{
		"a key sidecar has no default image": {"socket", []string{"--set", "keys.socket.serveSidecar.image=null"}, "keys.socket.serveSidecar.image is required"},
		"the server's driver without args":   {"socket", []string{"--set", "keys.socket.serveSidecar.args=null"}, "keys.socket.serveSidecar.args is required"},
		"the minter's driver without args":   {"socket", []string{"--set", "keys.socket.mintSidecar.args=null"}, "keys.socket.mintSidecar.args is required"},
		"the store driver without args":      {"socket", []string{"--set", "store.socket.sidecar.args=null"}, "store.socket.sidecar.args is required"},
		"one account for both": {
			"dynamodb",
			[]string{"--set", "serviceAccount.name=one", "--set", "mint.serviceAccount.name=one"},
			"need identities of their own",
		},
		"one existing account for both": {
			"dynamodb",
			[]string{"--set", "serviceAccount.create=false,serviceAccount.name=one", "--set", "mint.serviceAccount.create=false,mint.serviceAccount.name=one"},
			"need identities of their own",
		},
		"first-form wraps with proven entries": {"dynamodb", []string{"--set", "keys.wraps=first-form"}, "goes with keys.entries=unproven"},
		"an unknown stage value":               {"dynamodb", []string{"--set", "keys.entries=other"}, "/keys/entries"},
		"key files with an fsGroup":            {"dynamodb", append([]string{"--set", "fsGroup=65532"}, software...), "cannot have an fsGroup"},
		"credentials in the NATS URL":          {"dynamodb", []string{"--set", "audit.transport=nats,audit.nats.url=nats://u:p@nats:4222,audit.nats.stream=s,audit.nats.subject=a"}, "must not hold credentials"},
		"an empty site document":               {"dynamodb", []string{"--set-string", "config.documents.site="}, "/config/documents/site"},
		"a null site document":                 {"dynamodb", []string{"--set-json", `config.documents={"site":null}`}, "site"},
		"a document that is no text":           {"dynamodb", []string{"--set-json", `config.documents={"site":{"a":"b"}}`}, "/config/documents/site"},
		"telemetry over plain http":            {"telemetry", []string{"--set", "telemetry.endpoint=http://collector.observability:4318"}, "telemetry.allowPlainHttp=true"},
		"a CA for plain http":                  {"telemetry", []string{"--set", "telemetry.endpoint=http://collector.observability:4318,telemetry.allowPlainHttp=true"}, "goes with an https:// endpoint"},
		"two CAs of the collector":             {"telemetry", []string{"--set", "telemetry.caSecret.name=a,telemetry.caSecret.key=b"}, "one of telemetry.caSecret and telemetry.caConfigMap"},
		"credentials in the endpoint":          {"telemetry", []string{"--set", "telemetry.endpoint=https://u:p@collector.example.com"}, "/telemetry/endpoint"},
		"a collector behind the policy":        {"telemetry", []string{"--set-json", "telemetry.egress.to=[]"}, "telemetry.egress.to is required"},
		"a secret without its key":             {"telemetry", []string{"--set", "telemetry.headersSecret.key=null"}, "/telemetry/headersSecret"},
		"a sample ratio above one":             {"telemetry", []string{"--set", "telemetry.sampleRatio=2"}, "/telemetry/sampleRatio"},
		"no wrapping key and wrapped":          {"under-root", []string{"--set", "keys.dataKeys=wrapped"}, "keys.wrapping is required"},
		"a wrapping key under the root":        {"under-root", []string{"--set", "keys.wrapping=awskms"}, "keys.wrapping must be empty"},
		"a wrapping slot under the root":       {"under-root", []string{"--set", "keys.extra[0]=wrapping=awskms"}, "there is no wrapping key"},
		"a site's wrapping slot under it":      {"under-root", []string{"--set", "keys.extra[0]=docs/wrapping=awskms"}, "there is no wrapping key"},
		"a wrapping key in extraArgs":          {"under-root", []string{"--set", "extraArgs[0]=--key=wrapping=awskms"}, "extraArgs has"},
		"the same in two arguments":            {"under-root", []string{"--set", "extraArgs[0]=--key,extraArgs[1]=wrapping=awskms"}, "extraArgs has"},
		"first-form wraps under the root":      {"under-root", []string{"--set", "keys.wraps=first-form,keys.entries=unproven"}, "does not go with keys.dataKeys=under-root"},
		"another word for the data keys":       {"under-root", []string{"--set", "keys.dataKeys=root"}, "/keys/dataKeys"},
		"an attribute that splits the list":    {"telemetry", []string{"--set-json", `telemetry.resourceAttributes={"a":"b,c=d"}`}, "/telemetry/resourceAttributes"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := render(t, c.values, append([]string{"--set", "images.session.digest=" + digest}, c.args...)...)
			if err == nil || !strings.Contains(out, c.want) {
				t.Errorf("want a refusal with %q: %v\n%s", c.want, err, out)
			}
		})
	}
}

// The chart takes the values of audit.scope that the program takes (audit.ValidScope), and empty, which is unset.
func TestTheAuditScopeOfTheChart(t *testing.T) {
	for _, scope := range []string{"", "local", "production", "A.b_c-1", strings.Repeat("a", 64),
		"   ", strings.Repeat("a", 65), "a/b", "a b", ".a", "-a", "_a", "a@b", "prod "} {
		value, err := json.Marshal(scope)
		if err != nil {
			t.Fatal(err)
		}
		out, err := render(t, "dynamodb", "--set", "images.session.digest="+digest, "--set-json", "audit.scope="+string(value))
		switch want := scope == "" || audit.ValidScope(scope); {
		case want && err != nil:
			t.Errorf("%q is refused: %v\n%s", scope, err, out)
		case !want && (err == nil || !strings.Contains(out, "/audit/scope")):
			t.Errorf("%q: want a refusal of /audit/scope: %v\n%s", scope, err, out)
		}
	}
}

// The stage of an installation (decision 0068) and the revoked kids reach every pod, and a stop with no replica renders.
func TestTheStageReachesEveryPod(t *testing.T) {
	out, err := render(t, "dynamodb",
		"--set", "images.session.digest="+digest,
		"--set", "keys.wraps=first-form,keys.entries=unproven,replicaCount=0",
		"--set", "keys.revokedKids[0]=kid-one,keys.revokedKids[1]=kid-two")
	if err != nil {
		t.Fatalf("the chart does not render: %v\n%s", err, out)
	}
	found := 0
	for _, doc := range strings.Split(out, "\n---\n") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatal(err)
		}
		if podSpec(o) == nil {
			continue
		}
		found++
		for _, want := range []string{"--wraps=first-form", "--entries=unproven", "--revoked-kid=kid-one", "--revoked-kid=kid-two"} {
			if !strings.Contains(doc, want) {
				t.Errorf("%v: no %s", o["kind"], want)
			}
		}
		if o["kind"] == "Deployment" && !strings.Contains(doc, "replicas: 0") {
			t.Errorf("the Deployment has replicas")
		}
	}
	if found != 3 {
		t.Errorf("want the pods of the Deployment, the CronJob and the first Job, got %d", found)
	}
}

// Under the root every pod says so and names no wrapping key; wrapped, the default, says nothing of the mode.
func TestWhereTheDataKeysLie(t *testing.T) {
	for values, under := range map[string]bool{"dynamodb": false, "under-root": true} {
		out, err := render(t, values, "--set", "images.session.digest="+digest)
		if err != nil {
			t.Fatalf("the chart does not render: %v\n%s", err, out)
		}
		found := 0
		for _, doc := range strings.Split(out, "\n---\n") {
			var o map[string]any
			if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
				t.Fatal(err)
			}
			if podSpec(o) == nil {
				continue
			}
			found++
			flag, wrapping := strings.Contains(doc, "- --data-keys=under-root\n"), strings.Contains(doc, "--key=wrapping=")
			if flag != under || wrapping == under || (!under && strings.Contains(doc, "--data-keys")) {
				t.Errorf("%s, %v: --data-keys %v, --key=wrapping %v", values, o["kind"], flag, wrapping)
			}
		}
		if found != 3 {
			t.Errorf("%s: want the pods of the Deployment, the CronJob and the first Job, got %d", values, found)
		}
	}
}

// The example of a key service renders, with the image filled in: a driver sidecar in every pod, the server's and the minter's
// with purposes of their own, a token of one audience, a second key for the server and no wrapping key.
func TestTheExampleOfAKeyService(t *testing.T) {
	const dir = "../examples/kubernetes/key-service/"
	values, err := os.ReadFile(dir + "values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	filled := filepath.Join(t.TempDir(), "values.yaml")
	image := "example.com/atoom-key-service@" + digest
	if err := os.WriteFile(filled, []byte(strings.ReplaceAll(string(values), "KEY_DRIVER_IMAGE", image)), 0o600); err != nil { //nolint:gosec // G703: a temporary directory of this test
		t.Fatal(err)
	}
	// The example's values are laid over those of a test, and replace them wherever both say something.
	out, err := render(t, "dynamodb", "--values", filled, "--set", "images.session.digest="+digest)
	if err != nil {
		t.Fatalf("the chart does not render: %v\n%s", err, out)
	}
	found := 0
	for _, doc := range strings.Split(out, "\n---\n") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatal(err)
		}
		if podSpec(o) == nil {
			continue
		}
		found++
		server := o["kind"] == "Deployment"
		want := []string{"image: " + image, "- --root-key=socket\n", "- --data-keys=under-root\n",
			"- --token-file=/var/run/secrets/key-service/token", "- --target=root-docs=session-pairs/docs", "- --max-calls=3",
			"audience: key-service", "expirationSeconds: 3600", "name: key-service-ca",
			"name: key-purposes-" + map[bool]string{true: "serve", false: "mint"}[server]}
		for _, w := range want {
			if !strings.Contains(doc, w) {
				t.Errorf("%v: no %q", o["kind"], w)
			}
		}
		if strings.Contains(doc, "- --target=data-root-docs=session-data/docs") != server ||
			strings.Contains(doc, "--key=wrapping=") || strings.Contains(doc, "session-wrapping-key") {
			t.Errorf("%v: the data keys are not under the root", o["kind"])
		}
	}
	if found != 3 {
		t.Errorf("want the pods of the Deployment, the CronJob and the first Job, got %d", found)
	}
}

// Without an endpoint the telemetry leaves no trace in what is rendered, whatever else is set; and plain http in the cluster, a
// collector in the pod, and the switches do what they say.
func TestTheTelemetryOfTheChart(t *testing.T) {
	plain, err := render(t, "dynamodb", "--set", "images.session.digest="+digest)
	if err != nil {
		t.Fatal(err, plain)
	}
	off, err := render(t, "dynamodb", "--set", "images.session.digest="+digest, "--set", "telemetry.traces=true,telemetry.allowPlainHttp=true",
		"--set", "telemetry.caSecret.name=a,telemetry.caSecret.key=b")
	if err != nil || off != plain || strings.Contains(plain, "OTEL_") || strings.Contains(plain, "--otel") {
		t.Errorf("the telemetry is in the render without an endpoint: %v", err)
	}
	for name, c := range map[string]struct {
		set        string
		want, none []string
	}{
		"plain http in the cluster": {"telemetry.endpoint=http://collector.observability:4318,telemetry.allowPlainHttp=true,telemetry.caConfigMap=null",
			[]string{"- --otel-allow-plain-http", "value: http://collector.observability:4318", "port: 4318"}, []string{"telemetry-ca", "OTEL_EXPORTER_OTLP_CERTIFICATE"}},
		"in the pod": {"telemetry.endpoint=http://127.0.0.1:4318,telemetry.caConfigMap=null,telemetry.egress.to=null",
			[]string{"value: http://127.0.0.1:4318"}, []string{"--otel-allow-plain-http", "port: 4318"}},
		"the standard port": {"telemetry.endpoint=https://collector.example.com/otlp", []string{"port: 443}"}, []string{"port: 4318"}},
		"a port of its own": {"telemetry.egress.port=14318", []string{"port: 14318"}, []string{"port: 4318"}},
		"no logs and no traces": {"telemetry.logs=false,telemetry.traces=false",
			[]string{"name: OTEL_LOGS_EXPORTER\n              value: none", "name: OTEL_TRACES_EXPORTER\n              value: none"}, []string{"OTEL_TRACES_SAMPLER"}},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := render(t, "telemetry", "--set", "images.session.digest="+digest, "--set", c.set)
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

// A variable that the installer sets is rendered once, with the installer's value, and before the variables that read it.
func TestAVariableOfTheInstallerReplacesTheOneOfTheTelemetry(t *testing.T) {
	out, err := render(t, "telemetry", "--set", "images.session.digest="+digest,
		"--set", "extraEnv[0].name=POD_NAME,extraEnv[0].value=mine,extraEnv[1].name=OTEL_LOGS_EXPORTER,extraEnv[1].value=none",
		"--set", "mint.extraEnv[0].name=OTEL_TRACES_EXPORTER,mint.extraEnv[0].value=none")
	if err != nil {
		t.Fatalf("the chart does not render: %v\n%s", err, out)
	}
	pods := 0
	for kind, traces := range map[string]string{"Deployment": "otlp", "CronJob": "none", "Job": "none"} {
		for _, o := range objects(t, out, kind) {
			pods++
			env, _ := at(podSpec(o), "containers", 0)["env"].([]any)
			at, values := map[string]int{}, map[string]any{}
			for i, e := range env {
				v, _ := e.(map[string]any)
				name, _ := v["name"].(string)
				if _, twice := at[name]; twice {
					t.Errorf("%s: %s is there twice", kind, name)
				}
				at[name], values[name] = i, v["value"]
			}
			if values["POD_NAME"] != "mine" || values["OTEL_LOGS_EXPORTER"] != "none" || values["OTEL_TRACES_EXPORTER"] != traces {
				t.Errorf("%s: the variables are %v", kind, values)
			}
			if at["POD_NAME"] > at["OTEL_RESOURCE_ATTRIBUTES"] {
				t.Errorf("%s: OTEL_RESOURCE_ATTRIBUTES reads POD_NAME, which comes after it", kind)
			}
		}
	}
	if pods != 3 {
		t.Errorf("want 3 pods, got %d", pods)
	}
}

// What an installer adds reaches the pods it is meant for, and does not undo the hardening.
func TestWhatTheInstallerAdds(t *testing.T) {
	out, err := render(t, "socket",
		"--set", "images.session.digest="+digest,
		"--set", "store.socket.sidecar.securityContext.capabilities.add[0]=IPC_LOCK",
		"--set", "store.socket.sidecar.securityContext.readOnlyRootFilesystem=false",
		"--set", "mint.extraEnv[0].name=ONLY_THE_MINTER,mint.extraEnv[0].value=x",
		"--set", "affinity.nodeAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].weight=1")
	if err != nil {
		t.Fatalf("the chart does not render: %v\n%s", err, out)
	}
	found := 0
	for _, doc := range strings.Split(out, "\n---\n") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatal(err)
		}
		pod := podSpec(o)
		if pod == nil {
			continue
		}
		found++
		mint := o["kind"] != "Deployment"
		if pod["affinity"] == nil {
			t.Errorf("%v: no affinity", o["kind"])
		}
		if got := strings.Contains(doc, "ONLY_THE_MINTER"); got != mint {
			t.Errorf("%v: the minter's variable is there: %v", o["kind"], got)
		}
		store := at(pod, "initContainers", 0)
		sc, _ := yaml.Marshal(store["securityContext"])
		for _, want := range []string{"allowPrivilegeEscalation: false", "runAsNonRoot: true", "readOnlyRootFilesystem: false", "ALL", "IPC_LOCK"} {
			if !strings.Contains(string(sc), want) {
				t.Errorf("%v: the store driver's securityContext lacks %q:\n%s", o["kind"], want, sc)
			}
		}
	}
	if found != 3 {
		t.Errorf("want the pods of the Deployment, the CronJob and the first Job, got %d", found)
	}
}

func podSpec(o map[string]any) map[string]any {
	var path []string
	switch o["kind"] {
	case "Deployment", "Job":
		path = []string{"spec", "template", "spec"}
	case "CronJob":
		path = []string{"spec", "jobTemplate", "spec", "template", "spec"}
	default:
		return nil
	}
	for _, k := range path {
		o, _ = o[k].(map[string]any)
	}

	return o
}

func at(o map[string]any, list string, i int) map[string]any {
	l, _ := o[list].([]any)
	if i >= len(l) {
		return nil
	}
	m, _ := l[i].(map[string]any)

	return m
}

// The schema and values.yaml name the same keys, at every object the schema closes.
func TestTheSchemaNamesTheValues(t *testing.T) {
	var values map[string]any
	read(t, "session/values.yaml", func(b []byte) error { return yaml.Unmarshal(b, &values) })
	var schema map[string]any
	read(t, "session/values.schema.json", func(b []byte) error { return json.Unmarshal(b, &schema) })
	// Helm gives every chart `global`; the chart has no value of its own there.
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("the schema has no properties")
	}
	delete(properties, "global")
	compare(t, "values", values, schema)
}

func read(t *testing.T, name string, decode func([]byte) error) {
	t.Helper()
	b, err := charts.Files.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := decode(b); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func compare(t *testing.T, at string, values, schema map[string]any) {
	t.Helper()
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		return // an open map: annotations, sidecars, documents
	}
	if schema["additionalProperties"] != false {
		t.Errorf("%s: the schema does not refuse unknown keys", at)
	}
	want, got := slices.Sorted(maps.Keys(values)), slices.Sorted(maps.Keys(properties))
	if !slices.Equal(want, got) {
		t.Errorf("%s: values.yaml has %v, the schema %v", at, want, got)
	}
	for k, p := range properties {
		inner, isMap := values[k].(map[string]any)
		if ps, ok := p.(map[string]any); ok && isMap {
			compare(t, at+"."+k, inner, ps)
		}
	}
}
