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
)

// The digest a release would put in, made up so that the renders do not change from build to build.
const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

var cases = []string{"dynamodb", "monitoring", "postgres", "socket"}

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
	} {
		t.Run(name, func(t *testing.T) {
			out, err := render(t, c.values, append([]string{"--set", "images.session.digest=" + digest}, c.args...)...)
			if err == nil || !strings.Contains(out, c.want) {
				t.Errorf("want a refusal with %q: %v\n%s", c.want, err, out)
			}
		})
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
