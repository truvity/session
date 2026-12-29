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

var cases = []string{"dynamodb", "postgres", "socket"}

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
