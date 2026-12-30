package charts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/truvity/session/charts"
	"github.com/truvity/session/internal/site"
)

// The sites page shows the settings of an installation with two sites. The chart takes them, and both sites reach the server.
func TestTheTwoSitesExampleOfTheSitesPageRenders(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "docs", "sites.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(doc), "<!-- example: two sites -->\n\n```yaml\n")
	if !ok {
		t.Fatal("docs/sites.md has no block marked for two sites")
	}
	block, _, ok := strings.Cut(after, "```\n")
	if !ok {
		t.Fatal("docs/sites.md: the block of two sites does not end")
	}
	dir := t.TempDir()
	if err := os.CopyFS(dir, charts.Files); err != nil {
		t.Fatal(err)
	}
	values := filepath.Join(dir, "two-sites.yaml")
	if err := os.WriteFile(values, []byte(block), 0o600); err != nil { //nolint:gosec // the path is in this test's own temporary directory
		t.Fatal(err)
	}
	out, err := exec.Command("helm", "template", "session", filepath.Join(dir, "session"), //nolint:gosec // the arguments are this test's own
		"--namespace", "session", "--values", values, "--set", "images.session.digest="+digest).CombinedOutput()
	if err != nil {
		t.Fatalf("the chart does not render: %v\n%s", err, out)
	}
	var example struct {
		Sites  []string `yaml:"sites"`
		Config struct {
			Documents map[string]string `yaml:"documents"`
		} `yaml:"config"`
	}
	if err := yaml.Unmarshal([]byte(block), &example); err != nil {
		t.Fatal(err)
	}
	if len(example.Sites) != 2 {
		t.Fatalf("the example has the sites %v, want two", example.Sites)
	}
	for _, name := range example.Sites {
		f, err := site.Parse([]byte(example.Config.Documents["site-"+name]))
		if err != nil {
			t.Errorf("the site file of %s: %v", name, err)
			continue
		}
		if f.Site != name {
			t.Errorf("the site file of %s names the site %q", name, f.Site)
		}
	}
	for _, want := range []string{"--installation=docs", "--site=docs", "--site=wiki", "site-docs.jws", "site-wiki.jws"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the render has no %q", want)
		}
	}
}

// The install page shows the settings file of the AWS path whole. It stays the file that `just test-shapes` installs.
func TestInstallPageShowsTheExampleValues(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "docs", "install.md"))
	if err != nil {
		t.Fatal(err)
	}
	const example = "examples/kubernetes/kms-dynamodb/values.yaml"
	b, err := os.ReadFile(filepath.Join("..", example))
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(doc), "<!-- example: "+example+" -->\n\n```yaml\n")
	if !ok {
		t.Fatalf("docs/install.md has no block marked for %s", example)
	}
	block, _, ok := strings.Cut(after, "```\n")
	if !ok || block != string(b) {
		t.Errorf("the block in docs/install.md differs from %s", example)
	}
}
