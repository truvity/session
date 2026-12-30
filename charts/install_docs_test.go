package charts_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
