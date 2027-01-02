package egcompat_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/truvity/session/internal/docsexample"
	"github.com/truvity/session/internal/egcompat"
)

// The first example of docs/examples.md: what goes in is the test data, what comes out is what the generator makes of it now.
func TestDocsExample(t *testing.T) {
	dir := filepath.Join("testdata", "oidc-only")
	input, err := os.ReadFile(filepath.Join(dir, "input.yaml")) //nolint:gosec // G304: a test file
	if err != nil {
		t.Fatal(err)
	}
	docsexample.Check(t, "securitypolicy", string(input))
	res, err := egcompat.Generate(read(t, filepath.Join(dir, "input.yaml")), egcompat.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Files {
		if f.Name == egcompat.FileSite {
			docsexample.Check(t, "site", string(f.Data))
			return
		}
	}
	t.Fatal("no site file")
}
