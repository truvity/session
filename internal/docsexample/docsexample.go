// Package docsexample holds the Examples page (docs/examples.md) to what the code really does. Each test that owns an example calls
// Check with the output it has just made; the test fails when the page shows something else.
//
// A block of the page is named by a comment on the line before its fence: `<!-- example: NAME -->`. A line that is only `...` or
// `# ...` stands for lines that the page leaves out; every other line must be a line of the output, in order, and the block starts
// and ends where the output does unless it starts or ends with such a line.
package docsexample

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Page is the path of the Examples page.
func Page() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "docs", "examples.md")
}

// Root is the path of a file of the repository.
func Root(path string) string { return filepath.Join(filepath.Dir(Page()), "..", path) }

// Block is the content of the fenced block of the page that has the name.
func Block(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(Page())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	at := slices.Index(lines, "<!-- example: "+name+" -->")
	if at < 0 || at+1 >= len(lines) || !strings.HasPrefix(lines[at+1], "```") {
		t.Fatalf("docs/examples.md has no fenced block after <!-- example: %s -->", name)
	}
	rest := lines[at+2:]
	end := slices.Index(rest, "```")
	if end < 0 {
		t.Fatalf("docs/examples.md: the block %s does not end", name)
	}
	return strings.Join(rest[:end], "\n")
}

// Check fails the test when the block of the page that has the name does not show output.
func Check(t testing.TB, name, output string) {
	t.Helper()
	if !Shows(Block(t, name), output) {
		t.Errorf("docs/examples.md: the block %s does not show what the code makes, which is:\n%s", name, output)
	}
}

// Shows says whether shown is output, with lines left out where shown has a line `...`.
func Shows(shown, output string) bool {
	got := strings.Split(strings.TrimRight(output, "\n"), "\n")
	var parts [][]string // the runs of lines between the elisions
	part := []string{}
	for _, l := range strings.Split(strings.TrimRight(shown, "\n"), "\n") {
		if s := strings.TrimSpace(l); s == "..." || s == "# ..." {
			parts = append(parts, part)
			part = []string{}
			continue
		}
		part = append(part, l)
	}
	parts = append(parts, part)
	if len(parts) == 1 {
		return slices.Equal(parts[0], got)
	}
	first, last := parts[0], parts[len(parts)-1]
	if len(got) < len(first)+len(last) || !slices.Equal(got[:len(first)], first) || !slices.Equal(got[len(got)-len(last):], last) {
		return false
	}
	got = got[len(first) : len(got)-len(last)]
	for _, p := range parts[1 : len(parts)-1] {
		i := index(got, p)
		if i < 0 {
			return false
		}
		got = got[i+len(p):]
	}
	return true
}

// index is where the run of lines p begins in lines, or -1.
func index(lines, p []string) int {
	for i := 0; i+len(p) <= len(lines); i++ {
		if slices.Equal(lines[i:i+len(p)], p) {
			return i
		}
	}
	return -1
}
