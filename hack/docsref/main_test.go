package main

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const root = "../.."

// The pages are the same every time they are made, the committed ones are those, and nothing is in them that must not be.
func TestThePagesAreMadeTheSameAndAreCommitted(t *testing.T) {
	first, err := render(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := render(root)
	if err != nil {
		t.Fatal(err)
	}
	// No record number, no address of the vendor's site, no image by its address, and no two back quotes around code.
	record := regexp.MustCompile("(?i)\\b(decision|record)s? \\d{4}|atoom\\.id|@sha256:[0-9a-f]{64}|`--[a-z-]+`[^`\\s]*``")
	id := regexp.MustCompile(`<a id="([^"]+)"></a>`)
	for name, page := range first {
		seen := map[string]bool{}
		for _, m := range id.FindAllSubmatch(page, -1) {
			if seen[string(m[1])] {
				t.Errorf("%s has the id %s twice", name, m[1])
			}
			seen[string(m[1])] = true
		}
		if !bytes.Equal(page, second[name]) {
			t.Errorf("%s differs between two runs", name)
		}
		if m := record.Find(page); m != nil {
			t.Errorf("%s says %q", name, m)
		}
	}
	if err := run(root, true); err != nil {
		t.Error(err)
	}
}

// Every flag that the source of session declares is on the page, and every command of its main: a second reading, beside -h.
func TestEveryFlagAndCommandOfTheSourceIsOnThePage(t *testing.T) {
	page := read(t, cliPage)
	files, err := filepath.Glob(filepath.Join(root, "cmd/session/*.go"))
	if err != nil {
		t.Fatal(err)
	}
	// The argument that is the flag's name, by the method of flag.FlagSet.
	names := map[string]int{"Bool": 0, "Duration": 0, "Int": 0, "String": 0,
		"BoolVar": 1, "DurationVar": 1, "IntVar": 1, "StringVar": 1, "Var": 1}
	flags, cases := 0, 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				x, ok := sel.X.(*ast.Ident)
				at, known := names[sel.Sel.Name]
				if !ok || x.Name != "fs" || !known || len(n.Args) <= at {
					return true
				}
				if lit, ok := n.Args[at].(*ast.BasicLit); ok {
					name, _ := strconv.Unquote(lit.Value)
					flags++
					if !strings.Contains(page, "| `--"+name+"` |") {
						t.Errorf("%s: the flag --%s is not on the page", path, name)
					}
				}
			case *ast.FuncDecl:
				if n.Name.Name != "main" {
					return true
				}
				ast.Inspect(n, func(m ast.Node) bool {
					if c, ok := m.(*ast.CaseClause); ok {
						for _, e := range c.List {
							lit, ok := e.(*ast.BasicLit)
							if !ok {
								continue
							}
							name, _ := strconv.Unquote(lit.Value)
							cases++
							if !strings.HasPrefix(name, "-") && !strings.Contains(page, "\n## session "+name) {
								t.Errorf("the command %s is not on the page", name)
							}
						}
					}
					return true
				})
			}
			return true
		})
	}
	if flags < 40 || cases < 10 {
		t.Fatalf("the source was not read: %d flags, %d commands", flags, cases)
	}
}

// Every value of every chart's values.yaml and schema is on the page.
func TestEveryValueOfTheChartsIsOnThePage(t *testing.T) {
	page := read(t, valuesPage)
	for _, chart := range charts {
		_, part, ok := strings.Cut(page, "\n## The chart "+chart+"\n")
		if !ok {
			t.Fatalf("no part for the chart %s", chart)
		}
		part, _, _ = strings.Cut(part, "\n## The chart ")
		has := func(path string) bool { return strings.Contains(part, "[**`"+path+"`**](#"+chart+"."+path+") · ") }
		var values map[string]any
		if err := yaml.Unmarshal([]byte(read(t, "charts/"+chart+"/values.yaml")), &values); err != nil {
			t.Fatal(err)
		}
		// A value of values.yaml is on the page itself, or as a part of a map that is.
		var walkValues func(prefix string, m map[string]any)
		walkValues = func(prefix string, m map[string]any) {
			for k, v := range m {
				path := prefix + k
				if has(path) {
					continue
				}
				if sub, ok := v.(map[string]any); ok && len(sub) > 0 {
					walkValues(path+".", sub)
					continue
				}
				t.Errorf("%s: %s is not on the page", chart, path)
			}
		}
		walkValues("", values)
		var s schema
		if err := json.Unmarshal([]byte(read(t, "charts/"+chart+"/values.schema.json")), &s); err != nil {
			t.Fatal(err)
		}
		var walkSchema func(prefix string, p *schema)
		walkSchema = func(prefix string, p *schema) {
			for k, sub := range p.Properties {
				path := prefix + k
				sub = s.resolve(sub)
				if path == "global" || has(path) {
					continue
				}
				if sub.Properties != nil {
					walkSchema(path+".", sub)
					continue
				}
				t.Errorf("%s: %s of the schema is not on the page", chart, path)
			}
		}
		walkSchema("", &s)
	}
}

// A flag without a help text, and a value without a comment or a description, stop the generator, in both its modes, since both
// render the pages first.
func TestWhatSaysNothingAboutItselfIsRefused(t *testing.T) {
	err := checkHelp("serve", parseHelp("  -said\n    \tsomething\n  -unsaid string\n"))
	if err == nil || !strings.Contains(err.Error(), "--unsaid") {
		t.Errorf("a flag without a help text: %v", err)
	}
	dir := t.TempDir()
	chart := filepath.Join(dir, "charts", "x")
	if err := os.MkdirAll(chart, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"values.yaml":        "said: 1   # something\ndescribed: 2\nbare: 3\n",
		"values.schema.json": `{"properties":{"said":{},"described":{"description":"Something."},"bare":{},"unwritten":{}}}`,
	} {
		if err := os.WriteFile(filepath.Join(chart, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err = readChart(dir, "x")
	if err == nil || !strings.Contains(err.Error(), "chart x: bare, unwritten:") {
		t.Errorf("values without an explanation: %v", err)
	}
}

// The commands that the page says refuse the store in memory are those whose source does.
func TestTheRefusalsOfTheStoreInMemoryAreThoseOfTheSource(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(root, "cmd/session/*.go"))
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`refuseMemoryStore\("session ([a-z -]+)"\)`)
	// A command may name itself once, in a constant.
	named := regexp.MustCompile(`const command = "([a-z -]+)"`)
	var source []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		b, err := os.ReadFile(path) //nolint:gosec // G304: a file of the repository
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		if m := named.FindStringSubmatch(text); m != nil {
			text = strings.ReplaceAll(text, `"session " + command`, `"session `+m[1]+`"`)
		}
		for _, m := range call.FindAllStringSubmatch(text, -1) {
			if m[1] == "ring" {
				source = append(source, "ring show", "ring revoke")
				continue
			}
			source = append(source, m[1])
		}
	}
	slices.Sort(source)
	want := slices.Clone(noMemoryStore)
	slices.Sort(want)
	if !slices.Equal(source, want) {
		t.Errorf("the source refuses it in %v, the page says %v", source, want)
	}
}

func TestSentence(t *testing.T) {
	got := sentence("the driver (`x --a b|c`; add --d) reads <name>")
	if want := "The driver (`x --a b|c`; add `--d`) reads `<name>`."; got != want {
		t.Errorf("got %q", got)
	}
}

func TestParseHelp(t *testing.T) {
	got := parseHelp("usage: x\n  -a string\n    \tfirst (a) line\n    \tsecond (default \"b\")\n  -on\n    \ta switch\nexit\n    \tnot it\n")
	want := []cliFlag{{name: "a", value: "string", def: "b", help: "first (a) line second"}, {name: "on", help: "a switch"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("got %+v", got)
	}
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // G304: a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
