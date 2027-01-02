package policy_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/docsexample"
	"github.com/truvity/session/internal/policy/policytest"
)

// The policy example of docs/examples.md: the document is examples/policy-bundle.json, and each row of the table is decided with it.
func TestDocsExample(t *testing.T) {
	doc, err := os.ReadFile(docsexample.Root("examples/policy-bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	docsexample.Check(t, "policy", string(doc))
	e, err := policytest.NewDir(t, doc).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(docsexample.Page())
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(page), "<!-- example: decisions -->\n")
	if !ok {
		t.Fatal("docs/examples.md has no table of decisions")
	}
	rows := 0
	for i, line := range strings.Split(table, "\n") {
		if !strings.HasPrefix(line, "|") {
			break
		}
		if i < 2 { // the head and the rule under it
			continue
		}
		cell := strings.Split(strings.Trim(line, "|"), "|")
		for k := range cell {
			cell[k] = strings.Trim(strings.TrimSpace(cell[k]), "`")
		}
		if len(cell) != 4 || (cell[3] != "yes" && cell[3] != "no") {
			t.Fatalf("row %q", line)
		}
		method, path, _ := strings.Cut(cell[1], " ")
		res, err := e.Decide(context.Background(), core.PolicyInput{Site: "docs", Route: core.Route{Name: cell[2], Mode: core.ModeSession},
			Method: method, Path: path, Subject: "made-up-subject", Issuer: "https://issuer.example.com", Claims: core.Claims{Groups: []string{cell[0]}}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Allow != (cell[3] == "yes") {
			t.Errorf("%s: the policy says %v, the page says %s", line, res.Allow, cell[3])
		}
		rows++
	}
	if rows == 0 {
		t.Fatal("no row was decided")
	}
}
