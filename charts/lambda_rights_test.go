package charts_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The roles of the Lambda functions have the rights of the server's role of session-infra. docs/lambda.md states them, and the
// statements of the root's key policy; this holds both to what the chart renders for the same names.

const (
	lambdaRoot     = "arn:aws:kms:eu-west-1:111122223333:key/11111111-1111-4111-8111-111111111111"
	lambdaWrapping = "arn:aws:kms:eu-west-1:111122223333:key/22222222-2222-4222-8222-222222222222"
)

// documented is the policy document in the JSON block that follows the marker in docs/lambda.md.
func documented(t *testing.T, marker string) []statement {
	t.Helper()
	b, err := os.ReadFile("../docs/lambda.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "<!-- "+marker+" -->")
	if ok {
		_, rest, ok = strings.Cut(rest, "```json\n")
	}
	block, _, closed := strings.Cut(rest, "\n```")
	if !ok || !closed {
		t.Fatalf("docs/lambda.md has no JSON block after <!-- %s -->", marker)
	}
	return policy(t, block)
}

// serverRole is the statements of the server's role that session-infra renders for the names of docs/lambda.md.
func serverRole(t *testing.T, dataKeys string) []statement {
	t.Helper()
	wrapping := `, wrapping: {key: "` + lambdaWrapping + `"}`
	if dataKeys == "under-root" {
		wrapping = ""
	}
	values := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(values, []byte(`session: {installation: app, rootInstallation: example/session, dataKeys: `+dataKeys+`}
store: {type: dynamodb, dynamodb: {table: session}}
aws:
  region: eu-west-1
  accountId: "111122223333"
  clusterName: example
  roles: {create: true, server: {auditQueueArn: "arn:aws:sqs:eu-west-1:111122223333:session-audit.fifo"}}
  keys: {root: {key: "`+lambdaRoot+`"}`+wrapping+`}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := infra(t, "--values", values)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, o := range documents(t, out) {
		if o["kind"] == "Role" && strings.HasSuffix(fmt.Sprint(get(o, "metadata", "name")), "-serve") {
			policies, _ := get(o, "spec", "inlinePolicies").(map[string]any)
			return policy(t, policies["session"])
		}
	}
	t.Fatalf("no server role:\n%s", out)
	return nil
}

func asJSON(s any) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestTheLambdaRolesOfTheDocumentAreTheChartsServerRole(t *testing.T) {
	for _, mode := range []string{"wrapped", "under-root"} {
		if got, want := documented(t, "rights: "+mode), serverRole(t, mode); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: docs/lambda.md has\n%s\nthe chart renders\n%s", mode, asJSON(got), asJSON(want))
		}
	}
}

func TestTheKeyPolicyOfTheDocumentAllowsTheRoleWhatItDoesOnTheRoot(t *testing.T) {
	want := map[string]statement{}
	for _, s := range serverRole(t, "under-root") {
		if s.Resource == lambdaRoot {
			want[s.Sid] = s
		}
	}
	got := documented(t, "key-policy: under-root")
	if len(got) != len(want) {
		t.Errorf("%d statements in the key policy, the role has %d on the root", len(got), len(want))
	}
	for _, s := range got {
		if s.Principal["AWS"] == "" || s.Resource != "*" {
			t.Errorf("%s: principal %v, resource %q", s.Sid, s.Principal, s.Resource)
		}
		s.Principal, s.Resource = nil, lambdaRoot
		if !reflect.DeepEqual(s, want[s.Sid]) {
			t.Errorf("%s: the key policy has\n%s\nthe role\n%s", s.Sid, asJSON(s), asJSON(want[s.Sid]))
		}
	}
}
