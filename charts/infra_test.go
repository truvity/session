package charts_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/truvity/session/charts"
)

const installation = "devel/example-session-internal"

// The example values of session-infra: charts/testdata/session-infra.
var infraCases = []string{
	"dynamodb", "dynamodb-keys", "dynamodb-roles", "dynamodb-roles-keys", "keys", "postgres", "postgres-roles", "roles", "roles-keys",
	"under-root-roles", "under-root-roles-keys",
}

// helm runs helm on the embedded files, away from any cluster and any configuration of the user. {} in an argument is the
// directory with the files.
func helm(t *testing.T, args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, charts.Files); err != nil {
		t.Fatal(err)
	}
	all := make([]string, len(args))
	for i, a := range args {
		all[i] = strings.ReplaceAll(a, "{}", dir)
	}
	cmd := exec.Command("helm", all...) //nolint:gosec // the arguments are this test's own
	cmd.Env = append(os.Environ(), "KUBECONFIG=/dev/null")
	out, err := cmd.CombinedOutput()

	return string(out), err
}

func infra(t *testing.T, args ...string) (string, error) {
	t.Helper()

	return helm(t, append([]string{"template", "session-infra", "{}/session-infra", "--namespace", "session"}, args...)...)
}

func infraCase(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()

	return infra(t, append([]string{"--values", "{}/testdata/session-infra/" + name + ".yaml"}, args...)...)
}

func documents(t *testing.T, render string) []map[string]any {
	t.Helper()
	var all []map[string]any
	for _, doc := range strings.Split(render, "\n---\n") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatalf("%v\n%s", err, doc)
		}
		if o != nil {
			all = append(all, o)
		}
	}

	return all
}

func get(o map[string]any, path ...string) any {
	var v any = o
	for _, k := range path {
		m, _ := v.(map[string]any)
		v = m[k]
	}

	return v
}

// The committed renders of session-infra. `just golden` writes them.
func TestWhatTheInfraChartRenders(t *testing.T) {
	files, err := filepath.Glob("testdata/session-infra/*.yaml")
	if err != nil || len(files) != len(infraCases) {
		t.Fatalf("testdata/session-infra has %d files, the test knows %d: %v", len(files), len(infraCases), err)
	}
	for _, name := range infraCases {
		t.Run(name, func(t *testing.T) {
			out, err := infraCase(t, name)
			if err != nil {
				t.Fatalf("the chart does not render: %v\n%s", err, out)
			}
			golden := filepath.Join("testdata", "golden", "session-infra", name+".yaml")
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

// The table, the roles and the keys are three switches: every subset, with either store, makes exactly what is switched on.
func TestEverySubsetRenders(t *testing.T) {
	onOff := []bool{false, true}
	for _, store := range []string{"none", "postgres", "table made here", "table by name", "table by ARN"} {
		for _, roles := range onOff {
			for _, keys := range onOff {
				for _, wrapping := range onOff {
					t.Run(fmt.Sprintf("%s, roles %v, keys %v, wrapping %v", store, roles, keys, wrapping), func(t *testing.T) {
						t.Parallel()
						set := []string{
							"session.installation=docs", "session.rootInstallation=" + installation, "aws.region=eu-example-1",
							"aws.clusterName=example", fmt.Sprintf("aws.roles.create=%v", roles), fmt.Sprintf("aws.keys.create=%v", keys),
							fmt.Sprintf("aws.keys.wrapping.enabled=%v", wrapping),
						}
						var want []string
						switch store {
						case "postgres":
							set, want = append(set, "store.type=postgres"), append(want, "Cluster")
						case "table made here":
							set, want = append(set, "store.type=dynamodb,store.dynamodb.create=true,store.dynamodb.table=session"), append(want, "Table")
						case "table by name":
							set = append(set, "store.type=dynamodb,store.dynamodb.table=session")
						case "table by ARN":
							set = append(set, "store.type=dynamodb,store.dynamodb.table=arn:aws:dynamodb:eu-example-1:000000000000:table/session")
						}
						if roles {
							want = append(want, "Role", "PodIdentityAssociation", "Role", "PodIdentityAssociation")
						}
						if keys {
							want = append(want, "Key", "Alias")
							if wrapping {
								want = append(want, "Key", "Alias")
							}
						} else {
							set = append(set, "aws.keys.root.key=alias/elsewhere/root")
							if wrapping {
								set = append(set, "aws.keys.wrapping.key=alias/elsewhere/wrapping")
							}
						}
						out, err := infra(t, "--set-string", "aws.accountId=000000000000", "--set", strings.Join(set, ","))
						if len(want) == 0 {
							if err == nil || !strings.Contains(out, "nothing to make") {
								t.Fatalf("an install that makes nothing was accepted: %v\n%s", err, out)
							}

							return
						}
						if err != nil {
							t.Fatalf("the chart does not render: %v\n%s", err, out)
						}
						var got []string
						for _, o := range documents(t, out) {
							got = append(got, fmt.Sprint(o["kind"]))
							if o["kind"] == "Role" {
								checkRole(t, o, has{table: strings.HasPrefix(store, "table"), wrapping: wrapping})
							}
						}
						slices.Sort(got)
						slices.Sort(want)
						if !slices.Equal(got, want) {
							t.Errorf("want %v, got %v", want, got)
						}
					})
				}
			}
		}
	}
}

type statement struct {
	Sid       string                    `json:"Sid"`
	Effect    string                    `json:"Effect"`
	Action    []string                  `json:"Action"`
	Resource  string                    `json:"Resource"`
	Principal map[string]string         `json:"Principal"`
	Condition map[string]map[string]any `json:"Condition"`
}

func policy(t *testing.T, document any) []statement {
	t.Helper()
	text, _ := document.(string)
	var p struct {
		Version   string      `json:"Version"`
		Statement []statement `json:"Statement"`
	}
	d := json.NewDecoder(strings.NewReader(text))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		t.Fatalf("not a policy document: %v\n%s", err, text)
	}
	if p.Version != "2012-10-17" || len(p.Statement) == 0 {
		t.Fatalf("not a policy document of 2012-10-17 with statements:\n%s", text)
	}

	return p.Statement
}

// The statements of each role, and what each allows, no more and no less: the calls of the code (docs/decisions/0069).
var rights = map[string]map[string][]string{
	"serve": {
		"Table": {
			"dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:ConditionCheckItem",
		},
		"OpenPairs":    {"kms:Decrypt"},
		"FindTheRoot":  {"kms:DescribeKey"},
		"WrapDataKeys": {"kms:DescribeKey", "kms:GetPublicKey", "kms:DeriveSharedSecret"},
		"DataKeys":     {"kms:Decrypt", "kms:GenerateDataKey"}, // data keys under the root, in place of WrapDataKeys
		"Audit":        {"sqs:SendMessage"},
	},
	"mint": {
		"Table":       {"dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:PutItem"},
		"MakePairs":   {"kms:GenerateDataKeyPairWithoutPlaintext"},
		"FindTheRoot": {"kms:DescribeKey"},
	},
}

// The KMS calls that carry an encryption context. KMS knows none for DescribeKey, GetPublicKey and DeriveSharedSecret.
var withContext = []string{"kms:Decrypt", "kms:GenerateDataKey", "kms:GenerateDataKeyPairWithoutPlaintext"}

// has says what the values name, and so which statements the roles have.
type has struct{ table, wrapping, audit, underRoot bool }

// checkRole holds a rendered role to the calls of the code: a right too many is a hole, and one too few is an outage.
func checkRole(t *testing.T, role map[string]any, has has) {
	t.Helper()
	name := fmt.Sprint(get(role, "metadata", "name"))
	side := name[strings.LastIndex(name, "-")+1:]
	want, known := rights[side]
	if !known {
		t.Fatalf("a role of neither the server nor the minter: %s", name)
	}
	policies, _ := get(role, "spec", "inlinePolicies").(map[string]any)
	if len(policies) != 1 {
		t.Fatalf("%s: want one inline policy, got %d", name, len(policies))
	}
	var sids, wantSids []string
	for sid := range want {
		if (sid == "Table" && !has.table) || (sid == "WrapDataKeys" && (!has.wrapping || has.underRoot)) ||
			(sid == "DataKeys" && !has.underRoot) || (sid == "Audit" && !has.audit) {
			continue
		}
		wantSids = append(wantSids, sid)
	}
	for _, s := range policy(t, policies["session"]) {
		sids = append(sids, s.Sid)
		if s.Effect != "Allow" || !same(s.Action, want[s.Sid]) {
			t.Errorf("%s/%s: want Allow %v, got %s %v", name, s.Sid, want[s.Sid], s.Effect, s.Action)
		}
		checkResource(t, name, s)
		checkContext(t, name, s)
	}
	if !same(sids, wantSids) {
		t.Errorf("%s: want the statements %v, got %v", name, wantSids, sids)
	}

	trust := policy(t, get(role, "spec", "assumeRolePolicyDocument"))
	if len(trust) != 1 || trust[0].Principal["Service"] != "pods.eks.amazonaws.com" {
		t.Fatalf("%s: who may take the role: %+v", name, trust)
	}
	for _, tag := range []string{"eks-cluster-arn", "kubernetes-namespace", "kubernetes-service-account"} {
		if v, _ := trust[0].Condition["StringEquals"]["aws:RequestTag/"+tag].(string); v == "" {
			t.Errorf("%s: any %s may take the role", name, tag)
		}
	}
}

// No resource is a wildcard, but for one: "the keys of this account that carry this alias", which IAM can say in no other way.
func checkResource(t *testing.T, role string, s statement) {
	t.Helper()
	alias, _ := s.Condition["ForAnyValue:StringEquals"]["kms:ResourceAliases"].(string)
	byAlias := strings.HasSuffix(s.Resource, ":000000000000:key/*") && strings.HasPrefix(alias, "alias/") && !strings.Contains(alias, "*")
	if !strings.HasPrefix(s.Resource, "arn:aws:") || (strings.Contains(s.Resource, "*") && !byAlias) {
		t.Errorf("%s/%s: the resource is %q, the alias %q", role, s.Sid, s.Resource, alias)
	}
}

func checkContext(t *testing.T, role string, s statement) {
	t.Helper()
	carries := slices.ContainsFunc(s.Action, func(a string) bool { return slices.Contains(withContext, a) })
	if !carries {
		return
	}
	for _, a := range s.Action {
		if !slices.Contains(withContext, a) {
			t.Errorf("%s/%s: %s carries no context, so this condition would refuse it", role, s.Sid, a)
		}
	}
	equal := s.Condition["StringEquals"]
	// A data key's statement lists no purpose: session has several, and a later version may add one.
	domain, terms := "token", 3
	if s.Sid == "DataKeys" {
		domain, terms = "seal", 2
	}
	if len(equal) != terms || equal["kms:EncryptionContext:installation"] != installation || equal["kms:EncryptionContext:domain"] != domain {
		t.Errorf("%s/%s: the root is not bound to the installation: %v", role, s.Sid, s.Condition)
	}
	if got := texts(equal["kms:EncryptionContext:purpose"]); domain == "token" && !same(got, []string{"client-assertion", "identity-header"}) {
		t.Errorf("%s/%s: the root signs for %v", role, s.Sid, got)
	}
	fields := texts(s.Condition["ForAllValues:StringEquals"]["kms:EncryptionContextKeys"])
	if !same(fields, []string{"domain", "installation", "scope", "purpose", "generation"}) {
		t.Errorf("%s/%s: the context may have the fields %v", role, s.Sid, fields)
	}
	// ForAllValues holds for an absent key too: a data key's statement requires the keys that StringEquals does not name.
	if s.Sid == "DataKeys" {
		for _, k := range []string{"scope", "purpose", "generation"} {
			if s.Condition["Null"]["kms:EncryptionContext:"+k] != "false" {
				t.Errorf("%s/%s: a context without %s is let in: %v", role, s.Sid, k, s.Condition)
			}
		}
	}
}

// same compares two sets.
func same(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func texts(list any) []string {
	var out []string
	all, _ := list.([]any)
	for _, v := range all {
		out = append(out, fmt.Sprint(v))
	}

	return out
}

func TestTheRolesHaveLeastRights(t *testing.T) {
	roles := 0
	with := map[string]has{
		"dynamodb-roles":      {table: true, wrapping: true, audit: true},
		"dynamodb-roles-keys": {table: true, wrapping: true},
		"postgres-roles":      {wrapping: true},
		"roles":               {table: true, wrapping: true},
		"roles-keys":          {},

		"under-root-roles":      {table: true, underRoot: true},
		"under-root-roles-keys": {table: true, underRoot: true},
	}
	for _, name := range infraCases {
		out, err := infraCase(t, name)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		for _, o := range documents(t, out) {
			if o["kind"] == "Role" {
				roles++
				checkRole(t, o, with[name])
			}
		}
	}
	if roles != 14 {
		t.Errorf("want two roles in each of seven examples, got %d", roles)
	}
}

// Under the root, the KMS statements of the two roles are these and no others: nobody gets kms:Encrypt, no key but the root is
// named, and the minter's are what they are wrapped.
func TestTheKmsStatementsUnderTheRoot(t *testing.T) {
	const key = `"Resource":"arn:aws:kms:eu-example-1:000000000000:key/00000000-0000-4000-8000-000000000001"`
	const fields = `"ForAllValues:StringEquals":{"kms:EncryptionContextKeys":["domain","installation","scope","purpose","generation"]}`
	const pairs = `"Condition":{` + fields + `,"StringEquals":{"kms:EncryptionContext:domain":"token",` +
		`"kms:EncryptionContext:installation":"` + installation + `","kms:EncryptionContext:purpose":["client-assertion","identity-header"]}}`
	const data = `"Condition":{` + fields + `,"StringEquals":{"kms:EncryptionContext:domain":"seal",` +
		`"kms:EncryptionContext:installation":"` + installation + `"},` +
		`"Null":{"kms:EncryptionContext:scope":"false","kms:EncryptionContext:purpose":"false","kms:EncryptionContext:generation":"false"}}`
	find := `{"Sid":"FindTheRoot","Effect":"Allow","Action":["kms:DescribeKey"],` + key + `}`
	want := map[string]string{
		"serve": `[{"Sid":"OpenPairs","Effect":"Allow","Action":["kms:Decrypt"],` + key + `,` + pairs + `},` + find + `,` +
			`{"Sid":"DataKeys","Effect":"Allow","Action":["kms:Decrypt","kms:GenerateDataKey"],` + key + `,` + data + `}]`,
		"mint": `[{"Sid":"MakePairs","Effect":"Allow","Action":["kms:GenerateDataKeyPairWithoutPlaintext"],` + key + `,` + pairs + `},` + find + `]`,
	}
	out, err := infraCase(t, "under-root-roles")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	seen := 0
	for _, o := range documents(t, out) {
		if o["kind"] != "Role" {
			continue
		}
		name := fmt.Sprint(get(o, "metadata", "name"))
		side := name[strings.LastIndex(name, "-")+1:]
		policies, _ := get(o, "spec", "inlinePolicies").(map[string]any)
		var expected []statement
		if err := json.Unmarshal([]byte(want[side]), &expected); err != nil {
			t.Fatal(err)
		}
		got := slices.DeleteFunc(policy(t, policies["session"]), func(s statement) bool { return s.Sid == "Table" })
		if !reflect.DeepEqual(got, expected) {
			t.Errorf("%s: got\n%+v\nwant\n%+v", side, got, expected)
		}
		seen++
	}
	if seen != 2 {
		t.Errorf("want two roles, got %d", seen)
	}
}

// What holds data or a key outlives the release, in the cluster and in AWS.
func TestNothingWithDataIsDeleted(t *testing.T) {
	kept := map[string]int{}
	for _, name := range infraCases {
		out, err := infraCase(t, name)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		for _, o := range documents(t, out) {
			kind := fmt.Sprint(o["kind"])
			switch kind {
			case "Table", "Key", "Alias":
				if get(o, "metadata", "annotations", "services.k8s.aws/deletion-policy") != "retain" {
					t.Errorf("%s: ACK would delete the %s in AWS", name, kind)
				}
			case "Cluster":
			default:
				continue
			}
			kept[kind]++
			if get(o, "metadata", "annotations", "helm.sh/resource-policy") != "keep" {
				t.Errorf("%s: helm uninstall would delete the %s", name, kind)
			}
			// Argo CD takes Helm's word for Delete=false alone.
			if get(o, "metadata", "annotations", "argocd.argoproj.io/sync-options") != "Prune=false,Delete=false" {
				t.Errorf("%s: Argo CD would prune the %s", name, kind)
			}
		}
	}
	if len(kept) != 4 {
		t.Errorf("not every kind was seen: %v", kept)
	}
}

// A sign-out that is answered and then lost in a failover brings the session back.
func TestAWriteToPostgresWaitsForAReplica(t *testing.T) {
	for durability, want := range map[string]string{
		"":          `{"dataDurability":"required","failoverQuorum":true,"method":"any","number":1}`,
		"required":  `{"dataDurability":"required","failoverQuorum":true,"method":"any","number":1}`,
		"preferred": `{"dataDurability":"preferred","method":"any","number":1}`,
		"none":      `null`,
	} {
		args := []string{}
		if durability != "" {
			args = append(args, "--set", "store.postgres.durability="+durability)
		}
		out, err := infraCase(t, "postgres", args...)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		got, err := json.Marshal(get(documents(t, out)[0], "spec", "postgresql", "synchronous"))
		if err != nil || string(got) != want {
			t.Errorf("durability %q: want %s, got %s (%v)", durability, want, got, err)
		}
	}
}

func TestARegionOfAnotherPartitionIsTaken(t *testing.T) {
	out, err := infraCase(t, "dynamodb-roles-keys", "--set", "aws.region=eusc-de-east-1,aws.partition=aws-eusc")
	if err != nil || !strings.Contains(out, "arn:aws-eusc:dynamodb:eusc-de-east-1:000000000000:table/session") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestAnUnknownInfraValueIsRefused(t *testing.T) {
	for _, set := range []string{
		"store.tpye=none", "store.dynamodb.tabel=x", "store.postgres.replicas=3", "aws.regoin=x", "aws.roles.server.arn=x", "aws.keys.root.arn=x",
		"store.type=rqlite", "store.postgres.durability=maybe", "aws.region=nowhere", "aws.keys.root.key=root", "session.rootInstallation=devel/*",
		"session.rootInstallation=${aws:x}", "store.dynamodb.create=yes", "aws.accountId=1234", "store.postgres.instances=0",
	} {
		if out, err := infraCase(t, "dynamodb-roles-keys", "--set", set); err == nil || !strings.Contains(out, "schema") {
			t.Errorf("--set %s was accepted by the schema: %v\n%s", set, err, out)
		}
	}
}

// What must fail the install, and with which words.
func TestWhatTheInfraChartRefuses(t *testing.T) {
	for name, c := range map[string]struct{ values, set, want string }{
		"a table with another store":         {"dynamodb", "store.type=none", "store.dynamodb.create=true needs store.type=dynamodb"},
		"a table without a name":             {"dynamodb", "store.dynamodb.table=", "store.dynamodb.table is required"},
		"a table made here by ARN":           {"dynamodb", "store.dynamodb.table=arn:aws:dynamodb:eu-example-1:000000000000:table/session", "must be a name"},
		"a table in another region":          {"roles", "aws.region=eu-example-2", "is in the region eu-example-1 and aws.region is eu-example-2"},
		"a table in another account":         {"roles", "store.dynamodb.table=arn:aws:dynamodb:eu-example-1:000000000001:table/session", "the account 000000000001"},
		"no region":                          {"dynamodb", "aws.region=", "aws.region is required"},
		"a Secret in another namespace":      {"postgres", "session.namespace=other", "session reads the Secret"},
		"one instance and a replica to wait": {"postgres", "store.postgres.instances=1", "store.postgres.durability=none"},
		"a long cluster name":                {"postgres", "store.postgres.clusterName=" + strings.Repeat("a", 51), "longer than 50"},
		"keys without an installation":       {"keys", "session.installation=", "session.installation is required"},
		"keys made here and elsewhere":       {"dynamodb-keys", "aws.keys.root.key=alias/x", "leave them empty"},
		"a policy for a key made elsewhere":  {"dynamodb-roles", "aws.keys.root.policy=x", "are for keys made here"},
		"roles without an account":           {"dynamodb-roles", "aws.accountId=", "aws.accountId is required"},
		"roles without a cluster":            {"dynamodb-roles", "aws.clusterName=", "aws.clusterName is required"},
		"roles without the root's name":      {"dynamodb-roles", "session.rootInstallation=", "session.rootInstallation is required"},
		"one account for both":               {"dynamodb-roles", "session.mintServiceAccount=session", "need identities of their own"},
		"roles without the root":             {"dynamodb-roles", "aws.keys.root.key=", "aws.keys.root.key is required"},
		"roles without the wrapping key":     {"dynamodb-roles", "aws.keys.wrapping.key=", "aws.keys.wrapping.key is required"},
		"a long role name":                   {"dynamodb-roles", "aws.clusterName=" + strings.Repeat("c", 60), "set aws.roles.server.name"},
		"a wrapping key under the root":      {"under-root-roles", "aws.keys.wrapping.key=alias/x", "has no wrapping key"},
		"its policy under the root":          {"under-root-roles-keys", "aws.keys.wrapping.policy=x", "has no wrapping key"},
		"another word for the data keys":     {"under-root-roles", "session.dataKeys=root", "/session/dataKeys"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := infraCase(t, c.values, "--set", c.set)
			if err == nil || !strings.Contains(out, c.want) {
				t.Errorf("want a refusal with %q: %v\n%s", c.want, err, out)
			}
		})
	}
}

func TestTheInfraSchemaNamesTheValues(t *testing.T) {
	var values, schema map[string]any
	read(t, "session-infra/values.yaml", func(b []byte) error { return yaml.Unmarshal(b, &values) })
	read(t, "session-infra/values.schema.json", func(b []byte) error { return json.Unmarshal(b, &schema) })
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("the schema has no properties")
	}
	delete(properties, "global")
	compare(t, "values", values, schema)
}

// The notes end with values for the chart `session`. That chart takes them, and then uses the names that were made here.
func TestTheNotesFitTheSessionChart(t *testing.T) {
	const begin, end = "# session values: begin\n", "# session values: end"
	for _, name := range infraCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := helm(t, "install", "session-infra", "{}/session-infra", "--namespace", "session", "--dry-run=client",
				"--values", "{}/testdata/session-infra/"+name+".yaml")
			_, block, found := strings.Cut(out, begin)
			block, _, closed := strings.Cut(block, end)
			if err != nil || !found || !closed {
				t.Fatalf("no values in the notes: %v\n%s", err, out)
			}
			file := filepath.Join(t.TempDir(), "values.yaml")
			if err := os.WriteFile(file, []byte(block), 0o600); err != nil {
				t.Fatal(err)
			}
			base := "dynamodb"
			switch {
			case strings.HasPrefix(name, "postgres"):
				base = "postgres"
			case strings.HasPrefix(name, "under-root"):
				base = "under-root"
			}
			session, err := helm(t, "template", "session", "{}/session", "--namespace", "session", "--values", "{}/testdata/"+base+".yaml",
				"--values", file, "--set", "images.session.digest="+digest)
			if err != nil {
				t.Fatalf("the chart session refuses the notes' values: %v\n%s\n%s", err, session, block)
			}
			for _, want := range wantInSession[name] {
				if !strings.Contains(session, want) {
					t.Errorf("the chart session does not use %q with\n%s", want, block)
				}
			}
		})
	}
}

var wantInSession = map[string][]string{
	"dynamodb":            {"--dynamodb-table=session\n"},
	"dynamodb-roles":      {"--root-installation=" + installation, "key/00000000-0000-4000-8000-000000000001", "name: session-mint\n"},
	"dynamodb-roles-keys": {"--root-installation=" + installation, "--dynamodb-table=session\n"},
	"postgres":            {"secretName: session-infra-db-app\n", "items: [{key: uri, path: dsn}]"},
	"postgres-roles":      {"secretName: session-infra-db-app\n", "items: [{key: uri, path: dsn}]", "--root-installation=" + installation},
	"roles":               {"awskms:alias/shared/root", "--dynamodb-table=session\n"},

	"under-root-roles":      {"--data-keys=under-root\n", "key/00000000-0000-4000-8000-000000000001"},
	"under-root-roles-keys": {"--data-keys=under-root\n", "--root-key=awskms\n"},
}
