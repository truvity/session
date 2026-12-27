package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

// Decision 0060: a policy may read only the fields a decision is given, whatever the document's schema declares.
func TestCompileRefusesAFieldThatIsNotGiven(t *testing.T) {
	const schema = `entity Group;
entity User in [Group] { issuer: String, email: String, name: String, groups: Set<String>, extra?: String } tags String;
entity Route { site: String, mode: String, extra?: String };
action "GET" appliesTo { principal: [User], resource: [Route], context: { path: String, method: String, extra?: String } };
`
	compile := func(text string) error {
		doc, err := json.Marshal(map[string]any{"schema": schema, "policies": map[string]string{"rule": text}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = Compile(doc)
		return err
	}
	for name, c := range map[string]struct{ policy, field string }{
		"forbid on context":   {`forbid (principal, action, resource) when { context has extra && context.extra == "x" };`, "context.extra"},
		"forbid on principal": {`forbid (principal, action, resource) when { principal has extra && principal.extra == "x" };`, "principal.extra"},
		"forbid on resource":  {`forbid (principal, action, resource) when { resource has extra && resource.extra == "x" };`, "resource.extra"},
		"only a test":         {`forbid (principal, action, resource) when { context has extra };`, "context.extra"},
		"a tag":               {`forbid (principal, action, resource) when { principal.hasTag("x") };`, "a tag"},
		"in unless":           {`permit (principal, action, resource) unless { context has extra };`, "context.extra"},
		"nested":              {`forbid (principal, action, resource) when { context.path == "/a" || (context has extra && !(context.extra like "x*")) };`, "context.extra"},
	} {
		err := compile(c.policy)
		if err == nil || !strings.Contains(err.Error(), c.field) || !strings.Contains(err.Error(), "rule") {
			t.Errorf("%s: %v, want a refusal that names rule and %s", name, err, c.field)
		}
	}
	// What is given still compiles, and so does a field that is declared and read by no policy.
	for _, text := range []string{
		`permit (principal, action, resource);`,
		`forbid (principal, action, resource) when { principal.issuer == "a" && principal.email == "b" && principal.name == "c" };`,
		`forbid (principal, action, resource) when { principal has email && principal.groups.contains("g") };`,
		`forbid (principal, action, resource) when { resource.site == "s" && resource.mode == "session" };`,
		`forbid (principal, action, resource) when { context.path == "/a" && context.method == "GET" };`,
		// An annotation and a record key are not reads of a tag, and a long rule is not a fault.
		`@getTag("x") forbid (principal, action, resource) when { {getTag: 1, hasTag: 2} == {getTag: 1, hasTag: 2} };`,
		`forbid (principal, action, resource) when { ` + strings.Repeat(`context.path == "/a" || `, 12000) + `false };`,
	} {
		if err := compile(text); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
}
