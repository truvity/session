package policy_test

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	atpolicy "github.com/truvity/atoom/policy"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/policy"
	"github.com/truvity/session/internal/policy/policytest"
)

func in(sub string, groups ...string) core.PolicyInput {
	return core.PolicyInput{Site: "docs", Route: core.Route{Name: "admin", Prefix: "/admin/", Mode: core.ModeSession},
		Method: "GET", Path: "/admin/x", Subject: sub, Issuer: "https://issuer.example.test", Claims: core.Claims{Groups: groups}}
}

func sha384hex(b []byte) string {
	d := sha512.Sum384(b)
	return hex.EncodeToString(d[:])
}

// A plain document loads and decides, and its digest is the SHA-384 of its bytes, in lower-case hex.
func TestDecide(t *testing.T) {
	payload := policytest.Payload(t, map[string]string{
		"admins": `permit (principal in Group::"admins", action == Action::"GET", resource == Route::"admin");`,
		"root":   `permit (principal, action, resource == Route::"admin") when { principal.email == "root@example.test" && context.method == "GET" };`,
	})
	e, err := policytest.NewDir(t, payload).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if e.Digest() != sha384hex(payload) {
		t.Fatalf("digest %q, want the SHA-384 of the bytes of the document", e.Digest())
	}
	for _, tc := range []struct {
		in           core.PolicyInput
		allow, unfit bool
	}{
		{in("alice", "admins"), true, false},
		{in("bob", "staff"), false, false},
		{func() core.PolicyInput { i := in("carol"); i.Claims.Email = "root@example.test"; return i }(), true, false},
		{func() core.PolicyInput { i := in("alice", "admins"); i.Method = "POST"; return i }(), false, false},
		// A method the schema does not declare does not fit: a denial.
		{func() core.PolicyInput { i := in("alice", "admins"); i.Method = "PROPFIND"; return i }(), false, true},
	} {
		res, err := e.Decide(context.Background(), tc.in)
		if err != nil || res.Allow != tc.allow || res.Misfit != tc.unfit || res.Digest != e.Digest() {
			t.Fatalf("%s %s: %+v %v", tc.in.Subject, tc.in.Method, res, err)
		}
	}
}

// The digest is of the bytes as they are, not of the policies: the same policies in a document that differs by a space are a
// document with another digest.
func TestDigestIsOfTheBytes(t *testing.T) {
	good := policytest.Payload(t, map[string]string{"all": `permit (principal, action, resource);`})
	spaced := append(append([]byte(nil), good...), '\n')
	a, err := policytest.NewDir(t, good).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, err := policytest.NewDir(t, spaced).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest() == b.Digest() || b.Digest() != sha384hex(spaced) {
		t.Fatalf("digests %q and %q", a.Digest(), b.Digest())
	}
}

// A cold start without a valid set is refused: a document that does not parse, one that fails strict validation against its schema,
// one that is not a bundle, plain Cedar text, a signed bundle and a missing document.
func TestColdStartRefused(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		doc  []byte
		want string
	}{
		"a policy that does not parse":    {policytest.Payload(t, map[string]string{"bad": "permit ("}), "bad"},
		"a policy that does not validate": {policytest.Payload(t, map[string]string{"bad": `permit (principal, action, resource) when { principal.age > 3 };`}), "bad"},
		"a schema that does not parse":    {[]byte(`{"schema":"entity (","policies":{}}`), "schema"},
		"a member that is not a bundle's": {[]byte(`{"schema":"","policies":{},"extra":1}`), "member"},
		"plain Cedar text":                {[]byte(`permit (principal, action, resource);`), ""},
		"a signed bundle":                 {[]byte(`{"payload":"e30","signatures":[{"protected":"e30","signature":"AA"}]}`), "signed bundle"},
	} {
		_, err := policytest.NewDir(t, tc.doc).Start(ctx)
		if err == nil {
			t.Fatalf("%s: started", name)
		}
		if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v, want %q", name, err, tc.want)
		}
	}
	empty := policytest.NewDir(t, policytest.Payload(t, map[string]string{"all": `permit (principal, action, resource);`}))
	if err := os.Remove(empty.Path + "/policy-bundle.jws"); err != nil {
		t.Fatal(err)
	}
	if _, err := empty.Start(ctx); err == nil {
		t.Fatal("a cold start without a document started")
	}
	if _, err := policy.Start(ctx, policy.Options{}); err == nil {
		t.Fatal("started without a source")
	}
	if _, err := policy.Start(ctx, policytest.NewDir(t, nil).Options()); err == nil {
		t.Fatal("started with an empty document")
	}
}

// A failed reload keeps the last good set; a good one replaces it; the same bytes are unchanged.
func TestReloadKeepsTheLastGoodSet(t *testing.T) {
	ctx := context.Background()
	good := policytest.Payload(t, map[string]string{"all": `permit (principal, action, resource);`})
	d := policytest.NewDir(t, good)
	e, err := d.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	digest := e.Digest()
	for name, doc := range map[string][]byte{
		"a broken policy":   policytest.Payload(t, map[string]string{"bad": "permit ("}),
		"a failing policy":  policytest.Payload(t, map[string]string{"bad": `permit (principal, action, resource) when { principal.age > 3 };`}),
		"a signed bundle":   []byte(`{"payload":"e30","signatures":[{"protected":"e30","signature":"AA"}]}`),
		"not JSON at all":   []byte("permit (principal, action, resource);"),
		"an empty document": nil,
	} {
		d.Write(t, doc)
		if out := e.Reload(ctx); out.Result != atpolicy.Rejected || out.Err == nil || e.Digest() != digest {
			t.Fatalf("%s: %v %v, digest %q", name, out.Result, out.Err, e.Digest())
		}
		if res, _ := e.Decide(ctx, in("x")); !res.Allow || res.Digest != digest {
			t.Fatalf("%s: the last good set is not in use: %+v", name, res)
		}
	}
	d.Write(t, good)
	if out := e.Reload(ctx); out.Result != atpolicy.Unchanged || e.Digest() != digest {
		t.Fatalf("the good document again: %v", out.Result)
	}
	// There is no sequence floor: an older document is not refused for being older. Any valid document replaces the set.
	deny := policytest.Payload(t, map[string]string{"none": `forbid (principal, action, resource);`})
	d.Write(t, deny)
	if out := e.Reload(ctx); out.Result != atpolicy.Applied || e.Digest() != sha384hex(deny) {
		t.Fatalf("a new document: %v %v", out.Result, out.Err)
	}
	if res, _ := e.Decide(ctx, in("x")); res.Allow || res.Digest != sha384hex(deny) {
		t.Fatalf("the new set is not in use: %+v", res)
	}
	d.Write(t, good)
	if out := e.Reload(ctx); out.Result != atpolicy.Applied || e.Digest() != digest {
		t.Fatalf("an earlier document: %v %v", out.Result, out.Err)
	}
}

// Run reads the document again when it changes, and a bad change leaves the set as it was.
func TestRunReloadsOnChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	allow := policytest.Payload(t, map[string]string{"all": `permit (principal, action, resource);`})
	d := policytest.NewDir(t, allow)
	o := d.Options()
	o.MinInterval, o.PollEvery = 10*time.Millisecond, 50*time.Millisecond
	e, err := policy.Start(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	wait := func(want string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if e.Digest() == want {
				return
			}
		}
		t.Fatalf("digest %q, want %q", e.Digest(), want)
	}
	deny := policytest.Payload(t, map[string]string{"none": `forbid (principal, action, resource);`})
	d.Write(t, deny)
	wait(sha384hex(deny))
	d.Write(t, policytest.Payload(t, map[string]string{"bad": "permit ("}))
	time.Sleep(300 * time.Millisecond)
	if e.Digest() != sha384hex(deny) {
		t.Fatalf("a bad document replaced the set: %q", e.Digest())
	}
	d.Write(t, allow)
	wait(sha384hex(allow))
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The example bundle (examples/policy-bundle.json) has session's schema, and decides as docs/policy.md says.
func TestExampleBundle(t *testing.T) {
	payload, err := os.ReadFile("../../examples/policy-bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	var b struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(payload, &b); err != nil || b.Schema != policy.Schema {
		t.Fatalf("the example's schema is not policy.Schema (%v)", err)
	}
	e, err := policytest.NewDir(t, payload).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	other := in("bob", "staff")
	other.Route = core.Route{Name: "api", Prefix: "/api/", Mode: core.ModeExchange}
	for _, tc := range []struct {
		in    core.PolicyInput
		allow bool
	}{{in("alice", "admins"), true}, {in("bob", "staff"), false}, {other, true}} {
		if res, err := e.Decide(context.Background(), tc.in); err != nil || res.Allow != tc.allow {
			t.Fatalf("%s on %s: %+v %v", tc.in.Subject, tc.in.Route.Name, res, err)
		}
	}
}

// A policy by issuer (decision 0034): principal.issuer is the session's issuer identifier, so a site of several issuers keeps a
// route to one issuer's people. The same subject at another issuer is another person.
func TestDecideByIssuer(t *testing.T) {
	e := policytest.Engine(t, map[string]string{
		"corp": `permit (principal, action, resource == Route::"admin") when { principal.issuer == "https://issuer.example.test" };`,
	})
	other := in("alice")
	other.Issuer = "https://partner.example.test"
	for _, tc := range []struct {
		in    core.PolicyInput
		allow bool
	}{{in("alice"), true}, {other, false}} {
		res, err := e.Decide(context.Background(), tc.in)
		if err != nil || res.Allow != tc.allow {
			t.Fatalf("%s: %+v %v", tc.in.Issuer, res, err)
		}
	}
}
