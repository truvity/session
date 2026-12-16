package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/go-jose/go-jose/v4"
	"github.com/truvity/atoom/key/awskms"

	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0050, an interim: a deployment with one key for each purpose leaves the spare slot b unbound with `--key SLOT=none`.

var noSpareFlags = []string{"--key", "client-assertion-b=none", "--key", "identity-header-b=none"}

func startWithNoSpare(t *testing.T) (*app, string) {
	t.Helper()
	issuer := discovery(t)
	var a *app
	var err error
	out := logged(t, func() {
		a, err = installation(t, map[string]string{"site-docs": siteFile("docs", "docs.example.test", issuer, "")},
			append([]string{"--site", "docs", "--installation", "vendor"}, noSpareFlags...)...)
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.table.Served() != 1 || len(a.sites) != 1 {
		t.Fatalf("%d sites served", a.table.Served())
	}
	return a, out
}

// A site that leaves both spare slots unbound starts, signs with the slot a, and publishes one key of each purpose; the start
// warns once for each purpose that has no spare.
func TestASiteWithNoSpareSlotSignsAndPublishesOneKey(t *testing.T) {
	a, out := startWithNoSpare(t)
	s := a.sites[0]
	ctx := context.Background()

	res, err := s.tokens.Ring(ctx, connect.NewRequest(&tokenv1.RingRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	rings := res.Msg.GetRings()
	if len(rings) != 2 {
		t.Fatalf("%d rings", len(rings))
	}
	for i, want := range []string{"client-assertion-docs-a", "identity-header-docs-a"} {
		r := rings[i]
		if len(r.GetKeys()) != 1 || r.GetKeys()[0].GetSlot() != want || r.GetKeys()[0].GetState() != tokenv1.KeyState_KEY_STATE_ACTIVE ||
			r.GetSigningKid() != r.GetKeys()[0].GetKid() {
			t.Fatalf("ring %s: %v", r.GetPurpose(), r.GetKeys())
		}
	}

	// The JWKS lists one key of each purpose.
	rec := httptest.NewRecorder()
	s.handler(true).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, core.PathJWKS, nil))
	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &jwks) != nil || len(jwks.Keys) != 2 {
		t.Fatalf("jwks %d: %s", rec.Code, rec.Body.String())
	}

	// Both purposes sign, and the signature verifies under the key the ring signs with.
	for _, sg := range []signin.Signer{s.signer, s.ident} {
		tok, err := sg.Sign(ctx, map[string]any{"sub": "x"})
		if err != nil {
			t.Fatalf("sign %s: %v", sg.Purpose, err)
		}
		jwk, err := sg.JWK(ctx)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parsed.Verify(jwk.Public()); err != nil || parsed.Signatures[0].Header.KeyID != jwk.KeyID {
			t.Fatalf("%s: verify: %v", sg.Purpose, err)
		}
	}

	// One warning line for each purpose with no spare.
	for _, p := range signin.RingPurposes {
		var n int
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "ring has no spare slot") && strings.Contains(l, "purpose="+p+" ") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d warnings for %s:\n%s", n, p, out)
		}
	}
}

// Revoking the only key leaves the purpose with no signing key: the site stops signing it, and the revoked key does not come back.
func TestRevokingTheOnlyKeyOfAPurposeWithNoSpareStopsSigning(t *testing.T) {
	a, _ := startWithNoSpare(t)
	s := a.sites[0]
	ctx := context.Background()
	jwk, err := s.ident.JWK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := ringRevoke(ctx, s.tokens, signin.PurposeIdentityHeader, jwk.KeyID, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ident.Sign(ctx, map[string]any{"sub": "x"}); err == nil {
		t.Fatal("the identity header is signed with no key")
	}
	if _, err := s.signer.Sign(ctx, map[string]any{"sub": "x"}); err != nil {
		t.Fatalf("the client assertion's ring is another: %v", err)
	}
}

// The rules of --key SLOT=none, at start: only a -b slot of a signing purpose; the current slot must be bound.
func TestNoneIsRefusedWhereTheSlotMustBeBound(t *testing.T) {
	issuer := discovery(t)
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"the slot a", []string{"--key", "client-assertion-a=none"}, "only the spare slot client-assertion-b may be none"},
		{"the other purpose's slot a", []string{"--key", "identity-header-a=none"}, "only the spare slot identity-header-b may be none"},
		{"the wrapping key", []string{"--key", "wrapping=none"}, "wrapping key can never be none"},
		{"a bare purpose", []string{"--key", "client-assertion=none"}, "keys are in slots"},
		{"a key for none", []string{"--key", "client-assertion-b=none:KEY"}, "none takes no key"},
		{"the current slot", []string{"--key", "client-assertion-b=none", "--signing-slot", "client-assertion=b"},
			"no spare slot: bind client-assertion-b to rotate"},
		{"the current slot at one site", []string{"--key", "docs/identity-header-b=none", "--signing-slot", "docs/identity-header=b"},
			"no spare slot: bind identity-header-b to rotate"},
	} {
		_, err := installation(t, map[string]string{"site-docs": siteFile("docs", "docs.example.test", issuer, "")},
			append([]string{"--site", "docs", "--installation", "vendor"}, c.args...)...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	// The current slot of the other purpose may still be b: it has its spare.
	if _, err := installation(t, map[string]string{"site-docs": siteFile("docs", "docs.example.test", issuer, "")},
		"--site", "docs", "--installation", "vendor", "--key", "client-assertion-b=none", "--signing-slot", "identity-header=b"); err != nil {
		t.Fatalf("a spare of the identity header: %v", err)
	}
}

// With the spare slots none, the start asks the key driver for the slot a only; without the flags the same deployment, which has no
// -b keys, does not start: a forgotten flag still fails.
func TestNoneSlotsAreNeverAskedOfKMSAndAForgottenFlagStillFails(t *testing.T) {
	// The deployment has the keys of the slots a and the wrapping key, and none of the slots b.
	provision := func() *kmstest.KMS {
		fake := kmstest.New()
		fake.AddAgreementKey("alias/session/vendor/wrapping")
		for _, alias := range []string{"alias/session/docs/client-assertion-a", "alias/session/docs/identity-header-a"} {
			fake.AddKey(alias)
		}
		prev := openKMS
		openKMS = func(aws.Config, serveFlags) awskms.API { return fake }
		t.Cleanup(func() { openKMS = prev })
		return fake
	}

	issuer := discovery(t)
	files := map[string]string{"site-docs": siteFile("docs", "docs.example.test", issuer, "")}
	base := []string{"--site", "docs", "--installation", "vendor", "--key", "wrapping=awskms", "--key", "client-assertion-a=awskms",
		"--key", "identity-header-a=awskms"}
	provision()
	if _, err := installation(t, files, append(base, "--key", "client-assertion-b=awskms", "--key", "identity-header-b=awskms")...); err == nil ||
		!strings.Contains(err.Error(), "no site can be served") {
		t.Fatalf("the spare slots bound to keys that are not there: %v", err)
	}
	fake := provision()
	a, err := installation(t, files, append(base, noSpareFlags...)...)
	if err != nil || a.table.Served() != 1 {
		t.Fatalf("with the spare slots none: %v", err)
	}
	for _, op := range []string{kmstest.OpDescribeKey, kmstest.OpGetPublicKey, kmstest.OpSign} {
		for id := range fake.Calls(op) {
			if strings.Contains(id, "-b") {
				t.Errorf("%s of %s: a slot left none was asked of KMS", op, id)
			}
		}
	}
}

// `session ring show` prints each ring and says under the table which have no spare slot.
func TestRingShowSaysWhichRingsHaveNoSpare(t *testing.T) {
	issuer := discovery(t)
	dir, keyDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "site-docs.jws"), []byte(siteFile("docs", "docs.example.test", issuer, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	mem := storetest.New(nil)
	prev := openStore
	openStore = func(aws.Config, serveFlags) (*atoomx.Store, error) {
		items, stop := mem.Client()
		return &atoomx.Store{Items: items, Stop: stop}, nil
	}
	t.Cleanup(func() { openStore = prev })
	t.Setenv("AWS_REGION", "eu-west-1")

	var out bytes.Buffer
	args := []string{"show", "--config-dir", dir, "--key-dir", keyDir, "--dynamodb-table", "t", "--audit-stdout", "--site", "docs",
		"--installation", "vendor", "--key", "client-assertion-b=none"}
	if err := ring(args, &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "client-assertion-docs-a") || strings.Contains(got, "client-assertion-docs-b") ||
		!strings.Contains(got, "client-assertion: no spare slot: bind client-assertion-b to rotate") || strings.Contains(got, "identity-header: no spare") {
		t.Fatalf("show:\n%s", got)
	}
}
