package core_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// The email header (decision 0057).

const emailName = "x-auth-request-email"

// signInEmail is signIn for a person with this email claim; empty is a person without one.
func (e *env) signInEmail(t *testing.T, email string) string {
	t.Helper()
	id, err := e.core.Create(context.Background(), &core.Record{Subject: "alice", Issuer: "https://issuer.example.test", SID: "sid-1",
		Claims: core.Claims{Name: "Test Person", Email: email}, IDToken: "id-token", AccessToken: "access-token"}, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func emailEnv(t *testing.T, header string, others ...string) *env {
	t.Helper()
	return newEnv(t, "storetest", func(o *core.Options) {
		o.Rules.EmailHeader = header
		o.Rules.OtherEmailHeaders = others
	})
}

// replaced asserts that a caller's header of this name does not pass: it is removed, or overwritten with want.
func replaced(t *testing.T, d core.Decision, name, want string) {
	t.Helper()
	if d.Outcome != core.Allow {
		t.Fatalf("outcome %v reason %q", d.Outcome, d.Reason)
	}
	v, set := d.Set[name]
	removed := slices.Contains(d.Remove, name)
	switch {
	case want == "" && (set || !removed):
		t.Errorf("%s: set %v %q, removed %v; want removed and not set", name, set, v, removed)
	case want != "" && (!set || v != want || removed):
		t.Errorf("%s: set %v %q, removed %v; want set to %q and not removed", name, set, v, removed, want)
	}
}

func TestTheEmailHeaderOfASignedInPerson(t *testing.T) {
	for _, name := range []string{emailName, "x-remote-email"} {
		t.Run(name, func(t *testing.T) {
			e := emailEnv(t, name)
			id := e.signInEmail(t, "alice@example.test")
			d := e.core.Check(context.Background(), req("GET", "/api/x", "Cookie", e.cookie(id), name, "mallory@example.test"))
			replaced(t, d, name, "alice@example.test")
			// The other email headers are still removed.
			replaced(t, d, "x-forwarded-email", "")
			replaced(t, d, strings.ReplaceAll(name, "-", "_"), "")
			if name != emailName {
				replaced(t, d, emailName, "")
			}
		})
	}
}

// No email, or one that cannot go in a header as it is: no header at all, not an empty one, and the caller's is removed.
func TestAPersonWithoutAUsableEmailGetsNoEmailHeader(t *testing.T) {
	for what, email := range map[string]string{
		"none":       "",
		"a newline":  "alice@example.test\r\nx-evil: 1",
		"a space":    "alice @example.test",
		"non-ASCII":  "alïce@example.test",
		"oversized":  strings.Repeat("a", 250) + "@example.test",
		"only blank": " ",
	} {
		t.Run(what, func(t *testing.T) {
			e := emailEnv(t, emailName)
			id := e.signInEmail(t, email)
			replaced(t, e.core.Check(context.Background(), req("GET", "/api/x", "Cookie", e.cookie(id), emailName, "mallory@example.test")), emailName, "")
		})
	}
}

// A caller's own email header never passes: on a public route, on a sign-in path that is checked by mistake, and with the
// feature off, for the site's name, the well-known names, the other sites' names and their '_' spellings.
func TestACallersEmailHeaderNeverPasses(t *testing.T) {
	for what, e := range map[string]*env{
		"on":  emailEnv(t, "x-remote-email", "x-other-email"),
		"off": emailEnv(t, "", "x-remote-email", "x-other-email"),
	} {
		t.Run(what, func(t *testing.T) {
			id := e.signInEmail(t, "alice@example.test")
			for _, path := range []string{"/assets/app.js", "/_session/login", "/api/x"} {
				want := map[string]string{}
				if what == "on" && path == "/api/x" {
					want["x-remote-email"] = "alice@example.test"
				}
				d := e.core.Check(context.Background(), req("GET", path, "Cookie", e.cookie(id), "x-remote-email", "mallory@example.test"))
				for _, h := range []string{emailName, "x_auth_request_email", "x-forwarded-email", "x_forwarded_email", "x-remote-email",
					"x_remote_email", "x-other-email", "x_other_email"} {
					replaced(t, d, h, want[h])
				}
			}
		})
	}
}

func TestABearerGetsTheEmailHeaderOfItsClaims(t *testing.T) {
	k := newBearerKitWith(t, func(r *core.Rules) { r.EmailHeader = emailName })
	ctx := context.Background()
	for what, tc := range map[string]struct{ claim, want string }{
		"with an email":    {"robot@example.test", "robot@example.test"},
		"without an email": {"", ""},
	} {
		claims := k.claims()
		if tc.claim != "" {
			claims["email"] = tc.claim
		}
		claims["jti"] = what + time.Now().String()
		tok := mint(t, k.key, core.BearerTypATJWT, claims)
		d := k.core.Check(ctx, req("GET", "/api/x", "Authorization", bearerHeader(tok), emailName, "mallory@example.test"))
		replaced(t, d, emailName, tc.want)
	}
}

func TestTheEmailHeaderName(t *testing.T) {
	for _, ok := range []string{"", emailName, "x-remote-email", "x-webauth-user", "x-" + strings.Repeat("a", 62)} {
		if err := core.CheckEmailHeader(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"email", "X-Auth-Request-Email", "x_remote_email", "x-", "x--a", "x-a-", "x-a b", "x-a:b",
		"x-session-identity", "x-session-email", "x-envoy-original-path", "x-forwarded-for", "x-forwarded-host", "x-original-uri",
		"x-real-ip", "x-request-id", "x-requested-with", "authorization", "cookie", "host", "x-" + strings.Repeat("a", 63)} {
		if core.CheckEmailHeader(bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	rules := testRules()
	rules.EmailHeader = "cookie"
	if err := rules.Validate(); err == nil || !strings.Contains(err.Error(), "email_header") {
		t.Errorf("Validate: %v", err)
	}
}
