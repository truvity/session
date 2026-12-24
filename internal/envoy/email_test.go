package envoy_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/bearertest"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/storetest"
)

// The email header (decision 0057) behind a real Envoy, in both of ext_authz's modes.

const emailName = "x-auth-request-email"

// emailSite is a site whose email header is header; empty is the feature off.
func emailSite(header string) func(*testing.T) *site {
	return func(t *testing.T) *site {
		t.Helper()
		mem := storetest.New(nil)
		items, stop := mem.Client()
		t.Cleanup(stop)
		c, err := core.New(core.Options{Items: items, Seal: sealertest.New(t), Issuers: map[string]core.Issuer{bearertest.Issuer: issuer{}},
			Rules: core.Rules{
				Site: "docs", Host: "docs.example.test", EmailHeader: header, StoreTimeout: 10 * time.Second,
				Issuers: []core.SiteIssuer{{ID: "corp", Identifier: bearertest.Issuer}},
				Routes: []core.Route{
					{Prefix: "/assets/", Mode: core.ModePublic},
					{Prefix: "/", Mode: core.ModeSession},
				}}})
		if err != nil {
			t.Fatal(err)
		}
		return &site{core: c, mem: mem}
	}
}

// emailHeadersSeen are the email headers the site got, in any spelling an application server could read as one.
func emailHeadersSeen(h map[string][]string) []string {
	var out []string
	for k, v := range h {
		n := strings.ReplaceAll(strings.ToLower(k), "_", "-")
		if n != emailName && n != "x-forwarded-email" {
			continue
		}
		for _, value := range v {
			out = append(out, strings.ToLower(k)+": "+value)
		}
	}
	slices.Sort(out)
	return out
}

func TestTheEmailHeaderThroughEnvoy(t *testing.T) {
	for what, header := range map[string]string{"on": emailName, "off": ""} {
		t.Run(what, func(t *testing.T) {
			p := startEnvoyFor(t, emailSite(header))
			signIn := func(email string) string {
				id, err := p.site.core.Create(context.Background(), &core.Record{Subject: "alice", Issuer: bearertest.Issuer, SID: "sid-" + email,
					Claims: core.Claims{Email: email}}, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				return p.site.core.CookieName() + "=" + id
			}
			with, without := signIn("alice@example.test"), signIn("")
			var signedIn []string
			if header != "" {
				signedIn = []string{emailName + ": alice@example.test"}
			}
			for mode, base := range map[string]string{"grpc": p.grpcURL, "http": p.httpURL} {
				for _, tc := range []struct {
					name, path, cookie string
					want               []string
				}{
					{"signed in", "/app", with, signedIn},
					{"no email", "/app", without, nil},
					{"public route", "/assets/app.js", "", nil},
					{"public route, signed in", "/assets/app.js", with, nil},
				} {
					res, b := call(t, "GET", base+tc.path, "Cookie", tc.cookie,
						"X-Auth-Request-Email", "mallory@example.test", "x_auth_request_email", "mallory@example.test",
						"X-Forwarded-Email", "mallory@example.test")
					if res.StatusCode != http.StatusOK {
						t.Fatalf("%s %s: %d %s", mode, tc.name, res.StatusCode, b)
					}
					if got := emailHeadersSeen(siteSaw(t, b).Headers); !slices.Equal(got, tc.want) {
						t.Errorf("%s %s: the site got %q, want %q", mode, tc.name, got, tc.want)
					}
				}
			}
		})
	}
}
