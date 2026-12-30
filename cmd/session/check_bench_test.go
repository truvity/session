package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// benchSites is an installation of one site for the benchmarks of the check: a public route, a route with a session and one with the
// identity header, on the store double and the in-process root.
func benchSites(b *testing.B, start func(testing.TB, map[string]string, ...string) *app) (*app, core.Request, core.Request, core.Request) {
	b.Helper()
	logTo(b, unread())
	issuer := discovery(b)
	file := strings.Replace(siteFile("docs", "docs.example.test", issuer, ""), "  - match: { prefix: / }\n",
		"  - match: { prefix: /signed/ }\n    mode: identity-header\n    audience: app\n  - match: { prefix: / }\n", 1)
	a := start(b, map[string]string{"site-docs": file}, "--site", "docs", "--installation", "vendor")
	c := a.sites[0].core
	id, err := c.Create(b.Context(), &core.Record{Subject: "person-1", Issuer: issuer, SID: "sid-1", Claims: core.Claims{Name: "Person"},
		IDToken: "id-token", AccessToken: "access-token"}, time.Now())
	if err != nil {
		b.Fatal(err)
	}
	request := func(path string) core.Request {
		return core.Request{Method: http.MethodGet, Host: "docs.example.test", Path: path,
			Header: http.Header{"Cookie": {c.CookieName() + "=" + id}}}
	}
	return a, request("/assets/x"), request("/app"), request("/signed/x")
}

// benchChecks runs the check of each kind of route.
func benchChecks(b *testing.B, a *app, public, session, signed core.Request) {
	for _, r := range []struct {
		name string
		req  core.Request
	}{{"public", public}, {"session", session}, {"identity-header", signed}} {
		b.Run(r.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if d := a.table.Check(b.Context(), r.req); d.Outcome != core.Allow {
					b.Fatalf("%+v", d)
				}
			}
		})
	}
}

// BenchmarkCheck is the check without telemetry, where nothing observes the calls; as a service runs without an address, where the
// metrics of the calls are counted for /metrics; with an address; and with the traces switched on. The collector takes everything.
func BenchmarkCheck(b *testing.B) {
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	b.Cleanup(collector.Close)
	plain := func(t testing.TB, files map[string]string, args ...string) *app {
		a, err := installation(t, files, args...)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	for _, v := range []struct {
		name  string
		env   map[string]string
		start func(testing.TB, map[string]string, ...string) *app
	}{
		{"telemetry=none", nil, plain},
		{"telemetry=page", nil, startedInstallation},
		{"telemetry=sent", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL}, startedInstallation},
		{"telemetry=traces", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL, "OTEL_TRACES_EXPORTER": "otlp"}, startedInstallation},
	} {
		b.Run(v.name, func(b *testing.B) {
			otelEnv(b, v.env)
			a, public, session, signed := benchSites(b, v.start)
			benchChecks(b, a, public, session, signed)
		})
	}
}
