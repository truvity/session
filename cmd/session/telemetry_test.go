package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	collectortracev1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"atoom.id/common/harden"
	"atoom.id/common/place"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/telemetry"
)

// The telemetry of the commands (decision 0071), with a collector in the test: the real start, the real exporters, the real protocol.

// collector is an OTLP receiver over HTTP that keeps what arrives.
type collector struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies map[string][][]byte
	header []string
}

func newCollector(t *testing.T) *collector {
	t.Helper()
	c := &collector{bodies: map[string][][]byte{}}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.bodies[r.URL.Path] = append(c.bodies[r.URL.Path], b)
		c.header = append(c.header, fmt.Sprint(r.Header))
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(c.srv.Close)
	return c
}

// paths are the signals that arrived.
func (c *collector) paths() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.bodies))
}

// sent is all that arrived, or what arrived at one path. The strings of a protocol buffer are in it as they are.
func (c *collector) sent(path string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out bytes.Buffer
	for p, bodies := range c.bodies {
		if path != "" && p != path {
			continue
		}
		for _, b := range bodies {
			out.Write(b)
			out.WriteByte('\n')
		}
	}
	if path == "" {
		out.WriteString(strings.Join(c.header, "\n"))
	}
	return out.String()
}

func (c *collector) spans(t *testing.T) []*tracev1.Span {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*tracev1.Span
	for _, b := range c.bodies["/v1/traces"] {
		var m collectortracev1.ExportTraceServiceRequest
		if err := proto.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		for _, r := range m.GetResourceSpans() {
			for _, s := range r.GetScopeSpans() {
				out = append(out, s.GetSpans()...)
			}
		}
	}
	return out
}

// otelEnv clears the variables of OpenTelemetry of the machine that runs the test, and sets those given.
func otelEnv(t testing.TB, set map[string]string) {
	t.Helper()
	for _, v := range os.Environ() {
		if name, _, _ := strings.Cut(v, "="); strings.HasPrefix(name, "OTEL_") {
			t.Setenv(name, "")
		}
	}
	for name, v := range set {
		t.Setenv(name, v)
	}
}

// person is what a person's sign-in and requests bring to session: none of it may leave in the telemetry.
type person struct {
	stand  *serveStand
	issuer *signingIssuer
	stop   func()
	logs   *lockedBuffer
	// secrets are the texts to look for, by what they are.
	secrets map[string]string
	cookie  *http.Cookie
}

const (
	personHost    = "docs.example.test"
	personTraceID = "0af7651916cd43dd8448eb211c80319c"
)

// signedInPerson starts the service and signs a person in, over HTTP, as a browser and the proxy would.
func signedInPerson(t *testing.T, extra ...string) *person {
	t.Helper()
	st := &serveStand{listen: addr(freePort(t)), admin: addr(freePort(t)), checkHTP: addr(freePort(t))}
	issuer := newSigningIssuer(t, st.listen, personHost)
	issuer.more = map[string]any{"access_token": "canary-access-token", "refresh_token": "canary-refresh-token", "expires_in": 1}
	issuer.grants = func(form url.Values) (int, map[string]any) {
		switch {
		case form.Get("grant_type") == "refresh_token":
			return http.StatusOK, map[string]any{"token_type": "Bearer", "access_token": "canary-fresh-token", "refresh_token": "canary-rotated-token", "expires_in": 3600}
		case form.Get("audience") == "closed":
			return http.StatusBadRequest, map[string]any{"error": "canary-code", "error_description": "canary-description of person-1"}
		}
		return http.StatusOK, map[string]any{"token_type": "Bearer", "access_token": "canary-exchanged-token", "expires_in": 3600}
	}
	file := strings.Replace(siteFile("docs", personHost, issuer.srv.URL, ""), "  - match: { prefix: / }\n",
		"  - match: { prefix: /open/ }\n    mode: exchange\n    audience: open\n"+
			"  - match: { prefix: /closed/ }\n    mode: exchange\n    audience: closed\n"+
			"  - match: { prefix: /signed/ }\n    mode: identity-header\n    audience: app\n  - match: { prefix: / }\n", 1)
	m := newMintStand(t, map[string]string{"docs": file})
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	st.args = append(slices.Clone(m.args), "--audit-stdout", "--listen", st.listen, "--admin", st.admin, "--check-http", st.checkHTP, "--check-grpc", "")
	st.args = append(st.args, extra...)
	p := &person{stand: st, issuer: issuer, logs: &lockedBuffer{}}
	p.stop = startServe(t, st.admin, p.logs, st.args)

	login := browse(t, st.listen, personHost, core.PathLogin+"?return_to="+url.QueryEscape("/canary-return"))
	loc, err := url.Parse(login.Header.Get("Location"))
	if err != nil || login.StatusCode != http.StatusFound {
		t.Fatalf("login: %d %v (the issuer refused: %v)", login.StatusCode, err, issuer.refused())
	}
	code, state := issuer.authorize(t, loc.Query().Get("request_uri"))
	binding := login.Cookies()[0]
	back := browse(t, st.listen, personHost, core.PathCallback+"?"+url.Values{"code": {code}, "state": {state}, "iss": {issuer.srv.URL}}.Encode(), binding)
	if back.StatusCode != http.StatusFound {
		t.Fatalf("callback: %d (the issuer refused: %v)", back.StatusCode, issuer.refused())
	}
	for _, c := range back.Cookies() {
		if c.Value != "" {
			p.cookie = c
		}
	}
	if p.cookie == nil {
		t.Fatal("no session cookie")
	}
	p.secrets = map[string]string{
		"the subject": "person-1", "the email": "person-1@example.test", "the domain of the email": "@example.test", "the name": "Person",
		"the issuer's session": "sid-1", "the session cookie": p.cookie.Value, "the binding cookie": binding.Value, "the state": state,
		"the code": code, "a token": "canary-", "the host": personHost, "the issuer": issuer.srv.URL, "an address": "127.0.0.1",
		"the client id": "session-docs", "the request uri": proofRequestURI,
	}
	set, err := fetchJWKS(st.listen, personHost)
	if err != nil || len(set.Keys) < 2 {
		t.Fatalf("the key set: %v %v", set, err)
	}
	for i, kid := range kids(set) {
		p.secrets[fmt.Sprintf("the kid %d", i)] = kid
	}
	return p
}

// check asks the check for a path with the person's cookie, and tells a trace of the caller's.
func (p *person) check(t *testing.T, path string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+p.stand.checkHTP+"/check"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = personHost
	req.Header.Set("Cookie", p.cookie.Name+"="+p.cookie.Value+"; other=canary-other-cookie")
	req.Header.Set("User-Agent", "canary-agent")
	req.Header.Set("X-Forwarded-For", "192.0.2.77")
	req.Header.Set("Traceparent", "00-"+personTraceID+"-b7ad6b7169203331-01")
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res.StatusCode
}

func (p *person) logout(t *testing.T) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+p.stand.listen+core.PathLogout, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = personHost
	req.Header.Set("Cookie", p.cookie.Name+"="+p.cookie.Value)
	req.Header.Set(core.CSRFHeader, core.CSRFValue)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Accept", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

// everything is a check of each kind of route, a failed sign-in and the logout.
func (p *person) everything(t *testing.T) {
	t.Helper()
	for path, want := range map[string]int{"/open/canary-path?q=canary-query": http.StatusOK, "/closed/canary-path": http.StatusForbidden,
		"/signed/canary-path": http.StatusOK, "/canary-path": http.StatusOK, "/assets/canary-path": http.StatusOK} {
		if got := p.check(t, path); got != want {
			t.Errorf("the check of %s: %d, want %d", path, got, want)
		}
	}
	if res := browse(t, p.stand.listen, personHost, core.PathCallback+"?state=canary-state&code=canary-code"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a callback of nobody: %d", res.StatusCode)
	}
	if got := p.logout(t); got != http.StatusOK {
		t.Errorf("logout: %d", got)
	}
}

// The search for what must never leave: a full sign-in, a check of each kind, an exchange, a refresh and a logout with all three signals
// on, and nothing of the person, the tokens, the cookies, the keys or the addresses in anything that arrived.
func TestNothingOfAPersonIsSent(t *testing.T) {
	c := newCollector(t)
	otelEnv(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": c.srv.URL, "OTEL_TRACES_EXPORTER": "otlp"})
	p := signedInPerson(t)
	p.everything(t)
	page := pageOf(t, p.stand.admin)
	p.stop()
	if got, want := c.paths(), []string{"/v1/logs", "/v1/metrics", "/v1/traces"}; !slices.Equal(got, want) {
		t.Fatalf("arrived at %v, want %v", got, want)
	}
	sent := c.sent("")
	for what, secret := range p.secrets {
		if strings.Contains(sent, secret) {
			t.Errorf("%s was sent (%q)", what, secret)
		}
		if strings.Contains(page, secret) {
			t.Errorf("%s is on /metrics (%q)", what, secret)
		}
	}
	for _, more := range []string{"192.0.2.77", "person", "Cookie", "session-docs", "error_description"} {
		if strings.Contains(sent, more) {
			t.Errorf("%q was sent", more)
		}
	}
	// The search is of something: the signals hold what they are for.
	for path, want := range map[string][]string{
		"/v1/logs":    {"sign-in path refused", "session"},
		"/v1/metrics": {"session_checks_total", "session_signins_total", "session_exchange_refused_total", "atoom.rpc.duration.buckets"},
	} {
		for _, w := range want {
			if !strings.Contains(c.sent(path), w) {
				t.Errorf("%s does not hold %q", path, w)
			}
		}
	}
	// stderr has what it always had, session's own fields among them.
	if out := p.logs.String(); !strings.Contains(out, `"msg":"sign-in path refused","step":"callback","reason":"state","status":400`) {
		t.Errorf("stderr lost a field:\n%s", out)
	}

	names := map[string]int{}
	trace, _ := hex.DecodeString(personTraceID)
	for _, s := range c.spans(t) {
		names[s.GetName()]++
		if bytes.Equal(s.GetTraceId(), trace) {
			t.Errorf("the span %s took the trace of the request", s.GetName())
		}
		if len(s.GetEvents()) != 0 || len(s.GetLinks()) != 0 {
			t.Errorf("the span %s has events or links: %v", s.GetName(), s)
		}
		// The span of a call of a port says the code of its refusal, a word of the protocol.
		if m := s.GetStatus().GetMessage(); m != "" && !slices.Contains([]string{"not_found", "failed_precondition", "aborted"}, m) {
			t.Errorf("the span %s has the text %q", s.GetName(), m)
		}
		if !strings.HasPrefix(s.GetName(), "session.") {
			continue
		}
		if m := s.GetStatus().GetMessage(); m != "" {
			t.Errorf("the span %s has the text %q", s.GetName(), m)
		}
		for _, a := range s.GetAttributes() {
			if !slices.Contains([]string{"session.site", "session.outcome", "session.reason"}, a.GetKey()) {
				t.Errorf("the span %s has the attribute %s", s.GetName(), a.GetKey())
			}
		}
		if s.GetStartTimeUnixNano()%1e6 != 0 || s.GetEndTimeUnixNano()%1e6 != 0 {
			t.Errorf("the span %s has a time finer than a millisecond", s.GetName())
		}
	}
	for _, want := range []string{core.SpanLogin, core.SpanCallback, core.SpanCheck, core.SpanExchange, core.SpanRefresh, core.SpanLogout} {
		if names[want] == 0 {
			t.Errorf("no span %s: %v", want, names)
		}
	}
	for name := range names {
		if strings.Contains(name, "atoom.key.") || strings.Contains(name, "atoom.seal.") || strings.Contains(name, "atoom.token.") {
			t.Errorf("a span of a key's work: %s", name)
		}
	}
	t.Logf("spans: %v", names)
}

// Traces are off until they are asked for, also with an address.
func TestTracesAreOffByDefault(t *testing.T) {
	c := newCollector(t)
	otelEnv(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": c.srv.URL})
	p := signedInPerson(t)
	p.everything(t)
	p.stop()
	if got, want := c.paths(), []string{"/v1/logs", "/v1/metrics"}; !slices.Equal(got, want) {
		t.Fatalf("arrived at %v, want %v", got, want)
	}
}

// Without an address nothing is sent, not even to the address that the libraries would take by themselves, and /metrics answers.
func TestNothingIsSentWithoutAnAddress(t *testing.T) {
	var arrived atomic.Int64
	for _, address := range []string{"127.0.0.1:4317", "127.0.0.1:4318"} {
		ln, err := net.Listen("tcp", address)
		if err != nil {
			t.Logf("%s is taken on this machine, so it is not watched", address)
			continue
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				arrived.Add(1)
				_ = conn.Close()
			}
		}()
	}
	otelEnv(t, map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_METRIC_EXPORT_INTERVAL": "50"})
	p := signedInPerson(t)
	p.everything(t)
	page := pageOf(t, p.stand.admin)
	p.stop()
	if n := arrived.Load(); n != 0 {
		t.Errorf("%d connections to the default address of a collector", n)
	}
	for _, want := range []string{`session_signins_total{site="docs",outcome="ok",reason=""} 1`, `session_signins_total{site="docs",outcome="refused",reason="state"} 1`,
		`session_signins_started_total{site="docs"} 1`, `session_refreshes_total{site="docs",outcome="ok"} 1`, `session_exchanges_total{site="docs",outcome="ok"} 1`,
		`session_exchange_refused_total{site="docs",code="other"} 1`, `session_exchange_refused_total{site="docs",code="invalid_client"} 0`,
		`session_pair_open_refused_total{site="docs",purpose="identity-header",kind="access_denied"} 0`} {
		if !strings.Contains(page, want+"\n") {
			t.Errorf("/metrics has no line %s", want)
		}
	}
	// The last generation ends at a midnight in UTC, a day or two from now: nothing in it says when the minter ran.
	for _, purpose := range []string{"client-assertion", "identity-header"} {
		m := regexp.MustCompile(`session_ring_last_generation_end_timestamp_seconds\{site="docs",purpose="` + purpose + `"\} (\d+)\n`).FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("no end of the last generation of %s", purpose)
		}
		var at int64
		_, _ = fmt.Sscan(m[1], &at)
		if left := time.Until(time.Unix(at, 0)); at%86_400 != 0 || left <= 0 || left > 48*time.Hour {
			t.Errorf("the last generation of %s ends at %d, in %v", purpose, at, left)
		}
	}
}

// pageOf is /metrics as an operator reads it.
func pageOf(t *testing.T, admin string) string {
	t.Helper()
	res, err := http.Get("http://" + admin + "/metrics") //nolint:noctx // a test's request
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/plain; version=0.0.4" {
		t.Fatalf("/metrics: %d %q %v", res.StatusCode, res.Header.Get("Content-Type"), err)
	}
	return string(body)
}

// expositionOf012 is what /metrics of the release 0.12.0 was after the four requests of the test below, to the byte.
const expositionOf012 = `# TYPE session_checks_total counter
session_checks_total{site="docs",outcome="allow",reason=""} 2
session_checks_total{site="docs",outcome="deny",reason="login_required"} 1
# TYPE session_login_required_total counter
session_login_required_total{site="docs",cause="no_cookie"} 1
session_login_required_total{site="docs",cause="no_session"} 0
# TYPE session_audit_dropped_total counter
session_audit_dropped_total{site="docs"} 0
# TYPE session_idle_refresh_failed_total counter
session_idle_refresh_failed_total{site="docs"} 0
# TYPE session_exchange_cache_write_failed_total counter
session_exchange_cache_write_failed_total{site="docs"} 0
# TYPE session_logout_revocation_failed_total counter
session_logout_revocation_failed_total{site="docs"} 0
# TYPE session_logout_skipped_late_total counter
session_logout_skipped_late_total{site="docs"} 0
# TYPE session_logout_iat_ahead_total counter
session_logout_iat_ahead_total{site="docs"} 0
# TYPE session_logout_unfinished_total counter
session_logout_unfinished_total{site="docs"} 0
# TYPE session_site_up gauge
session_site_up{site="docs"} 1
session_site_up{site="wiki"} 0
# TYPE session_move_unfinished gauge
session_move_unfinished 0
# TYPE session_items_skipped_total counter
session_items_skipped_total{site="docs",kind="wrap"} 0
session_items_skipped_total{site="docs",kind="ring-entry"} 0
session_items_skipped_total{site="wiki",kind="wrap"} 0
session_items_skipped_total{site="wiki",kind="ring-entry"} 0
# TYPE session_site_inflight_refused_total counter
session_site_inflight_refused_total{site="docs"} 0
session_site_inflight_refused_total{site="wiki"} 0
# TYPE session_site_unavailable_total counter
session_site_unavailable_total{site="docs"} 0
session_site_unavailable_total{site="wiki"} 1
# TYPE session_no_site_total counter
session_no_site_total 1
`

// What an operator reads today stays: the page begins with the page of 0.12.0, byte for byte, whether the telemetry sends, is switched
// off or was never started, and no name of it comes twice. The whole page is one that a scraper takes.
func TestTheMetricsPageBeginsWithTheOldOne(t *testing.T) {
	for name, tc := range map[string]struct {
		env     map[string]string
		started bool
	}{
		"not started":  {nil, false},
		"no address":   {nil, true},
		"sending":      {map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://" + addr(freePort(t))}, true},
		"switched off": {map[string]string{"OTEL_SDK_DISABLED": "true"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			otelEnv(t, tc.env)
			logTo(t, unread())
			issuer := discovery(t)
			files := map[string]string{"site-docs": siteFile("docs", "docs.example.test", issuer, ""), "site-wiki": "site: wiki\nhost: wiki.example.test\nnot-a-key: 1\n"}
			args := []string{"--site", "docs", "--site", "wiki", "--installation", "vendor"}
			var a *app
			if tc.started {
				a = startedInstallation(t, files, args...)
			} else {
				var err error
				if a, err = installation(t, files, args...); err != nil {
					t.Fatal(err)
				}
			}
			for _, r := range []core.Request{{Host: "docs.example.test", Path: "/assets/a"}, {Host: "docs.example.test", Path: "/assets/b"},
				{Host: "docs.example.test", Path: "/app"}, {Host: "wiki.example.test", Path: "/"}, {Host: "other.example.test", Path: "/"}} {
				r.Method, r.Header = http.MethodGet, http.Header{}
				a.table.Check(t.Context(), r)
			}
			w := httptest.NewRecorder()
			a.metricsPage(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			page := w.Body.String()
			if !strings.HasPrefix(page, expositionOf012) {
				t.Fatalf("the page does not begin with the one of 0.12.0:\n%s", page)
			}
			parser := expfmt.NewTextParser(model.UTF8Validation)
			families, err := parser.TextToMetricFamilies(strings.NewReader(page)) // it refuses a second TYPE of a name
			if err != nil {
				t.Fatalf("a scraper refuses the page: %v", err)
			}
			for _, f := range telemetry.Families() {
				got := families[f.Name]
				if got == nil {
					t.Errorf("no family %s", f.Name)
				}
			}
			for name := range families {
				if strings.HasPrefix(name, "session_") && !slices.ContainsFunc(telemetry.Families(), func(f telemetry.Family) bool { return f.Name == name }) {
					t.Errorf("%s is on the page and not one of the families", name)
				}
			}
			if _, ok := families["atoom_rpc_duration_buckets_total"]; ok != (tc.started && tc.env["OTEL_SDK_DISABLED"] == "") {
				t.Errorf("the calls of the ports are on the page: %v; the families: %v", ok, slices.Sorted(maps.Keys(families)))
			}
			// The families that the telemetry collects are the samples: a name without a family would not be sent.
			a.table.Samples(func(s core.Sample) {
				if families[s.Name] == nil {
					t.Errorf("the sample %s has no family", s.Name)
				}
			})
		})
	}
}

// startedInstallation is installation with the telemetry started as `session serve` starts it.
func startedInstallation(t testing.TB, files map[string]string, args ...string) *app {
	t.Helper()
	a, err := installationWith(t, files, func(f *serveFlags) {
		stop, err := startTelemetry(t.Context(), telemetry.ServiceServe, f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
	}, args...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// silent accepts every connection, reads and never answers.
func silent(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, conn) }()
		}
	}()
	return ln.Addr().String()
}

// awayCollectors are the two ways of a collector to be away: nobody listens, and somebody who never answers.
func awayCollectors(t *testing.T) map[string]string {
	return map[string]string{"refuses": addr(freePort(t)), "never answers": silent(t)}
}

// A collector that is away changes nothing for a check, and the service stops in the time it has.
func TestACollectorThatIsAwayChangesNothingForACheck(t *testing.T) {
	for name, address := range awayCollectors(t) {
		t.Run(name, func(t *testing.T) {
			// Everything is sent all the time, so that the exporters are at work, and at their limits, while the checks run.
			otelEnv(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://" + address, "OTEL_TRACES_EXPORTER": "otlp",
				"OTEL_METRIC_EXPORT_INTERVAL": "20", "OTEL_BSP_SCHEDULE_DELAY": "10", "OTEL_BLRP_SCHEDULE_DELAY": "10",
				"OTEL_BSP_MAX_QUEUE_SIZE": "64", "OTEL_BSP_MAX_EXPORT_BATCH_SIZE": "16"})
			p := signedInPerson(t)
			var slowest time.Duration
			for range 300 {
				began := time.Now()
				if got := p.check(t, "/signed/x"); got != http.StatusOK {
					t.Fatalf("the check: %d", got)
				}
				slowest = max(slowest, time.Since(began))
			}
			// An export waits for ten seconds: a check that waited for one would show.
			if slowest > 3*time.Second {
				t.Errorf("the slowest check took %v", slowest)
			}
			if !strings.Contains(pageOf(t, p.stand.admin), "session_checks_total") {
				t.Error("/metrics does not answer")
			}
			began := time.Now()
			p.stop()
			if d := time.Since(began); d > 9*time.Second {
				t.Errorf("the stop took %v", d)
			}
			t.Logf("the slowest of 300 checks %v, the stop %v", slowest, time.Since(began))
		})
	}
}

// A minter whose collector is away makes its pairs, ends well and in time; one whose collector is there tells it what it did, once.
func TestMintSendsAtItsEndAndNeverFailsForACollector(t *testing.T) {
	run := func(t *testing.T, endpoint string) (time.Duration, string) {
		t.Helper()
		otelEnv(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": endpoint})
		logTo(t, unread())
		m := newMintStand(t, map[string]string{"docs": siteFile("docs", "docs.example.test", discovery(t), "")})
		hardenedByStub(t)
		var out bytes.Buffer
		began := time.Now()
		if err := mint(m.args, &out); err != nil {
			t.Fatalf("mint: %v\n%s", err, out.String())
		}
		took := time.Since(began)
		if len(minted(out.String())) < 2 {
			t.Fatalf("the run made too little:\n%s", out.String())
		}
		return took, out.String()
	}
	plain, _ := run(t, "")
	for name, address := range awayCollectors(t) {
		t.Run(name, func(t *testing.T) {
			took, _ := run(t, "http://"+address)
			if took > plain+4*time.Second {
				t.Errorf("the run took %v, and %v without a collector", took, plain)
			}
			t.Logf("%v, without a collector %v", took, plain)
		})
	}
	t.Run("there", func(t *testing.T) {
		c := newCollector(t)
		_, out := run(t, c.srv.URL)
		if got, want := c.paths(), []string{"/v1/logs", "/v1/metrics"}; !slices.Equal(got, want) {
			t.Fatalf("arrived at %v, want %v", got, want)
		}
		sent := c.sent("")
		for _, want := range []string{telemetry.ServiceMint, "minted", "GenerateDataKeyPairWithoutPlaintext"} {
			if !strings.Contains(sent, want) {
				t.Errorf("%q was not sent", want)
			}
		}
		for _, p := range mintedPairs(out) {
			if strings.Contains(sent, p.kid) {
				t.Errorf("the kid %s was sent", p.kid)
			}
		}
	})
}

// On Lambda nothing is sent, also when an address is set, and the log says so in one line.
func TestOnLambdaNothingIsSent(t *testing.T) {
	c := newCollector(t)
	otelEnv(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": c.srv.URL, "OTEL_TRACES_EXPORTER": "otlp"})
	t.Setenv(place.RuntimeAPIEnv, "127.0.0.1:1")
	t.Setenv("LAMBDA_TASK_ROOT", "/var/task")
	log := captureLog(t)
	a := startedInstallation(t, map[string]string{"site-docs": siteFile("docs", "docs.example.test", discovery(t), "")}, "--site", "docs", "--installation", "vendor")
	a.table.Check(t.Context(), core.Request{Method: http.MethodGet, Host: "docs.example.test", Path: "/assets/x", Header: http.Header{}})
	if a.f.telemetry.Trace("docs") != nil {
		t.Error("there are spans on Lambda")
	}
	a.f.telemetry.Stop()
	if got := c.paths(); len(got) != 0 {
		t.Errorf("arrived at %v", got)
	}
	if n := len(log.records("telemetry is off on AWS Lambda: an address of a collector is set and nothing is sent")); n != 1 {
		t.Errorf("%d lines say it, want 1", n)
	}
}

// The variables that a platform sets in every program stop no command that has no address to send to. One line says that nothing is sent.
func TestVariablesWithoutAnAddressStopNothing(t *testing.T) {
	for _, service := range []string{telemetry.ServiceServe, telemetry.ServiceMint} {
		t.Run(service, func(t *testing.T) {
			otelEnv(t, map[string]string{"OTEL_EXPORTER_OTLP_PROTOCOL": "grpc", "OTEL_METRICS_EXPORTER": "prometheus", "OTEL_LOGS_EXPORTER": "console",
				"OTEL_TRACES_SAMPLER": "ratio", "OTEL_METRIC_EXPORT_INTERVAL": "60s", "OTEL_EXPORTER_OTLP_HEADERS": "canary"})
			log := captureLog(t)
			stop, err := startTelemetry(t.Context(), service, &serveFlags{})
			if err != nil {
				t.Fatalf("the start: %v", err)
			}
			stop()
			const line = "telemetry is not sent: variables of OpenTelemetry are set, and no address of a collector"
			if n := len(log.records(line)); n != 1 || len(log.recs) != 1 {
				t.Errorf("the log is %+v, want one line", log.recs)
			}
		})
	}
}

// A refused condition of the store (a lost race) is neither in the log nor sent; every other refusal is both.
func TestAnExpectedRefusalIsNeitherLoggedNorSent(t *testing.T) {
	c := newCollector(t)
	otelEnv(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": c.srv.URL})
	log := captureLog(t)
	stop, err := startTelemetry(t.Context(), telemetry.ServiceServe, &serveFlags{})
	if err != nil {
		t.Fatal(err)
	}
	slog.Warn("refused", "code", "aborted")
	slog.With("driver", "memory").Warn("refused", "code", "aborted")
	slog.Warn("refused", "code", "unavailable")
	stop()
	if got := log.records("refused"); len(got) != 1 || got[0].attrs["code"] != "unavailable" {
		t.Errorf("the log has %+v, want the one that is not expected", got)
	}
	if n := strings.Count(c.sent("/v1/logs"), "refused"); n != 1 {
		t.Errorf("%d records were sent, want 1", n)
	}
}

// A variable that is wrong stops the start, before anything is read, and its value is in no text.
func TestAWrongVariableOfTheTelemetryStopsTheStart(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"not an address":        {"OTEL_EXPORTER_OTLP_ENDPOINT": "canary://x"},
		"plain http over a net": {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector.canary.example.test:4318"},
		"gRPC":                  {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.canary.example.test", "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"},
		"a header alone":        {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.canary.example.test", "OTEL_EXPORTER_OTLP_HEADERS": "canary"},
	} {
		t.Run(name, func(t *testing.T) {
			otelEnv(t, env)
			events, _ := stubHarden(t, func() (harden.Report, error) { return harden.Report{}, nil })
			err := serve(serveFlagsOK(t.TempDir()))
			if err == nil || !strings.Contains(err.Error(), "OTEL_EXPORTER_OTLP") || strings.Contains(err.Error(), "canary") {
				t.Fatalf("serve = %v, want a refusal that names the variable and not its value", err)
			}
			if plain := name == "plain http over a net"; strings.Contains(err.Error(), "--otel-allow-plain-http") != plain {
				t.Errorf("serve = %v: the flag is named: %v, want %v", err, !plain, plain)
			}
			if slices.Contains(*events, "build") {
				t.Fatalf("events = %v: the app was built", *events)
			}
		})
	}
	// The flag allows plain http.
	otelEnv(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector.canary.example.test:4318", "OTEL_LOGS_EXPORTER": "none", "OTEL_METRICS_EXPORTER": "none"})
	_, errStop := stubHarden(t, func() (harden.Report, error) { return harden.Report{}, nil })
	if err := serve(append(serveFlagsOK(t.TempDir()), "--otel-allow-plain-http")); err == nil || !strings.Contains(err.Error(), errStop.Error()) {
		t.Fatalf("serve with the flag = %v", err)
	}
}

// debugPages are the pages that a Go program can serve without meaning to: pprof, expvar (which the libraries of the telemetry link)
// and the two of golang.org/x/net/trace (which gRPC links).
var debugPages = []string{"/debug/vars", "/debug/pprof/", "/debug/pprof/profile", "/debug/pprof/heap", "/debug/pprof/cmdline", "/debug/requests", "/debug/events"}

// No listener of the service serves a debug page.
func TestNoListenerServesADebugPage(t *testing.T) {
	otelEnv(t, nil)
	checkNginx := addr(freePort(t))
	p := signedInPerson(t, "--check-nginx", checkNginx)
	for _, path := range debugPages {
		for name, address := range map[string]string{"sign-in": p.stand.listen, "admin": p.stand.admin, "check-http": p.stand.checkHTP, "check-nginx": checkNginx} {
			if got := get(address, path, personHost); got != http.StatusNotFound {
				t.Errorf("%s on the listener %s: %d, want 404", path, name, got)
			}
		}
	}
}

// hardenedChild tells the test binary that it is the child of TestTheHardeningTakesTheDebugPagesAway.
const hardenedChild = "SESSION_TEST_HARDENED_CHILD"

// The real hardening passes in a program that links the telemetry, whose libraries put /debug/vars on the default mux, and takes that
// page and the ones of gRPC off it. It runs in a process of its own, because it is for the life of a process.
func TestTheHardeningTakesTheDebugPagesAway(t *testing.T) {
	if os.Getenv(hardenedChild) != "" {
		report, err := harden.Process()
		if err != nil {
			fmt.Println("REFUSED", err)
			return
		}
		fmt.Println("HARDENED", report.MemoryPath)
		for _, path := range debugPages {
			w := httptest.NewRecorder()
			http.DefaultServeMux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			fmt.Println("PAGE", path, w.Code)
		}
		return
	}
	cmd := exec.CommandContext(context.WithoutCancel(t.Context()), os.Args[0], "-test.run=^TestTheHardeningTakesTheDebugPagesAway$") //nolint:gosec // this test binary
	cmd.Env = append(os.Environ(), hardenedChild+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(string(out), "REFUSED") && strings.Contains(string(out), "memory") {
		t.Skipf("this machine does not let the process lock its memory: %s", out)
	}
	if !strings.Contains(string(out), "HARDENED") {
		t.Fatalf("the hardening refused:\n%s", out)
	}
	for _, path := range debugPages {
		if !strings.Contains(string(out), "PAGE "+path+" 404\n") {
			t.Errorf("%s is still served:\n%s", path, out)
		}
	}
}
