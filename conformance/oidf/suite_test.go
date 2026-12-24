package oidf_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"
)

// suite is the conformance suite's server, behind the TLS front that the issuer's address names. The front is this test's own,
// so that no certificate of the suite's image is involved; the server itself is plain HTTP on the loopback, and it refuses a
// request that did not come through the front. Its REST API takes no token (dev mode).
type suite struct {
	public string       // https://127.0.0.1:PORT, the front: the server's BASE_URL
	client *http.Client // trusts the front
}

// startFront serves the server behind TLS on the port its BASE_URL names.
func startFront(t *testing.T, api, port string) *suite {
	t.Helper()
	target, err := url.Parse(api)
	if err != nil {
		t.Fatal(err)
	}
	public := "127.0.0.1:" + port
	l, err := net.Listen("tcp", public) //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewUnstartedServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Host = r.In.Host
		r.Out.Header.Set("X-Forwarded-Proto", "https")
		r.Out.Header.Set("X-Forwarded-Host", "127.0.0.1")
		r.Out.Header.Set("X-Forwarded-Port", port)
		// The TLS the request came on, which the server's FAPI checks read from its proxy.
		r.Out.Header.Set("X-Ssl-Protocol", strings.Replace(tls.VersionName(r.In.TLS.Version), "TLS ", "TLSv", 1))
		r.Out.Header.Set("X-Ssl-Cipher", tls.CipherSuiteName(r.In.TLS.CipherSuite))
	}})
	_ = front.Listener.Close()
	front.Listener = l
	front.StartTLS()
	t.Cleanup(front.Close)
	client := front.Client()
	client.Timeout = 60 * time.Second
	return &suite{public: "https://" + public, client: client}
}

func (s *suite) call(t *testing.T, method, path string, q url.Values, body, out any) int {
	t.Helper()
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		in = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, s.public+path+"?"+q.Encode(), in) //nolint:gosec // the test's own suite on the loopback
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.client.Do(req) //nolint:gosec // as above
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode >= 300 {
		t.Fatalf("%s %s: %d %.600s", method, path, res.StatusCode, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s %s: %v: %.300s", method, path, err, b)
		}
	}
	return res.StatusCode
}

type planModule struct {
	TestModule string            `json:"testModule"`
	Variant    map[string]string `json:"variant"`
}

type plan struct {
	ID      string       `json:"id"`
	Modules []planModule `json:"modules"`
}

// createPlan makes a plan of the suite with its variant and configuration.
func (s *suite) createPlan(t *testing.T, name string, variant map[string]string, config map[string]any) plan {
	t.Helper()
	v, _ := json.Marshal(variant)
	var p plan
	s.call(t, http.MethodPost, "/api/plan", url.Values{"planName": {name}, "variant": {string(v)}}, config, &p)
	return p
}

// module is one test module of a plan, started.
type module struct {
	s    *suite
	id   string
	name string
}

type info struct {
	Status string `json:"status"`
	Result string `json:"result"`
}

// start creates the module's instance and waits until it serves as the issuer.
func (s *suite) start(t *testing.T, p plan, m planModule) *module {
	t.Helper()
	q := url.Values{"test": {m.TestModule}, "plan": {p.ID}}
	if len(m.Variant) > 0 {
		v, _ := json.Marshal(m.Variant)
		q.Set("variant", string(v))
	}
	var created struct {
		ID string `json:"id"`
	}
	s.call(t, http.MethodPost, "/api/runner", q, nil, &created)
	mod := &module{s: s, id: created.ID, name: m.TestModule}
	if i := mod.waitFor(t, 90*time.Second, "WAITING", "FINISHED", "INTERRUPTED"); i.Status != "WAITING" {
		t.Fatalf("the module did not come up: %s %s\n%s", i.Status, i.Result, mod.findings(t))
	}
	return mod
}

func (m *module) info(t *testing.T) info {
	t.Helper()
	var i info
	m.s.call(t, http.MethodGet, "/api/info/"+m.id, nil, nil, &i)
	return i
}

func (m *module) waitFor(t *testing.T, patience time.Duration, states ...string) info {
	t.Helper()
	var i info
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		i = m.info(t)
		for _, s := range states {
			if i.Status == s {
				return i
			}
		}
	}
	return i
}

// issuer is the issuer identifier the module serves as.
func (m *module) issuer(t *testing.T) string {
	t.Helper()
	var out struct {
		Exposed map[string]string `json:"exposed"`
	}
	m.s.call(t, http.MethodGet, "/api/runner/"+m.id, nil, nil, &out)
	if is := out.Exposed["issuer"]; is != "" {
		return is
	}
	t.Fatalf("the module exposes no issuer: %v", out.Exposed)
	return ""
}

// findings are the failures and warnings of the module's log, one a line.
func (m *module) findings(t *testing.T) string {
	t.Helper()
	var log []struct {
		Src    string `json:"src"`
		Msg    string `json:"msg"`
		Result string `json:"result"`
	}
	m.s.call(t, http.MethodGet, "/api/log/"+m.id, nil, nil, &log)
	var b bytes.Buffer
	for _, e := range log {
		if e.Result == "FAILURE" || e.Result == "WARNING" || e.Result == "INTERRUPTED" {
			fmt.Fprintf(&b, "  suite %s %s: %.300s\n", e.Result, e.Src, e.Msg)
		}
	}
	return b.String()
}
