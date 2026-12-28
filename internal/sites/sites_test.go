package sites

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/storetest"
)

// aCore is a core of the site and host given, over the store and sealer doubles.
func aCore(t *testing.T, site, host string) *core.Core {
	t.Helper()
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	c, err := core.New(core.Options{Items: items, Seal: sealertest.New(t),
		Rules: core.Rules{Site: site, Host: host, Routes: []core.Route{{Prefix: "/assets/", Mode: core.ModePublic}, {Prefix: "/", Mode: core.ModeSession}}}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func served(t *testing.T, name, host string) *Site {
	t.Helper()
	return &Site{Name: name, Host: host, Core: aCore(t, name, host), Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("site " + name))
	})}
}

func req(host, path string) core.Request {
	return core.Request{Method: "GET", Host: host, Path: path, Header: http.Header{}}
}

// Decision 0039, D2: the host is lower-cased and a port 443 is dropped, then compared exactly: no wildcard, no suffix, no other port.
func TestTheHostMatchIsExact(t *testing.T) {
	tab, err := New([]*Site{served(t, "docs", "docs.example.test"), served(t, "wiki", "wiki.example.test:8443")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"docs.example.test": "docs", "Docs.Example.TEST": "docs", "docs.example.test:443": "docs", " docs.example.test ": "docs",
		"wiki.example.test:8443": "wiki", "WIKI.example.test:8443": "wiki",
	} {
		s, ok := tab.Site(host)
		if !ok || s.Name != want {
			t.Errorf("%q: %v %v, want %s", host, s, ok, want)
		}
		if d := tab.Check(context.Background(), req(host, "/assets/x")); d.Outcome != core.Allow {
			t.Errorf("%q: %+v", host, d)
		}
	}
	for _, host := range []string{"", "docs.example.test:80", "docs.example.test:8443", "wiki.example.test", "wiki.example.test:443",
		"x.docs.example.test", "docs.example.test.", "docs.example.tes", "*.example.test", "localhost", "docs.example.test:0443"} {
		if s, ok := tab.Site(host); ok {
			t.Errorf("%q found the site %s", host, s.Name)
		}
		d := tab.Check(context.Background(), req(host, "/assets/x"))
		if d.Outcome != core.Deny || d.Status != http.StatusNotFound || d.Reason != "no_site" || string(d.Body) != `{"error":"no_site","status":404,"title":"Not Found","type":"about:blank"}` {
			t.Errorf("%q: %+v", host, d)
		}
	}
	w := httptest.NewRecorder()
	tab.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://stranger.example.test/_session/login", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("the sign-in paths of a host no site has: %d", w.Code)
	}
	w = httptest.NewRecorder()
	tab.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://stranger.example.test/_session/whoami", nil))
	if w.Code != http.StatusNotFound || w.Header().Get("Content-Type") != core.ProblemType {
		t.Fatalf("whoami of a host no site has: %d %v", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	tab.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://DOCS.example.test/_session/login", nil))
	if w.Code != http.StatusOK || w.Body.String() != "site docs" {
		t.Fatalf("the sign-in paths of a site: %d %q", w.Code, w.Body.String())
	}
}

// D4: a site that is named and not served answers 503 on its host, never an allow; the others serve. Two sites that name one host,
// and one name twice, are refused, each.
func TestASiteThatIsNotServedIsA503OnItsHost(t *testing.T) {
	broken := &Site{Name: "broken", Host: "broken.example.test", Err: errors.New("a bad bundle")}
	dupA, dupB := served(t, "one", "twin.example.test"), served(t, "two", "TWIN.example.test:443")
	same1, same2 := served(t, "same", "s1.example.test"), served(t, "same", "s2.example.test")
	tab, err := New([]*Site{served(t, "docs", "docs.example.test"), broken, dupA, dupB, same1, same2,
		{Name: "nohost", Err: errors.New("no file")}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tab.Served() != 1 {
		t.Fatalf("%d served", tab.Served())
	}
	for _, host := range []string{"broken.example.test", "twin.example.test", "s1.example.test"} {
		d := tab.Check(context.Background(), req(host, "/assets/x"))
		if d.Outcome != core.Unavailable || d.Status != http.StatusServiceUnavailable || d.Reason != "site_unavailable" || d.Outcome == core.Allow {
			t.Errorf("%s: %+v", host, d)
		}
		w := httptest.NewRecorder()
		tab.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+host+"/_session/login", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s sign-in: %d", host, w.Code)
		}
	}
	if dupA.Served() || dupB.Served() || same1.Served() || same2.Served() {
		t.Fatal("a site with a host or a name another site has was served")
	}
	if !strings.Contains(dupA.Err.Error(), "twin.example.test") || !strings.Contains(same1.Err.Error(), `"same"`) {
		t.Fatalf("the reasons: %v, %v", dupA.Err, same1.Err)
	}
	if d := tab.Check(context.Background(), req("docs.example.test", "/assets/x")); d.Outcome != core.Allow {
		t.Fatalf("the good site: %+v", d)
	}
	// A site with no host at all has none to answer 503 on.
	if d := tab.Check(context.Background(), req("", "/assets/x")); d.Reason != "no_site" {
		t.Fatalf("an empty host: %+v", d)
	}
}

// The installation of one site without --site answers whatever host arrives, as it did before 0039.
func TestAnyHostAnswersEveryHostWithTheOneSite(t *testing.T) {
	one := served(t, "docs", "docs.example.test")
	tab, err := New([]*Site{one}, Options{AnyHost: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"docs.example.test", "service.internal:8080", ""} {
		if d := tab.Check(context.Background(), req(host, "/assets/x")); d.Outcome != core.Allow {
			t.Errorf("%q: %+v", host, d)
		}
	}
	if _, err := New([]*Site{one, served(t, "wiki", "wiki.example.test")}, Options{AnyHost: true}); err == nil {
		t.Fatal("a table of two sites that answers any host")
	}
}

// blocker is a checker that holds every check until it is released.
type blocker struct {
	in      chan struct{}
	release chan struct{}
}

func (b *blocker) Check(context.Context, core.Request) core.Decision {
	b.in <- struct{}{}
	<-b.release
	return core.Decision{Outcome: core.Allow}
}

// D9: a site over its cap of checks in flight answers 503 site_busy for its own requests only, and counts them; another site is
// not touched, and a check that ends frees its place.
func TestASiteOverItsCapIsRefusedAndTheOthersAreNot(t *testing.T) {
	busy, calm := served(t, "busy", "busy.example.test"), served(t, "calm", "calm.example.test")
	b := &blocker{in: make(chan struct{}, 4), release: make(chan struct{})}
	busy.checker, busy.MaxInflight = b, 2
	tab, err := New([]*Site{busy, calm}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tab.Check(context.Background(), req("busy.example.test", "/assets/x"))
		}()
	}
	<-b.in
	<-b.in
	d := tab.Check(context.Background(), req("busy.example.test", "/assets/x"))
	if d.Outcome != core.Unavailable || d.Reason != "site_busy" || d.Status != http.StatusServiceUnavailable {
		t.Fatalf("over the cap: %+v", d)
	}
	if d := tab.Check(context.Background(), req("calm.example.test", "/assets/x")); d.Outcome != core.Allow {
		t.Fatalf("a site that is not busy: %+v", d)
	}
	if busy.Refused() != 1 || calm.Refused() != 0 {
		t.Fatalf("refused %d and %d", busy.Refused(), calm.Refused())
	}
	close(b.release)
	wg.Wait()
	b.in = make(chan struct{}, 4)
	if d := tab.Check(context.Background(), req("busy.example.test", "/assets/x")); d.Outcome != core.Allow {
		t.Fatalf("after the checks ended: %+v", d)
	}
	var m strings.Builder
	if err := tab.WriteMetrics(&m); err != nil || !strings.Contains(m.String(), `session_site_inflight_refused_total{site="busy"} 1`) ||
		!strings.Contains(m.String(), `session_site_inflight_refused_total{site="calm"} 0`) {
		t.Fatalf("metrics: %v\n%s", err, m.String())
	}
}

// The metrics name each site's series with its own label, and each metric's type once.
func TestTheMetricsOfSeveralSitesHaveOneTypeLineEach(t *testing.T) {
	tab, err := New([]*Site{served(t, "docs", "docs.example.test"), served(t, "wiki", "wiki.example.test"),
		{Name: "bad", Host: "bad.example.test", Err: errors.New("x")}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	tab.Check(context.Background(), req("docs.example.test", "/assets/x"))
	var m strings.Builder
	if err := tab.WriteMetrics(&m); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, l := range strings.Split(m.String(), "\n") {
		if strings.HasPrefix(l, "# TYPE ") {
			seen[l]++
		}
	}
	for l, n := range seen {
		if n != 1 {
			t.Errorf("%q %d times", l, n)
		}
	}
	for _, want := range []string{`session_checks_total{site="docs",outcome="allow",reason=""} 1`, `session_site_up{site="bad"} 0`,
		`session_site_up{site="wiki"} 1`} {
		if !strings.Contains(m.String(), want) {
			t.Errorf("no %s", want)
		}
	}
	if strings.Contains(m.String(), `session_checks_total{site="bad"`) {
		t.Error("a site that is not served has check counters")
	}
}

func TestTheErrorPageIsTheHostsSites(t *testing.T) {
	a, b := served(t, "docs", "docs.example.test"), served(t, "wiki", "wiki.example.test")
	tab, err := New([]*Site{a, b, {Name: "bad", Host: "bad.example.test", Err: errors.New("x")}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if page, ok := tab.ErrorPage("docs.example.test"); !ok || len(page) != 0 && string(page) != string(a.Core.Rules().ErrorPage) {
		t.Fatalf("docs: %v", ok)
	}
	for _, host := range []string{"bad.example.test", "other.example.test"} {
		if _, ok := tab.ErrorPage(host); ok {
			t.Errorf("%s has a page", host)
		}
	}
}
