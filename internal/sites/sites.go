// Package sites is the dispatcher of an installation (decision 0039): the sites it serves as tenants, and how a request finds its
// site. The host the proxy routed on, matched exactly against the host of each site file, names the site; no header and no path
// does (D2). A host no site has is a 404 no_site; a site that is named but not served is a 503 site_unavailable (D4), never an
// allow. The Table is the check core for the Envoy and nginx adapters and the handler of the sign-in listener, and it holds each
// site's cap of checks in flight (D9).
//
// An installation of one site started without --site is the installation of today: its one site answers whatever host arrives
// (Options.AnyHost), so a deployment that does not change its flags does not change its answers. With --site the match is exact.
package sites

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync/atomic"

	"github.com/truvity/session/core"
)

// Site is one site of the installation as the table serves it: loaded, or named and not served.
type Site struct {
	// Name is the site's name, from --site or its site file.
	Name string
	// Host is the host of the site file; empty when the file could not be read at all, which leaves the site no host to answer 503
	// on: its host is then a 404 no_site.
	Host string
	// Core and Handler are the site's check core and the handler of its sign-in paths. Nil when the site is not served.
	Core    *core.Core
	Handler http.Handler
	// Err is why the site is not served. It is logged at the start and never sent to a client.
	Err error
	// MaxInflight is the cap of checks in flight of the site (D9); zero is no cap.
	MaxInflight int

	// checker, when set, answers the checks in place of Core: a test's.
	checker interface {
		Check(context.Context, core.Request) core.Decision
	}
	inflight atomic.Int64
	refused  atomic.Int64
	// answered counts what the site answered while it was not served.
	answered atomic.Int64
	// wraps and ringEntries count the items that a block of the site skipped (decision 0068).
	wraps, ringEntries atomic.Int64
	// rings are the numbers of the site's signing rings (rings.go).
	rings []*ringNumbers
}

// ItemSkipped counts an item that a block of the site skipped: kind is "wrap" or "ring-entry". Nil counts nothing.
func (s *Site) ItemSkipped(kind string) {
	switch {
	case s == nil:
	case kind == "wrap":
		s.wraps.Add(1)
	default:
		s.ringEntries.Add(1)
	}
}

// Served says whether the site answers requests.
func (s *Site) Served() bool { return s.Core != nil && s.Err == nil }

// Refused is the number of checks the site's cap refused.
func (s *Site) Refused() int64 { return s.refused.Load() }

// Table is the sites of one installation, by host.
type Table struct {
	sites  []*Site
	byHost map[string]*Site
	any    *Site
	noSite atomic.Int64
	// moveUnfinished is Options.MoveUnfinished.
	moveUnfinished bool
	// auditAway is Options.AuditAway.
	auditAway func() bool
}

// Options configure New.
type Options struct {
	// AnyHost makes the table answer every host with its one site, as an installation of one site did before 0039. It needs
	// exactly one site.
	AnyHost bool
	// MoveUnfinished says that the installation runs in a stage of the move (decision 0068): the gauge session_move_unfinished.
	MoveUnfinished bool
	// AuditAway says whether the audit transport keeps a connection that is not up now: the gauge session_audit_disconnected. Nil is
	// a transport without a connection of its own.
	AuditAway func() bool
}

// Host normalises a host for the match (D2): lower case, and a port 443 dropped.
func Host(h string) string { return core.NormalHost(h) }

// New makes the table. A name used twice, and a host used by two sites, are refused for every site that has it: both sites stay
// named, none is served, and the host answers 503, so that no request reaches the wrong one (D4).
func New(list []*Site, o Options) (*Table, error) {
	if o.AnyHost && len(list) != 1 {
		return nil, fmt.Errorf("sites: a table that answers any host has one site, not %d", len(list))
	}
	t := &Table{sites: list, byHost: map[string]*Site{}, moveUnfinished: o.MoveUnfinished, auditAway: o.AuditAway}
	names := map[string][]*Site{}
	hosts := map[string][]*Site{}
	for _, s := range list {
		names[s.Name] = append(names[s.Name], s)
		if h := Host(s.Host); h != "" {
			hosts[h] = append(hosts[h], s)
		}
	}
	for n, ss := range names {
		if len(ss) > 1 {
			for _, s := range ss {
				s.refuse(fmt.Errorf("the site name %q is used by %d sites", n, len(ss)))
			}
		}
	}
	for h, ss := range hosts {
		if len(ss) > 1 {
			for _, s := range ss {
				s.refuse(fmt.Errorf("the host %q is used by %d sites", h, len(ss)))
			}
		}
		t.byHost[h] = ss[0]
	}
	if o.AnyHost {
		t.any = list[0]
	}
	return t, nil
}

func (s *Site) refuse(err error) {
	if s.Err == nil {
		s.Err = err
	}
}

// Sites are the sites of the installation in the order they were given.
func (t *Table) Sites() []*Site { return t.sites }

// Served is the number of sites that answer requests.
func (t *Table) Served() int {
	n := 0
	for _, s := range t.sites {
		if s.Served() {
			n++
		}
	}
	return n
}

// Site finds the site of a host. ok is false when no site has the host.
func (t *Table) Site(host string) (s *Site, ok bool) {
	if t.any != nil {
		return t.any, true
	}
	s, ok = t.byHost[Host(host)]
	return s, ok
}

// Check is the check core of the installation, for the adapters: it hands the request to the site of its host.
func (t *Table) Check(ctx context.Context, r core.Request) core.Decision {
	s, ok := t.Site(r.Host)
	switch {
	case !ok:
		t.noSite.Add(1)
		return core.NoSite()
	case !s.Served():
		s.answered.Add(1)
		return core.SiteUnavailable("site_unavailable")
	}
	if s.MaxInflight > 0 {
		if s.inflight.Add(1) > int64(s.MaxInflight) {
			s.inflight.Add(-1)
			s.refused.Add(1)
			return core.SiteUnavailable("site_busy")
		}
		defer s.inflight.Add(-1)
	}
	if s.checker != nil {
		return s.checker.Check(ctx, r)
	}
	return s.Core.Check(ctx, r)
}

// ServeHTTP serves the sign-in listener: the paths under /_session/ and the metadata of the host's site. A host no site has is a
// 404, a site not served a 503.
func (t *Table) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s, ok := t.Site(r.Host)
	switch {
	case !ok:
		t.noSite.Add(1)
		refuse(w, r, http.StatusNotFound, "no_site", "not found")
	case !s.Served():
		s.answered.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		refuse(w, r, http.StatusServiceUnavailable, "unavailable", "service unavailable")
	case s.Handler == nil:
		http.NotFound(w, r)
	default:
		s.Handler.ServeHTTP(w, r)
	}
}

// refuse answers a sign-in path of a host with no served site: a problem on the paths a site's own pages call (decision
// 0063), text on the others.
func refuse(w http.ResponseWriter, r *http.Request, status int, word, text string) {
	switch r.URL.Path {
	case core.PathWhoami, core.PathLogout, core.PathJWKS:
	default:
		http.Error(w, text, status)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", core.ProblemType)
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", core.RetryAfter)
	}
	w.WriteHeader(status)
	_, _ = w.Write(core.Problem(status, map[string]string{"error": word}))
}

// ErrorPage is the error page of the site of a host, for nginx's request of it. ok is false for a host no site serves.
func (t *Table) ErrorPage(host string) (page []byte, ok bool) {
	s, ok := t.Site(host)
	if !ok || !s.Served() {
		return nil, false
	}
	return s.Core.Rules().ErrorPage, true
}

// Samples gives every series of WriteMetrics, and those of decision 0071, to yield: what the telemetry of the process collects.
func (t *Table) Samples(yield func(core.Sample)) {
	number := func(yes bool) int64 {
		if yes {
			return 1
		}
		return 0
	}
	for _, s := range t.sites {
		site := core.Label{Name: "site", Value: s.Name}
		if s.Served() {
			s.Core.Metrics().Samples(s.Name, yield)
		}
		s.ringSamples(yield)
		yield(core.Sample{Name: "session_site_up", Labels: []core.Label{site}, Value: number(s.Served())})
		yield(core.Sample{Name: "session_items_skipped_total", Labels: []core.Label{site, {Name: "kind", Value: "wrap"}}, Value: s.wraps.Load()})
		yield(core.Sample{Name: "session_items_skipped_total", Labels: []core.Label{site, {Name: "kind", Value: "ring-entry"}}, Value: s.ringEntries.Load()})
		yield(core.Sample{Name: "session_site_inflight_refused_total", Labels: []core.Label{site}, Value: s.refused.Load()})
		yield(core.Sample{Name: "session_site_unavailable_total", Labels: []core.Label{site}, Value: s.answered.Load()})
	}
	yield(core.Sample{Name: "session_move_unfinished", Value: number(t.moveUnfinished)})
	yield(core.Sample{Name: "session_audit_disconnected", Value: number(t.auditAway != nil && t.auditAway())})
	yield(core.Sample{Name: "session_no_site_total", Value: t.noSite.Load()})
}

// WriteMetrics writes the counters of every served site, and, for every site, whether it is served (session_site_up) and what its
// cap refused (decision 0039, D4, D9 and D10).
func (t *Table) WriteMetrics(w io.Writer) error {
	var served []core.SiteMetrics
	for _, s := range t.sites {
		if s.Served() {
			served = append(served, core.SiteMetrics{Site: s.Name, Metrics: s.Core.Metrics()})
		}
	}
	if err := core.WriteSites(w, served); err != nil {
		return err
	}
	byName := append([]*Site(nil), t.sites...)
	sort.SliceStable(byName, func(i, j int) bool { return byName[i].Name < byName[j].Name })
	if _, err := fmt.Fprint(w, "# TYPE session_site_up gauge\n"); err != nil {
		return err
	}
	for _, s := range byName {
		up := 0
		if s.Served() {
			up = 1
		}
		if _, err := fmt.Fprintf(w, "session_site_up{site=%q} %d\n", s.Name, up); err != nil {
			return err
		}
	}
	unfinished := 0
	if t.moveUnfinished {
		unfinished = 1
	}
	if _, err := fmt.Fprintf(w, "# TYPE session_move_unfinished gauge\nsession_move_unfinished %d\n", unfinished); err != nil {
		return err
	}
	if _, err := fmt.Fprint(w, "# TYPE session_items_skipped_total counter\n"); err != nil {
		return err
	}
	for _, s := range byName {
		if _, err := fmt.Fprintf(w, "session_items_skipped_total{site=%q,kind=\"wrap\"} %d\nsession_items_skipped_total{site=%q,kind=\"ring-entry\"} %d\n",
			s.Name, s.wraps.Load(), s.Name, s.ringEntries.Load()); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprint(w, "# TYPE session_site_inflight_refused_total counter\n"); err != nil {
		return err
	}
	for _, s := range byName {
		if _, err := fmt.Fprintf(w, "session_site_inflight_refused_total{site=%q} %d\n", s.Name, s.refused.Load()); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprint(w, "# TYPE session_site_unavailable_total counter\n"); err != nil {
		return err
	}
	for _, s := range byName {
		if _, err := fmt.Fprintf(w, "session_site_unavailable_total{site=%q} %d\n", s.Name, s.answered.Load()); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "# TYPE session_no_site_total counter\nsession_no_site_total %d\n", t.noSite.Load())
	return err
}
