package core

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
)

// Metrics counts what the check answers. Allowed requests are counted here and never logged one by one or emitted as an
// event (decision 0008). The counters carry no subject, path or header value.
type Metrics struct {
	mu           sync.Mutex
	checks       map[string]*atomic.Int64 // by outcome and reason, "allow", "deny/login_required", "unavailable/store", ...
	auditDropped atomic.Int64
	// loginNoCookie and loginNoSession split the browser requests answered login_required by their cause (decision 0062):
	// no session cookie came, or one came and names no live session.
	loginNoCookie  atomic.Int64
	loginNoSession atomic.Int64
	touchFailed    atomic.Int64
	// cacheWriteFailed counts tokens that were exchanged but could not be cached: the check used them, the next one exchanges again.
	cacheWriteFailed atomic.Int64
	// revocationFailed counts refresh tokens a logout could not revoke at the issuer (decision 0031): the logout went on.
	revocationFailed atomic.Int64
	// logoutSkippedLate counts sessions a logout by subject left alone because their sign-in began after its cut and before
	// the token arrived, when it arrived more than LogoutSkew after its iat (decision 0053). It is either an issuer's clock that
	// runs behind or a person who signed in again before a late delivery; it does not tell the two apart, but the first does
	// not pass silently.
	logoutSkippedLate atomic.Int64
	// logoutUnfinished counts the logouts, the issuer's and the person's own, that session gave up before the sessions had ended.
	logoutUnfinished atomic.Int64
	// logoutIatAhead counts logout tokens whose iat was in the future, taken as issued at their arrival (decision 0053): an
	// issuer's clock that runs ahead.
	logoutIatAhead atomic.Int64
	// flow are the counters that only the telemetry of the process reads (telemetry.go).
	flow flow
}

// NewMetrics returns zeroed counters.
func NewMetrics() *Metrics { return &Metrics{checks: map[string]*atomic.Int64{}} }

func (m *Metrics) count(label string) {
	m.mu.Lock()
	n, ok := m.checks[label]
	if !ok {
		n = &atomic.Int64{}
		m.checks[label] = n
	}
	m.mu.Unlock()
	n.Add(1)
}

// Checks returns the count of one outcome label ("allow", "deny/csrf", ...).
func (m *Metrics) Checks(label string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n, ok := m.checks[label]; ok {
		return n.Load()
	}
	return 0
}

// CountRevocationFailed counts a refresh token that a logout could not revoke at the issuer.
func (m *Metrics) CountRevocationFailed() { m.revocationFailed.Add(1) }

// RevocationsFailed is the number of refresh tokens that logouts could not revoke.
func (m *Metrics) RevocationsFailed() int64 { return m.revocationFailed.Load() }

// LogoutsSkippedLate is the number of sessions logouts by subject left alone after a late cut (decision 0053).
func (m *Metrics) LogoutsSkippedLate() int64 { return m.logoutSkippedLate.Load() }

// CountLogoutUnfinished counts a logout that session gave up before the sessions had ended.
func (m *Metrics) CountLogoutUnfinished() { m.logoutUnfinished.Add(1) }

// LogoutsUnfinished is the number of logouts that session gave up before the sessions had ended (decisions 0072 and 0074).
func (m *Metrics) LogoutsUnfinished() int64 { return m.logoutUnfinished.Load() }

// CountLogoutIatAhead counts a logout token whose iat was in the future.
func (m *Metrics) CountLogoutIatAhead() { m.logoutIatAhead.Add(1) }

// LogoutsIatAhead is the number of logout tokens whose iat was in the future (decision 0053).
func (m *Metrics) LogoutsIatAhead() int64 { return m.logoutIatAhead.Load() }

// CountAuditDropped counts a security-audit event that did not go through Emit and was lost: a change of a signing key's ring.
func (m *Metrics) CountAuditDropped() { m.auditDropped.Add(1) }

// AuditDropped is the number of security-audit events the Auditor refused.
func (m *Metrics) AuditDropped() int64 { return m.auditDropped.Load() }

// SiteMetrics is the counters of one site, for WriteSites.
type SiteMetrics struct {
	Site    string
	Metrics *Metrics
}

// WritePrometheus writes the counters of one site in the Prometheus text format.
func (m *Metrics) WritePrometheus(w io.Writer, site string) error {
	return WriteSites(w, []SiteMetrics{{Site: site, Metrics: m}})
}

// WriteSites writes the counters of several sites in the Prometheus text format: each metric's type once, then one series for each
// site (decision 0039, D10). A series of a site is the series with one site, with the label site.
func WriteSites(w io.Writer, sites []SiteMetrics) error {
	type checks struct {
		site   string
		labels []string
		vals   []int64
	}
	all := make([]checks, len(sites))
	for i, s := range sites {
		m := s.Metrics
		m.mu.Lock()
		labels := make([]string, 0, len(m.checks))
		for l := range m.checks {
			labels = append(labels, l)
		}
		sort.Strings(labels)
		vals := make([]int64, len(labels))
		for j, l := range labels {
			vals[j] = m.checks[l].Load()
		}
		m.mu.Unlock()
		all[i] = checks{site: s.Site, labels: labels, vals: vals}
	}
	if _, err := fmt.Fprintf(w, "# TYPE session_checks_total counter\n"); err != nil {
		return err
	}
	for _, c := range all {
		for i, l := range c.labels {
			outcome, reason := l, ""
			for j := 0; j < len(l); j++ {
				if l[j] == '/' {
					outcome, reason = l[:j], l[j+1:]
					break
				}
			}
			if _, err := fmt.Fprintf(w, "session_checks_total{site=%q,outcome=%q,reason=%q} %d\n", c.site, outcome, reason, c.vals[i]); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintf(w, "# TYPE session_login_required_total counter\n"); err != nil {
		return err
	}
	for _, s := range sites {
		for _, v := range []struct {
			cause string
			n     int64
		}{{"no_cookie", s.Metrics.loginNoCookie.Load()}, {"no_session", s.Metrics.loginNoSession.Load()}} {
			if _, err := fmt.Fprintf(w, "session_login_required_total{site=%q,cause=%q} %d\n", s.Site, v.cause, v.n); err != nil {
				return err
			}
		}
	}
	for _, g := range []struct {
		name string
		get  func(*Metrics) int64
	}{
		{"session_audit_dropped_total", func(m *Metrics) int64 { return m.auditDropped.Load() }},
		{"session_idle_refresh_failed_total", func(m *Metrics) int64 { return m.touchFailed.Load() }},
		{"session_exchange_cache_write_failed_total", func(m *Metrics) int64 { return m.cacheWriteFailed.Load() }},
		{"session_logout_revocation_failed_total", func(m *Metrics) int64 { return m.revocationFailed.Load() }},
		{"session_logout_skipped_late_total", func(m *Metrics) int64 { return m.logoutSkippedLate.Load() }},
		{"session_logout_iat_ahead_total", func(m *Metrics) int64 { return m.logoutIatAhead.Load() }},
		{"session_logout_unfinished_total", func(m *Metrics) int64 { return m.logoutUnfinished.Load() }},
	} {
		if _, err := fmt.Fprintf(w, "# TYPE %s counter\n", g.name); err != nil {
			return err
		}
		for _, s := range sites {
			if _, err := fmt.Fprintf(w, "%s{site=%q} %d\n", g.name, s.Site, g.get(s.Metrics)); err != nil {
				return err
			}
		}
	}
	return nil
}
