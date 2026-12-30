package main

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
)

// A server starts while NATS is away. /metrics says so before any record is lost, and a record that is then lost is counted once and
// has one line. A transport without a connection of its own is never away.
func TestAnAuditConnectionThatIsNotUpShowsBeforeARecordIsLost(t *testing.T) {
	pageOf := func(a *app) string {
		w := httptest.NewRecorder()
		a.metricsPage(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return w.Body.String()
	}
	if page := pageOf(startOneSite(t)); !strings.Contains(page, "\nsession_audit_disconnected 0\n") {
		t.Error("with --audit-stdout the page does not say that nothing is away")
	}

	logs := captureLog(t)
	a, err := installationWith(t, map[string]string{"site-docs": siteFile("docs", "docs.example.test", discovery(t), "")}, func(f *serveFlags) {
		f.audit = auditFlags{nats: audit.NATSOptions{URL: "nats://" + addr(freePort(t)), Stream: "audit", Subject: "audit.session"}}
	}, "--site", "docs", "--installation", "vendor")
	if err != nil {
		t.Fatal(err)
	}
	if page := pageOf(a); !strings.Contains(page, "\nsession_audit_disconnected 1\n") {
		t.Error("the page does not say that the connection is away")
	}
	c := a.sites[0].core
	before := c.Metrics().AuditDropped()
	c.Emit(t.Context(), core.Event{Kind: core.EventDenied, Route: "app", Reason: "csrf"})
	if got := c.Metrics().AuditDropped() - before; got != 1 {
		t.Errorf("%d lost records counted, want 1", got)
	}
	lines := logs.records("an audit record is lost")
	if len(lines) != 1 || lines[0].level != slog.LevelError || lines[0].attrs["site"] != "docs" || lines[0].attrs["event"] != "denied" ||
		lines[0].attrs["code"] != "deadline_exceeded" {
		t.Errorf("the lines of the lost record: %v", lines)
	}
}
