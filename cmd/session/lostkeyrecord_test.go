package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/truvity/session/internal/signin"
)

// A change of a signing key whose audit record the transport does not take is counted in session_audit_dropped_total, as every other
// lost event is, and logged with the key that it was about.
func TestALostRecordOfAKeyChangeIsCountedAndLogged(t *testing.T) {
	closed, err := os.Create(filepath.Join(t.TempDir(), "closed"))
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	// The records of --audit-stdout go to a file that takes no write.
	stdout := os.Stdout
	os.Stdout = closed
	defer func() { os.Stdout = stdout }()

	logs := captureLog(t)
	a := startOneSite(t)
	s := a.sites[0]
	jwk, err := s.ident.JWK(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	before := s.core.Metrics().AuditDropped()
	var out bytes.Buffer
	if err := ringRevoke(t.Context(), s.ident.Tokens, signin.PurposeIdentityHeader, jwk.KeyID, &out); err != nil {
		t.Fatal(err)
	}
	// The record is sent in the background; the closers of the app wait for it.
	a.close()
	if got := s.core.Metrics().AuditDropped() - before; got != 1 {
		t.Errorf("%d lost records counted, want 1", got)
	}
	var page strings.Builder
	if err := a.table.WriteMetrics(&page); err != nil || !strings.Contains(page.String(), `session_audit_dropped_total{site="docs"} `) ||
		strings.Contains(page.String(), `session_audit_dropped_total{site="docs"} 0`) {
		t.Errorf("the page does not count the lost record: %v\n%s", err, page.String())
	}
	found := false
	for _, r := range logs.records("the audit record of a signing key's change is lost") {
		found = found || r.level == slog.LevelError && r.attrs["site"] == "docs" && r.attrs["purpose"] == signin.PurposeIdentityHeader &&
			r.attrs["kid"] == jwk.KeyID && r.attrs["change"] == "revoked" && r.attrs["code"] != ""
	}
	if !found {
		t.Error("no ERROR line names the lost change")
	}
}
