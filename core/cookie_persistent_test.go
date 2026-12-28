package core_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// Decision 0062: without the setting the session cookie has no Max-Age, with it Max-Age is the maximum lifetime.
func TestAPersistentCookieIsOffByDefault(t *testing.T) {
	e := newEnv(t, "storetest")
	if got := e.core.SessionCookie(core.NewID()); strings.Contains(got, "Max-Age") || strings.Contains(got, "Expires") {
		t.Fatalf("the default cookie has an end date: %s", got)
	}
}

// Decision 0062: a request with no cookie and a cookie with no session are counted apart.
func TestLoginRequiredIsCountedByCause(t *testing.T) {
	e := newEnv(t, "storetest")
	ctx := context.Background()
	e.core.Check(ctx, nav("/app/x"))
	e.core.Check(ctx, nav("/app/x", "Cookie", e.core.CookieName()+"="+core.NewID()))
	e.core.Check(ctx, nav("/app/x", "Cookie", e.core.CookieName()+"="+core.NewID()))
	var b strings.Builder
	if err := e.core.Metrics().WritePrometheus(&b, "docs"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`session_login_required_total{site="docs",cause="no_cookie"} 1`,
		`session_login_required_total{site="docs",cause="no_session"} 2`,
	} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("no %q in:\n%s", want, b.String())
		}
	}
}

// Decision 0062: with the setting, Max-Age is the site's maximum lifetime, and the cleared cookie still expires at once.
func TestAPersistentCookieLivesAsLongAsTheSessionCan(t *testing.T) {
	e := newEnv(t, "storetest", func(o *core.Options) { o.Rules.PersistentCookie, o.Rules.Max = true, 8*time.Hour })
	if got := e.core.SessionCookie(core.NewID()); !strings.Contains(got, "; Max-Age=28800;") {
		t.Fatalf("cookie %s", got)
	}
	if got := e.core.ClearSessionCookie(); !strings.Contains(got, "Max-Age=0") {
		t.Fatalf("cleared cookie %s", got)
	}
}
