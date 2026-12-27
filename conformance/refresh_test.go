package conformance_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/kctest"
)

// The refresh on every route (decision 0061), on a plain session route, against the test Keycloak with rotation of refresh tokens.
// Keycloak's access tokens live five minutes; the core's clock moves six at a time, as in the scenarios of the suite. The person
// loses access in the two ways the issuer refuses a refresh: their session at the issuer is ended, or they are disabled. Keycloak
// sends no back-channel logout here, so that the refresh alone can end the session. A change of groups is not a scenario: Keycloak
// does not refuse the refresh for it, and the claims stay those of the sign-in.

// TestRefreshEveryRoute runs the setting through each host, and the same loss of access without the setting through one.
func TestRefreshEveryRoute(t *testing.T) {
	kc := kctest.Need(t)
	browser := startBrowser(t, localBrowserArgs()...)
	for _, h := range hosts {
		t.Run(h.name, func(t *testing.T) {
			st, b := refreshStand(browser, t, kc, h, true)

			// While access holds, each renewal stores new tokens and the page stays. Requests at once are one renewal: with
			// rotation a second use of a refresh token would end the session.
			token := refreshToken(t, st, b)
			for range 3 {
				st.ahead.Add(int64(6 * time.Minute))
				statuses := run(t, b, chromedp.Evaluate[[]int](
					`Promise.all([1,2,3,4].map(i => fetch("/app/" + i).then(r => r.status)))`, chromedp.EvalAwaitPromise))
				for _, s := range statuses {
					if s != http.StatusOK {
						t.Fatalf("at a renewal: %v", statuses)
					}
				}
				next := refreshToken(t, st, b)
				if next == token {
					t.Fatal("the sign-in was not refreshed")
				}
				token = next
			}

			// The session at the issuer is ended. The page is served until the access token's life has passed, and no longer.
			st.kc.LogoutUser(t, st.realm, st.person.Username)
			if r := b.fetch(t, "GET", "/app/x", nil); r.Status != http.StatusOK {
				t.Fatalf("within the access token's life: %+v", r)
			}
			st.ahead.Add(int64(6 * time.Minute))
			if r := b.fetch(t, "GET", "/app/x", nil); r.Status != http.StatusUnauthorized || !strings.Contains(r.Body, `"login_required"`) {
				t.Fatalf("after the issuer's session ended: %+v", r)
			}
			if c := b.cookie(t, st.core.CookieName()); c != nil {
				t.Fatalf("the check did not clear the cookie: %+v", c)
			}

			// The person signs in again, and is disabled: a navigation ends at the issuer's form, not at the site.
			b.open(t, st.origin+"/app/again")
			b.signIn(t, st.issuer, st.person)
			disable(t, st)
			if r := b.fetch(t, "GET", "/app/x", nil); r.Status != http.StatusOK {
				t.Fatalf("within the access token's life: %+v", r)
			}
			st.ahead.Add(int64(6 * time.Minute))
			b.open(t, st.origin+"/app/disabled")
			if !b.atLoginForm(t, st.issuer) {
				t.Fatalf("a disabled person's navigation ended at %s", b.location(t))
			}
			if c := b.cookie(t, st.core.CookieName()); c != nil {
				t.Fatalf("the cookie of a disabled person was not cleared: %+v", c)
			}
			if !strings.Contains(st.audit.text(), `"`+audit.ActionRefresh+`"`) {
				t.Error("no audit record of the refused refresh")
			}
		})
	}

	t.Run("without the setting", func(t *testing.T) {
		st, b := refreshStand(browser, t, kc, hosts[0], false)
		token := refreshToken(t, st, b)
		disable(t, st)
		st.ahead.Add(int64(6 * time.Minute))
		if r := b.fetch(t, "GET", "/app/x", nil); r.Status != http.StatusOK {
			t.Fatalf("a session route: %+v", r)
		}
		if refreshToken(t, st, b) != token {
			t.Fatal("a session route refreshed the sign-in")
		}
		// The issuer does refuse this person: an exchange route, which refreshes without the setting too, ends the session.
		if r := b.fetch(t, "GET", "/api/billing/x", nil); r.Status != http.StatusUnauthorized {
			t.Fatalf("an exchange route: %+v", r)
		}
	})
}

// refreshStand is a stand behind the host, with or without the setting, and a tab signed in at it. Its realm takes each refresh
// token once, and sends no back-channel logout.
func refreshStand(browser context.Context, t *testing.T, kc *kctest.Keycloak, h host, every bool) (*stand, *tab) {
	t.Helper()
	st := newStand(t, kc, standConfig{refreshEveryRoute: every})
	h.start(t, st)
	st.withoutBackChannel(t)
	status, body, err := kc.Admin(context.Background(), http.MethodPut, "/realms/"+st.realm,
		map[string]any{"realm": st.realm, "revokeRefreshToken": true, "refreshTokenMaxReuse": 0})
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("update the realm: %d %v %s", status, err, body)
	}
	b := newTab(browser, t, st.origin)
	b.open(t, st.origin+"/app/page")
	b.signIn(t, st.issuer, st.person)
	return st, b
}

// refreshToken is the refresh token of the tab's session, as the store holds it.
func refreshToken(t *testing.T, st *stand, b *tab) string {
	t.Helper()
	c := b.cookie(t, st.core.CookieName())
	if c == nil {
		t.Fatal("no session cookie")
	}
	s, err := st.core.Load(context.Background(), c.Value)
	if err != nil || s.RefreshToken == "" {
		t.Fatalf("the session: %v", err)
	}
	return s.RefreshToken
}

// disable disables the stand's person at the issuer.
func disable(t *testing.T, st *stand) {
	t.Helper()
	id := st.kc.UserID(t, st.realm, st.person.Username)
	status, body, err := st.kc.Admin(context.Background(), http.MethodPut, "/realms/"+st.realm+"/users/"+id, map[string]any{"enabled": false})
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("disable the person: %d %v %s", status, err, body)
	}
}
