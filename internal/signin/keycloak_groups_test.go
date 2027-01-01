package signin_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/kctest"
)

type needsGroup string

func (g needsGroup) Decide(_ context.Context, in core.PolicyInput) (core.PolicyResult, error) {
	return core.PolicyResult{Allow: slices.Contains(in.Claims.Groups, string(g)), Digest: "test"}, nil
}

func groupStand(t *testing.T) *stand {
	t.Helper()
	return newStand(t, func(c *standConfig) { c.everyRoute, c.policy = true, needsGroup("admins") })
}

// userPath is the admin API's path of the stand's person.
func (st *stand) userPath(t *testing.T) string {
	t.Helper()
	return "/realms/" + st.realm + "/users/" + st.kc.UserID(t, st.realm, st.person.Username)
}

// leaveGroup takes the person out of their one group.
func (st *stand) leaveGroup(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	user := st.userPath(t)
	status, body, err := st.kc.Admin(ctx, http.MethodGet, user+"/groups", nil)
	var groups []struct {
		ID string `json:"id"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(body, &groups) != nil || len(groups) != 1 {
		t.Fatalf("the person's groups: status %d %v %s", status, err, body)
	}
	if status, body, err = st.kc.Admin(ctx, http.MethodDelete, user+"/groups/"+groups[0].ID, nil); err != nil || status != http.StatusNoContent {
		t.Fatalf("leave the group: status %d %v %s", status, err, body)
	}
}

// A person who is taken out of their last group at Keycloak loses the route at the next refresh (decision 0082).
func TestARemovedGroupAgainstKeycloak(t *testing.T) {
	st := groupStand(t)
	b := st.browser(t)
	st.signIn(t, b, "/")
	id := st.sessionCookie(b)
	ctx := context.Background()
	if d := st.check(t, id, "/app"); d.Outcome != core.Allow {
		t.Fatalf("before the removal: %+v %s", d, d.Body)
	}
	st.leaveGroup(t)
	if d := st.check(t, id, "/app"); d.Outcome != core.Allow {
		t.Fatalf("before the refresh: %+v %s", d, d.Body)
	}

	// As in TestExchangeAndRefreshAgainstKeycloak: the sign-in token ends within the skew, and the ID token's iat holds.
	st.ahead.Store(int64(4*time.Minute + 40*time.Second))
	if d := st.check(t, id, "/app"); d.Status != http.StatusForbidden {
		t.Fatalf("after the refresh: %+v %s %v", d, d.Body, st.audit.kinds())
	}
	s, err := st.core.Load(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Claims.Groups) != 0 {
		t.Fatalf("stored groups %v", s.Claims.Groups)
	}
	// How Keycloak says it: an empty list, or no claim at all. session takes both as no groups.
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(s.IDToken, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	raw, ok := claims["groups"]
	t.Logf("groups claim of the refreshed ID token: present %v, value %s", ok, raw)
}

// A second sign-in at Keycloak in the same SSO session, for another client and with prompt=login, moves the auth_time of
// the first client's later ID tokens. The removal from a group counts all the same (decision 0082).
func TestARemovedGroupAfterASecondLoginAgainstKeycloak(t *testing.T) {
	st := groupStand(t)
	b := st.browser(t)
	st.signIn(t, b, "/")
	id := st.sessionCookie(b)
	ctx := context.Background()
	before, err := st.core.Load(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	back := st.site.URL + "/another-app"
	status, body, err := st.kc.Admin(ctx, http.MethodPost, "/realms/"+st.realm+"/clients", map[string]any{
		"clientId": "another-app", "protocol": "openid-connect", "enabled": true, "publicClient": true,
		"standardFlowEnabled": true, "redirectUris": []string{back}})
	if err != nil || status != http.StatusCreated {
		t.Fatalf("make the other client: status %d %v %s", status, err, body)
	}
	time.Sleep(1100 * time.Millisecond) // auth_time is in whole seconds
	res, err := b.Get(st.issuer + "/protocol/openid-connect/auth?" + url.Values{"client_id": {"another-app"},
		"redirect_uri": {back}, "response_type": {"code"}, "scope": {"openid"}, "prompt": {"login"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res, err = kctest.SignIn(b, res, st.person)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.Request.URL.Path != "/another-app" || res.Request.URL.Query().Get("code") == "" {
		t.Fatalf("the second sign-in ended at %s (status %d)", res.Request.URL, res.StatusCode)
	}
	// One SSO session: the second sign-in did not make another.
	status, body, err = st.kc.Admin(ctx, http.MethodGet, st.userPath(t)+"/sessions", nil)
	var sessions []struct {
		ID string `json:"id"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(body, &sessions) != nil || len(sessions) != 1 {
		t.Fatalf("the person's sessions: status %d %v %s", status, err, body)
	}

	st.leaveGroup(t)
	st.ahead.Store(int64(4*time.Minute + 40*time.Second))
	if d := st.check(t, id, "/app"); d.Status != http.StatusForbidden {
		t.Fatalf("after the refresh: %+v %s %v", d, d.Body, st.audit.kinds())
	}
	s, err := st.core.Load(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// Keycloak's refreshed ID token passes every other check: its groups are taken, which only a token that differs in
	// auth_time alone gets while it is not stored.
	if len(s.Claims.Groups) != 0 || s.IDToken != before.IDToken || s.Claims.AuthTime != before.Claims.AuthTime ||
		!slices.Contains(st.audit.kinds(), "refresh-failed:id_token") {
		t.Fatalf("claims %+v, the token stored again %v, events %v", s.Claims, s.IDToken != before.IDToken, st.audit.kinds())
	}
}
