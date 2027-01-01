package core_test

import (
	"context"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// The groups of a session follow the ID token of a refresh (decision 0082).

// groupPolicy admits a person who is in the group, and everybody when it names none.
type groupPolicy struct{ group string }

func (p groupPolicy) Decide(_ context.Context, in core.PolicyInput) (core.PolicyResult, error) {
	return core.PolicyResult{Allow: p.group == "" || slices.Contains(in.Claims.Groups, p.group), Digest: "d"}, nil
}

// groupSetup is a session of alice's in the groups old, whose sign-in token is due after dueIn, and an issuer whose refresh
// answers with an ID token that change makes of a good one (nil: none).
type groupSetup struct {
	e   *env
	iss *fakeIssuer
	id  string
}

type groupCase struct {
	need       string // the group the policy asks for
	every      bool   // session.refresh_every_route
	old        []string
	change     func(map[string]any)
	unverified bool
	dueIn      time.Duration // how long until the sign-in token is due
}

func newGroupSetup(t *testing.T, gc groupCase, opts ...option) groupSetup {
	t.Helper()
	iss := &fakeIssuer{expiresIn: 5 * time.Minute, verified: !gc.unverified}
	all := append([]option{withExchange(iss, &fakeSigner{}), func(o *core.Options) {
		o.Rules.StoreTimeout, o.Rules.ExchangeTimeout = storeLimit, time.Minute
		o.Rules.RefreshEveryRoute = gc.every
		o.Policy = groupPolicy{gc.need}
	}}, opts...)
	e := newEnv(t, "storetest", all...)
	claims := map[string]any{"iss": "https://issuer.example.test", "sub": "alice", "aud": "session-docs",
		"iat": e.clock.Now().Unix(), "auth_time": refreshAuthTime, "groups": gc.old}
	first := compactJWT(t, claims)
	if gc.change != nil {
		claims["iat"] = e.clock.Now().Add(gc.dueIn).Unix()
		gc.change(claims)
		iss.idToken = compactJWT(t, claims)
	}
	// Due once the access token ends within the skew of 30 seconds.
	var skewed time.Duration
	if gc.dueIn > 0 {
		skewed = gc.dueIn + 30*time.Second
	}
	id, err := e.core.Create(context.Background(), &core.Record{Subject: "alice", Issuer: "https://issuer.example.test",
		Claims:  core.Claims{Name: "Alice", Email: "alice@example.test", Groups: gc.old, ACR: "1", AuthTime: refreshAuthTime},
		IDToken: first, AccessToken: "access-token", RefreshToken: "refresh-1", AccessExpiry: e.clock.Now().Add(skewed).Unix()}, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	return groupSetup{e: e, iss: iss, id: id}
}

func (g groupSetup) check(path string) core.Decision {
	return g.e.core.Check(context.Background(), req("GET", path, "Cookie", g.e.cookie(g.id)))
}

func (g groupSetup) session(t *testing.T) *core.Session {
	t.Helper()
	s, err := g.e.core.Load(context.Background(), g.id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// groups are those the store holds, which whoami answers with.
func (g groupSetup) groups(t *testing.T) []string {
	t.Helper()
	return g.session(t).Claims.Groups
}

func headerGroups(t *testing.T, d core.Decision) []string {
	t.Helper()
	var out []string
	list, ok := identity(t, d)["groups"].([]any)
	if !ok {
		t.Fatalf("groups is not a list: %v", d.Set[core.IdentityHeader])
	}
	for _, g := range list {
		out = append(out, g.(string))
	}
	return out
}

func forbidden(t *testing.T, d core.Decision) {
	t.Helper()
	if d.Outcome != core.Deny || d.Status != http.StatusForbidden || d.Reason != "forbidden" {
		t.Fatalf("outcome %v status %d reason %q, want a 403", d.Outcome, d.Status, d.Reason)
	}
	if d.Set["authorization"] != "" || d.Set[core.IdentityHeader] != "" {
		t.Fatalf("a refusal that carries an identity: %v", d.Set)
	}
}

func denials(e *env) int {
	n := 0
	for _, ev := range e.audit.Events() {
		if ev.Kind == core.EventDenied && ev.Reason == "forbidden" {
			n++
		}
	}
	return n
}

func setGroups(v any) func(map[string]any) { return func(c map[string]any) { c["groups"] = v } }

// A group that the ID token of a refresh no longer names closes the route at the request that refreshes, and is gone from the
// session, which is what whoami answers with. The refusal is an audit record as any refusal of the policy is.
func TestARemovedGroupCountsAtTheRefresh(t *testing.T) {
	for _, path := range []string{"/app", "/hr/x"} {
		t.Run(path, func(t *testing.T) {
			g := newGroupSetup(t, groupCase{need: "staff", every: true, old: []string{"staff", "other"}, change: setGroups([]string{"other"})})
			forbidden(t, g.check(path))
			if got := g.groups(t); !slices.Equal(got, []string{"other"}) {
				t.Fatalf("stored groups %v", got)
			}
			if n := denials(g.e); n != 1 {
				t.Fatalf("%d refusals in the audit, want 1", n)
			}
		})
	}
}

func TestTheIdentityHeaderHasTheGroupsOfTheRefresh(t *testing.T) {
	for name, want := range map[string][]string{"removed": {"other"}, "added": {"staff", "other", "admins"}} {
		t.Run(name, func(t *testing.T) {
			g := newGroupSetup(t, groupCase{every: true, old: []string{"staff", "other"}, change: setGroups(want)})
			if got := headerGroups(t, g.check("/hr/x")); !slices.Equal(got, want) {
				t.Fatalf("header groups %v, want %v", got, want)
			}
		})
	}
}

// A signed header is reused for half its life, but not across a change of the groups.
func TestACachedIdentityHeaderDoesNotOutliveTheGroups(t *testing.T) {
	g := newGroupSetup(t, groupCase{every: true, old: []string{"staff"}, change: setGroups([]string{"other"}), dueIn: 10 * time.Second})
	if got := headerGroups(t, g.check("/hr/x")); !slices.Equal(got, []string{"staff"}) {
		t.Fatalf("before the refresh: %v", got)
	}
	g.e.clock.Add(10 * time.Second)
	// Another route refreshes; the identity route is asked next, within half the life of its header.
	if d := g.check("/app"); d.Outcome != core.Allow || g.iss.refreshes.Load() != 1 {
		t.Fatalf("outcome %v after %d refreshes", d.Outcome, g.iss.refreshes.Load())
	}
	if got := headerGroups(t, g.check("/hr/x")); !slices.Equal(got, []string{"other"}) {
		t.Fatalf("after the refresh: %v", got)
	}
}

func TestAnAddedGroupOpensTheRouteAtTheRefresh(t *testing.T) {
	g := newGroupSetup(t, groupCase{need: "admins", every: true, old: []string{"staff"}, change: setGroups([]string{"staff", "admins"})})
	if d := g.check("/app"); d.Outcome != core.Allow {
		t.Fatalf("outcome %v reason %q", d.Outcome, d.Reason)
	}
}

// An ID token that is taken and names no groups, or no list of strings, means no groups.
func TestNoGroupsInATakenIDTokenMeansNoGroups(t *testing.T) {
	cases := map[string]func(map[string]any){
		"an empty list":        setGroups([]string{}),
		"no claim":             func(c map[string]any) { delete(c, "groups") },
		"null":                 setGroups(nil),
		"a string":             setGroups("staff"),
		"a list with a number": setGroups([]any{"staff", 1}),
		"an object":            setGroups(map[string]any{"staff": true}),
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			g := newGroupSetup(t, groupCase{need: "staff", every: true, old: []string{"staff"}, change: change})
			forbidden(t, g.check("/app"))
			if got := g.groups(t); len(got) != 0 {
				t.Fatalf("stored groups %v", got)
			}
		})
	}
}

// Without an ID token that is taken, the groups stay.
func TestTheGroupsStayWithoutATakenIDToken(t *testing.T) {
	cases := map[string]groupCase{
		"no ID token":  {},
		"not verified": {change: setGroups([]string{"other"}), unverified: true},
		"another aud": {change: func(c map[string]any) {
			c["aud"], c["groups"] = "another-client", []string{"other"}
		}},
	}
	for name, gc := range cases {
		t.Run(name, func(t *testing.T) {
			gc.need, gc.every, gc.old = "staff", true, []string{"staff"}
			g := newGroupSetup(t, gc)
			if d := g.check("/app"); d.Outcome != core.Allow || g.iss.refreshes.Load() != 1 {
				t.Fatalf("outcome %v reason %q after %d refreshes", d.Outcome, d.Reason, g.iss.refreshes.Load())
			}
			if got := g.groups(t); !slices.Equal(got, []string{"staff"}) {
				t.Fatalf("stored groups %v", got)
			}
		})
	}
}

// A write that is tried again on a fresh copy of the session carries the new groups.
func TestTheNewGroupsSurviveAWriteThatIsTriedAgain(t *testing.T) {
	flaky := &flakyItems{}
	g := newGroupSetup(t, groupCase{need: "staff", every: true, old: []string{"staff"}, change: setGroups([]string{"other"})},
		func(o *core.Options) { flaky.ItemServiceClient, o.Items = o.Items, flaky })
	flaky.armed.Store(true)
	forbidden(t, g.check("/app"))
	if got := g.groups(t); flaky.armed.Load() || !slices.Equal(got, []string{"other"}) {
		t.Fatalf("stored groups %v, the write failed: %v", got, !flaky.armed.Load())
	}
}

// The checks that wait for another check's refresh decide by what it stored, also on exchange routes.
func TestWaitingChecksSeeTheNewGroups(t *testing.T) {
	for name, every := range map[string]bool{"every route": true, "two audiences": false} {
		t.Run(name, func(t *testing.T) {
			g := newGroupSetup(t, groupCase{need: "staff", every: every, old: []string{"staff"}, change: setGroups([]string{"other"})},
				func(o *core.Options) {
					o.Rules.Routes = []core.Route{
						{Name: "a", Prefix: "/a/", Mode: core.ModeExchange, Audience: "a"},
						{Name: "b", Prefix: "/b/", Mode: core.ModeExchange, Audience: "b"},
						{Prefix: "/", Mode: core.ModeSession},
					}
				})
			g.iss.slowRef = 200 * time.Millisecond
			paths := []string{"/a/x", "/b/x"}
			if every {
				paths = append(paths, "/", "/z")
			}
			var wg sync.WaitGroup
			for _, p := range paths {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if d := g.check(p); d.Outcome != core.Deny || d.Status != http.StatusForbidden {
						t.Errorf("%s: outcome %v status %d", p, d.Outcome, d.Status)
					}
				}()
			}
			wg.Wait()
			if n := g.iss.refreshes.Load(); n != 1 {
				t.Fatalf("%d refreshes, want 1", n)
			}
		})
	}
}

// On an exchange route without refresh_every_route the policy decides before the refresh, and decides again after a refresh
// that changed the groups: the request that refreshes does not pass with the old ones.
func TestAnExchangeRouteDecidesAgainAfterTheGroupsChanged(t *testing.T) {
	g := newGroupSetup(t, groupCase{need: "staff", old: []string{"staff"}, change: setGroups([]string{"other"})})
	forbidden(t, g.check("/api/billing/x"))
	forbidden(t, g.check("/api/billing/x"))
	if g.iss.refreshes.Load() != 1 || denials(g.e) != 2 {
		t.Fatalf("%d refreshes, %d refusals in the audit", g.iss.refreshes.Load(), denials(g.e))
	}
}

// A person who signs in again at the issuer gets another auth_time into every later refreshed ID token. Its groups count all
// the same; the token is not kept, the other claims stay those of the sign-in, and the audit says id_token.
func TestAnotherAuthTimeStillTakesTheGroups(t *testing.T) {
	cases := map[string]struct {
		change func(map[string]any)
		want   []string
	}{
		"fewer":    {setGroups([]string{"staff"}), []string{"staff"}},
		"more":     {setGroups([]string{"staff", "other", "admins"}), []string{"staff", "other", "admins"}},
		"no claim": {func(c map[string]any) { delete(c, "groups") }, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			g := newGroupSetup(t, groupCase{every: true, old: []string{"staff", "other"}, change: func(c map[string]any) {
				tc.change(c)
				c["auth_time"] = refreshAuthTime + 100
			}})
			first := g.session(t).IDToken
			if d := g.check("/app"); d.Outcome != core.Allow {
				t.Fatalf("outcome %v reason %q", d.Outcome, d.Reason)
			}
			s := g.session(t)
			if !slices.Equal(s.Claims.Groups, tc.want) {
				t.Fatalf("stored groups %v, want %v", s.Claims.Groups, tc.want)
			}
			if s.IDToken != first || s.Claims.AuthTime != refreshAuthTime || s.RefreshToken != "refresh-1-rotated" {
				t.Fatalf("record %+v", s.Record)
			}
			if f := refreshFailures(g.e); !slices.Equal(f, []string{"id_token"}) {
				t.Fatalf("events %v", f)
			}
		})
	}
}

// The ID token of the sign-in stays the one compared with, so the next refresh with another auth_time counts too.
func TestAnotherAuthTimeTwiceInARow(t *testing.T) {
	g := newGroupSetup(t, groupCase{every: true, old: []string{"staff", "other"}, change: func(c map[string]any) {
		c["groups"], c["auth_time"] = []string{"staff"}, refreshAuthTime+100
	}})
	g.check("/app")
	g.e.clock.Add(5 * time.Minute)
	g.iss.mu.Lock()
	g.iss.idToken = compactJWT(t, map[string]any{"iss": "https://issuer.example.test", "sub": "alice", "aud": "session-docs",
		"iat": g.e.clock.Now().Unix(), "auth_time": refreshAuthTime + 200, "groups": []string{"last"}})
	g.iss.mu.Unlock()
	g.check("/app")
	if got := g.groups(t); g.iss.refreshes.Load() != 2 || !slices.Equal(got, []string{"last"}) {
		t.Fatalf("groups %v after %d refreshes", got, g.iss.refreshes.Load())
	}
}

// Another auth_time excuses nothing else: with one more failed check the token changes nothing.
func TestAnotherAuthTimeAndOneMoreFaultChangeNothing(t *testing.T) {
	cases := map[string]struct {
		unverified bool
		change     func(map[string]any)
	}{
		"not verified": {true, func(map[string]any) {}},
		"another aud":  {false, func(c map[string]any) { c["aud"] = "another-client" }},
		"another azp":  {false, func(c map[string]any) { c["azp"] = "session-docs" }},
		"an old iat":   {false, func(c map[string]any) { c["iat"] = c["iat"].(int64) - 3600 }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			g := newGroupSetup(t, groupCase{every: true, old: []string{"staff"}, unverified: tc.unverified, change: func(c map[string]any) {
				c["groups"], c["auth_time"] = []string{"other"}, refreshAuthTime+100
				tc.change(c)
			}})
			g.check("/app")
			if got := g.groups(t); g.iss.refreshes.Load() != 1 || !slices.Equal(got, []string{"staff"}) {
				t.Fatalf("groups %v after %d refreshes", got, g.iss.refreshes.Load())
			}
			if f := refreshFailures(g.e); !slices.Equal(f, []string{"id_token"}) {
				t.Fatalf("events %v", f)
			}
		})
	}
}

// Only the groups follow the refreshed ID token: name, email, acr and auth_time stay those of the sign-in.
func TestTheOtherClaimsStayThoseOfTheSignIn(t *testing.T) {
	for name, authTime := range map[string]int{"taken": refreshAuthTime, "another auth_time": refreshAuthTime + 100} {
		t.Run(name, func(t *testing.T) {
			g := newGroupSetup(t, groupCase{every: true, old: []string{"staff"}, change: func(c map[string]any) {
				c["name"], c["email"], c["acr"], c["auth_time"] = "Mallory", "mallory@example.test", "2", authTime
				c["groups"] = []string{"other"}
			}})
			g.check("/app")
			want := core.Claims{Name: "Alice", Email: "alice@example.test", Groups: []string{"other"}, ACR: "1", AuthTime: refreshAuthTime}
			if got := g.session(t).Claims; !reflect.DeepEqual(got, want) {
				t.Fatalf("claims %+v", got)
			}
		})
	}
}

// One group named "a b" is not the two groups "a" and "b", also for the reuse of a signed identity header.
func TestTheIdentityHeaderCacheTellsGroupListsApart(t *testing.T) {
	g := newGroupSetup(t, groupCase{every: true, old: []string{"a b"}, change: setGroups([]string{"a", "b"}), dueIn: 10 * time.Second})
	if got := headerGroups(t, g.check("/hr/x")); !slices.Equal(got, []string{"a b"}) {
		t.Fatalf("before the refresh: %v", got)
	}
	g.e.clock.Add(10 * time.Second)
	g.check("/app")
	if got := headerGroups(t, g.check("/hr/x")); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("after the refresh: %v", got)
	}
}
