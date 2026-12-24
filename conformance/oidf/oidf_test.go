package oidf_test

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/session/core"
)

// What a module must show on session's side. The suite's own verdict is not enough: a module that expects the relying party to
// stop calls it passed when nothing more arrives, which is also what a client that never calls userinfo looks like.
type want struct {
	// refused is the reason word of the sign-in's refusal; empty means that the person is signed in.
	refused string
	// discovery means that session refuses the issuer's discovery document at the start, with an error that names this.
	discovery string
	// twice signs a second browser in, after the issuer has changed its key.
	twice bool
	// backChannel is the status of session's back-channel logout after the person's logout; 0 means the issuer sends none.
	backChannel int
	// refresh is what the refresh at the next request does.
	refresh refreshed
	// verdict is the suite's result. "" is PASSED. "WAITING" is a module that goes on to wait for a userinfo call, which session
	// never makes: the sign-in has happened and the module has no verdict.
	verdict string
}

type refreshed int

const (
	noRefresh     refreshed = iota
	tokensTaken             // the new tokens are the session's
	sessionIsOver           // the new ID token names another sub or iss: the session ends (decision 0055)
)

const waiting = "WAITING"

type oidfPlan struct {
	name    string
	variant map[string]string
	par     bool // the module's issuer has a pushed authorization request endpoint
	modules map[string]want
	// notRun are the plan's other modules, each with why. A module in neither list fails the test, so a newer suite cannot
	// add one that nobody has looked at.
	notRun map[string]string
}

func variant(more ...string) map[string]string {
	v := map[string]string{"client_auth_type": "private_key_jwt", "client_registration": "static_client",
		"request_type": "plain_http_request", "response_mode": "default"}
	for i := 0; i+1 < len(more); i += 2 {
		v[more[i]] = more[i+1]
	}
	return v
}

const (
	noUserinfo = "session never calls userinfo: it takes the person from the ID token"
	needsDPoP  = "the FAPI 2.0 token endpoint needs a sender-constrained token (DPoP or mTLS), which session does not do"
)

func plans() []oidfPlan {
	ok := want{}
	okWaiting := want{verdict: waiting}
	idToken := want{refused: "id_token"}
	return []oidfPlan{
		{
			name: "oidcc-client-test-plan", variant: variant("response_type", "code"),
			modules: map[string]want{
				"oidcc-client-test":                                          okWaiting,
				"oidcc-client-test-nonce-invalid":                            {refused: "nonce"},
				"oidcc-client-test-scope-userinfo-claims":                    okWaiting,
				"oidcc-client-test-kid-absent-single-jwks":                   okWaiting,
				"oidcc-client-test-kid-absent-multiple-jwks":                 ok,
				"oidcc-client-test-missing-iat":                              idToken,
				"oidcc-client-test-missing-aud":                              idToken,
				"oidcc-client-test-invalid-aud":                              idToken,
				"oidcc-client-test-idtoken-sig-none":                         {refused: "id_token", verdict: "SKIPPED"},
				"oidcc-client-test-idtoken-sig-rs256":                        okWaiting,
				"oidcc-client-test-missing-sub":                              idToken,
				"oidcc-client-test-invalid-sig-rs256":                        idToken,
				"oidcc-client-test-invalid-sig-es256":                        idToken,
				"oidcc-client-test-invalid-iss":                              idToken,
				"oidcc-client-test-discovery-jwks-uri-keys":                  ok,
				"oidcc-client-test-discovery-issuer-mismatch":                {discovery: "did not match"},
				"oidcc-client-test-signing-key-rotation-just-before-signing": okWaiting,
				"oidcc-client-test-signing-key-rotation":                     {twice: true, verdict: waiting},
			},
			notRun: map[string]string{
				"oidcc-client-test-client-secret-basic":      "session holds no client secret: private_key_jwt only",
				"oidcc-client-test-userinfo-invalid-sub":     noUserinfo,
				"oidcc-client-test-userinfo-bearer-header":   noUserinfo,
				"oidcc-client-test-userinfo-bearer-body":     noUserinfo,
				"oidcc-client-test-userinfo-signed":          noUserinfo,
				"oidcc-client-test-aggregated-claims":        noUserinfo,
				"oidcc-client-test-distributed-claims":       noUserinfo,
				"oidcc-client-test-discovery-webfinger-acct": "a site names its issuer: there is no WebFinger",
				"oidcc-client-test-discovery-webfinger-url":  "a site names its issuer: there is no WebFinger",
				"oidcc-client-test-discovery-openid-config": "the module ends at the first read of the discovery document, and session reads it twice " +
					"at its start; every other module reads it",
			},
		},
		{
			name: "oidcc-client-refreshtoken-test-plan", variant: variant("response_type", "code"),
			modules: map[string]want{
				"oidcc-client-test-refresh-token":                {refresh: tokensTaken, verdict: waiting},
				"oidcc-client-test-refresh-token-invalid-issuer": {refresh: sessionIsOver},
				"oidcc-client-test-refresh-token-invalid-sub":    {refresh: sessionIsOver},
			},
		},
		{
			name: "oidcc-client-back-channel-logout-rp-basic", variant: variant(),
			modules: map[string]want{
				"oidcc-client-test-rp-backchannel-rpinitlogout":             {backChannel: 200},
				"oidcc-client-test-rp-backchannel-rpinitlogout-alg-none":    {backChannel: 400},
				"oidcc-client-test-rp-backchannel-rpinitlogout-no-event":    {backChannel: 400},
				"oidcc-client-test-rp-backchannel-rpinitlogout-with-nonce":  {backChannel: 400},
				"oidcc-client-test-rp-backchannel-rpinitlogout-wrong-aud":   {backChannel: 400},
				"oidcc-client-test-rp-backchannel-rpinitlogout-wrong-event": {backChannel: 400},
				"oidcc-client-test-rp-backchannel-rpinitlogout-wrong-iss":   {backChannel: 400},
				// A recorded difference (decision 0056): the token is signed by a key of the issuer's key set with an algorithm
				// the issuer advertises, but not the one it signs this client's ID tokens with. session registers no algorithm,
				// so it takes it, where the suite wants a 400.
				"oidcc-client-test-rp-backchannel-rpinitlogout-wrong-alg": {backChannel: 200, verdict: "FAILED"},
			},
		},
		{
			name: "oidcc-client-rp-initiated-logout-rp-basic", variant: variant(),
			modules: map[string]want{
				"oidcc-client-test-rp-init-logout": {backChannel: 200},
				// session sends no state to the end-session endpoint, so there is none to send back wrong or not at all.
				"oidcc-client-test-rp-init-logout-other-state": {verdict: "SKIPPED"},
				"oidcc-client-test-rp-init-logout-no-state":    {verdict: "SKIPPED"},
			},
		},
		{
			// The only plan whose issuer has PAR. Only what ends at the authorization response can run.
			name: "fapi2-security-profile-final-client-test-plan", par: true,
			variant: map[string]string{"fapi_profile": "plain_fapi", "client_auth_type": "private_key_jwt", "sender_constrain": "dpop",
				"authorization_request_type": "simple", "fapi_client_type": "oidc", "grant_management": "disabled"},
			modules: map[string]want{
				"fapi2-security-profile-final-client-test-discovery-issuer-mismatch":                                      {discovery: "did not match"},
				"fapi2-security-profile-final-client-test-invalid-authorization-response-iss":                             {refused: "iss"},
				"fapi2-security-profile-final-client-test-remove-authorization-response-iss":                              {refused: "iss"},
				"fapi2-security-profile-final-client-test-ensure-authorization-response-with-invalid-state-fails":         {refused: "state"},
				"fapi2-security-profile-final-client-test-ensure-authorization-response-with-invalid-missing-state-fails": {refused: "state"},
			},
			notRun: fapiNotRun(),
		},
	}
}

// fapiNotRun are the FAPI 2.0 modules that are not run, each with why.
func fapiNotRun() map[string]string {
	const prefix = "fapi2-security-profile-final-client-"
	out := map[string]string{prefix + "refresh-token-test": needsDPoP}
	for _, m := range []string{"happy-path", "invalid-iss", "invalid-aud", "invalid-secondary-aud", "invalid-null-alg",
		"invalid-alternate-alg", "invalid-expired-exp", "invalid-missing-exp", "invalid-missing-aud", "invalid-missing-iss",
		"valid-aud-as-array", "invalid-nonce", "invalid-missing-nonce", "token-endpoint-response-without-expires_in",
		"token-type-case-insensitivity", "rs-dpop-auth-scheme-case-insensitivity", "happy-path-no-dpop-nonce",
		"happy-path-no-mtls-endpoint-aliases"} {
		out[prefix+"test-"+m] = needsDPoP
	}
	for _, m := range []string{"happy-path", "query-and-revoke", "invalid-grant-id-fails"} {
		out[prefix+"test-grant-management-"+m] = "no grant management"
	}
	return out
}

// config is a plan's configuration: the static client that the stand is, with its public keys.
func config(t *testing.T, p oidfPlan, st *stand, alias string) map[string]any {
	t.Helper()
	c := map[string]any{"alias": alias, "description": "session", "waitTimeoutSeconds": 3,
		"client": map[string]any{"client_id": clientID, "scope": "openid profile email", "request_type": "plain_http_request",
			"redirect_uri": st.origin + core.PathCallback, "jwks": st.blocksJWKS, "post_logout_redirect_uri": st.origin + "/",
			"backchannel_logout_uri": st.plain + core.PathBackChannel}}
	if p.par {
		// The FAPI client plans want the issuer's own signing keys in the configuration.
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		c["server"] = map[string]any{"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: k, KeyID: "s1", Algorithm: "PS256", Use: "sig"}}}}
	}
	return c
}

// TestOIDF runs the client test plans of the OpenID Foundation conformance suite against session (`just test-oidf`).
func TestOIDF(t *testing.T) {
	api, port := os.Getenv("SESSION_TEST_OIDF_SERVER"), os.Getenv("SESSION_TEST_OIDF_PORT")
	if api == "" || port == "" {
		t.Skip("no conformance suite: run `just test-oidf` (SESSION_TEST_OIDF_SERVER and SESSION_TEST_OIDF_PORT are not set)")
	}
	s := startFront(t, api, port)
	for _, p := range plans() {
		t.Run(p.name, func(t *testing.T) {
			list := s.createPlan(t, p.name, p.variant, config(t, p, newStand(t), "session-list"))
			var found []string
			for i, m := range list.Modules {
				found = append(found, m.TestModule)
				w, runIt := p.modules[m.TestModule]
				if _, skip := p.notRun[m.TestModule]; !runIt {
					if !skip {
						t.Errorf("the plan has a module that this test does not know: %s", m.TestModule)
					}
					continue
				}
				t.Run(m.TestModule, func(t *testing.T) {
					st := newStand(t)
					// A plan of its own for each module: the stand's addresses are in its configuration.
					one := s.createPlan(t, p.name, p.variant, config(t, p, st, "session-"+core.NewID()[:12]))
					mod := s.start(t, one, one.Modules[i])
					run(t, p, w, st, mod)
				})
			}
			for name := range p.modules {
				if !slices.Contains(found, name) {
					t.Errorf("the suite's plan no longer has the module %s", name)
				}
			}
		})
	}
}

// run drives one module and asserts what session did, and then what the suite says.
func run(t *testing.T, p oidfPlan, w want, st *stand, mod *module) {
	t.Helper()
	defer func() {
		if t.Failed() {
			t.Logf("the suite's findings:\n%ssession's log:\n%saudit:\n%s", mod.findings(t), st.log.String(), st.audit.String())
		}
	}()
	err := st.connect(t, mod.issuer(t), !p.par, w.refresh != noRefresh)
	switch {
	case w.discovery != "":
		if err == nil || !strings.Contains(err.Error(), w.discovery) {
			t.Fatalf("the discovery document was not refused: %v", err)
		}
	case err != nil:
		t.Fatalf("the start: %v", err)
	default:
		signIn(t, w, st)
	}
	verdict := w.verdict
	if verdict == "" {
		verdict = "PASSED"
	}
	// A module that goes on waiting is given the time in which it would have ended (waitTimeoutSeconds and a little).
	patience := 30 * time.Second
	if verdict == waiting {
		patience = 5 * time.Second
	}
	got := mod.waitFor(t, patience, "FINISHED", "INTERRUPTED")
	if verdict == waiting {
		if got.Status != waiting {
			t.Errorf("the suite: %s %s, want it to wait for a userinfo call", got.Status, got.Result)
		}
		return
	}
	// A module that found a fault is interrupted or finished, by where the fault was.
	// The FAPI plan warns about what session does not do, on modules that otherwise pass.
	warned := p.par && verdict == "PASSED" && got.Result == "WARNING"
	if got.Result != verdict && !warned {
		t.Errorf("the suite: %s %s, want %s", got.Status, got.Result, verdict)
	}
}

func signIn(t *testing.T, w want, st *stand) {
	t.Helper()
	b := st.browser(t)
	landed := b.get(t, "/")
	if w.refused != "" {
		if !strings.Contains(st.log.String(), "reason="+w.refused+" ") {
			t.Errorf("the sign-in was not refused for %q: landed %d %s", w.refused, landed.status, landed.at)
		}
		if _, err := b.session(t); err == nil {
			t.Fatal("the person is signed in")
		}
		return
	}
	s, err := b.session(t)
	if err != nil || landed.status != 200 || landed.at != st.origin+"/" || s.Subject == "" {
		t.Fatalf("not signed in: %v, landed %d %s", err, landed.status, landed.at)
	}
	if w.twice {
		second := st.browser(t)
		if l := second.get(t, "/"); l.status != 200 {
			t.Fatalf("the sign-in after the issuer changed its key: %d %s", l.status, l.at)
		}
		if _, err := second.session(t); err != nil {
			t.Fatalf("the sign-in after the issuer changed its key: %v", err)
		}
	}
	if w.refresh != noRefresh {
		refresh(t, w.refresh, st, b, s)
	}
	// The logout plans: the person logs out, and the issuer's back channel then has to reach the person's other sessions.
	if w.backChannel != 0 || w.verdict == "SKIPPED" {
		logout(t, w, st, b, s)
	}
}

func refresh(t *testing.T, how refreshed, st *stand, b *browser, before *core.Session) {
	t.Helper()
	if before.RefreshToken == "" {
		t.Fatal("the sign-in got no refresh token")
	}
	// A script's call, not a navigation: a session that has ended gets a 401, not the way back to the issuer.
	landed := b.call(t, "/api")
	after, err := b.session(t)
	switch how {
	case sessionIsOver:
		if landed.status != 401 || err == nil {
			t.Fatalf("the session went on: %d %s", landed.status, landed.at)
		}
		if !strings.Contains(st.audit.String(), "id_token_subject") {
			t.Error("no audit record of the reason id_token_subject")
		}
	default:
		if landed.status != 200 || err != nil {
			t.Fatalf("the session is gone: %d %v", landed.status, err)
		}
		if after.AccessToken == before.AccessToken {
			t.Fatal("no new access token")
		}
		if after.IDToken == before.IDToken {
			t.Error("the new ID token was not taken")
		}
	}
}

func logout(t *testing.T, w want, st *stand, b *browser, s *core.Session) {
	t.Helper()
	c := st.core.Load()
	// The same sign-in in another place: the logout in this browser does not touch it, the issuer's back channel does.
	record := s.Record
	other, err := c.Create(t.Context(), &record, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	landed := b.logout(t)
	if _, err := b.session(t); err == nil {
		t.Fatal("the person is still signed in after the logout")
	}
	if w.verdict == "SKIPPED" {
		return
	}
	if !strings.HasPrefix(landed.at, st.origin+"/") {
		t.Errorf("the issuer did not send the browser back to the site: %d %s", landed.status, landed.at)
	}
	for deadline := time.Now().Add(20 * time.Second); len(st.backChannelStatuses()) == 0 && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
	}
	if got := st.backChannelStatuses(); len(got) != 1 || got[0] != w.backChannel {
		t.Fatalf("the back-channel logout answered %v, want %d", got, w.backChannel)
	}
	_, err = c.Load(t.Context(), other)
	switch {
	case w.backChannel == 200 && !errors.Is(err, core.ErrNotFound):
		t.Errorf("the other session of the sign-in is still there: %v", err)
	case w.backChannel == 400 && err != nil:
		t.Errorf("a refused logout token ended a session: %v", err)
	}
}
