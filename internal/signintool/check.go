package signintool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The names of the checks, in the order they run.
const (
	CheckSignedOutAPI     = "signed-out-api"
	CheckSignedOutPage    = "signed-out-page"
	CheckWrongPassword    = "wrong-password"
	CheckSignIn           = "sign-in"
	CheckCSRFHeader       = "change-with-header"
	CheckCSRFNoHeader     = "change-without-header"
	CheckPermitted        = "restricted-permitted"
	CheckRefused          = "restricted-refused"
	CheckBearer           = "bearer-token"
	CheckBackChannel      = "back-channel-logout"
	CheckSignOut          = "sign-out"
	CheckDeadCookie       = "old-cookie-dead"
	CheckNotSilent        = "next-sign-in-asks"
	CheckBrowserSignIn    = "browser-sign-in"
	CheckBrowserClick     = "browser-click"
	CheckBrowserSignOut   = "browser-sign-out"
	smokeLoginRedirect    = "smoke-login-redirect"
	smokeLogoutWithoutCSF = "smoke-logout-without-header"
)

// CheckNames are the checks that a product file may declare blocked.
var CheckNames = []string{
	CheckSignedOutAPI, CheckSignedOutPage, CheckWrongPassword, CheckSignIn, CheckCSRFHeader, CheckCSRFNoHeader, CheckPermitted,
	CheckRefused, CheckBearer, CheckBackChannel, CheckSignOut, CheckDeadCookie, CheckNotSilent, CheckBrowserSignIn,
	CheckBrowserClick, CheckBrowserSignOut,
}

// Options are a run of the tool.
type Options struct {
	Transport
	// Browser is the DevTools address of a headless Chromium, such as http://127.0.0.1:9222. Without it the browser checks
	// are BLOCKED.
	Browser string
}

// signIn signs a person in to the site as id, from the site's front page to the answer that the site gives afterwards.
func signIn(p *person, id Identity) (answer, error) {
	pr, err := providerOf(id)
	if err != nil {
		return answer{}, err
	}
	form, err := p.open(p.site + "/")
	if err != nil {
		return form, err
	}
	if !pr.atForm(form) {
		return form, errors.New("the site did not lead to the login form: " + where(form))
	}
	a, err := pr.submit(p, form, id)
	if err != nil {
		return a, err
	}
	if a, err = p.follow(a, nil); err != nil {
		return a, err
	}
	if p.sessionCookie() == nil {
		return a, errors.New("no session cookie after the sign-in: " + where(a))
	}
	return a, nil
}

// signedOut runs the checks that need no identity.
func signedOut(ctx context.Context, rep *Report, site, api string, rt http.RoundTripper) {
	rep.Run(CheckSignedOutAPI, func() error {
		a, err := newPerson(ctx, site, rt).get(api)
		return want(a, err, http.StatusUnauthorized)
	})
	rep.Run(CheckSignedOutPage, func() error {
		a, err := newPerson(ctx, site, rt).do(http.MethodGet, site+"/", navigation(), "")
		if err != nil {
			return err
		}
		next, err := a.URL.Parse(a.Location)
		if a.Status/100 != 3 || err != nil || !strings.HasPrefix(next.Path, "/_session/") || next.Host != a.URL.Host {
			return errors.New("a navigation is not sent to the sign-in: " + where(a))
		}
		return nil
	})
}

// Smoke runs the signed-out checks of a deployed site: no identity and no product file.
func Smoke(ctx context.Context, w io.Writer, site, api string, o Options) (int, error) {
	origin, err := Origin(site)
	if err != nil {
		return 0, err
	}
	rt, err := o.roundTripper(origin)
	if err != nil {
		return 0, err
	}
	rep := NewReport(w, nil)
	signedOut(ctx, rep, origin, api, rt)
	rep.Run(smokeLoginRedirect, func() error {
		p := newPerson(ctx, origin, rt)
		a, err := p.do(http.MethodGet, origin+"/_session/login", navigation(), "")
		if err != nil {
			return err
		}
		// One issuer redirects away; several answer with the page that lists them.
		for range 3 {
			next, err := a.URL.Parse(a.Location)
			if a.Status/100 != 3 || err != nil {
				break
			}
			if next.Host != a.URL.Host {
				return nil
			}
			if a, err = p.do(http.MethodGet, next.String(), navigation(), ""); err != nil {
				return err
			}
		}
		if a.Status == http.StatusOK && a.URL.Path == "/_session/signin" {
			return nil
		}
		return errors.New("the sign-in leads to no issuer and no sign-in page: " + where(a))
	})
	rep.Run(smokeLogoutWithoutCSF, func() error {
		a, err := newPerson(ctx, origin, rt).post("/_session/logout", false)
		return want(a, err, http.StatusForbidden)
	})
	rep.Summary()
	return rep.Code(), nil
}

// Check runs the standard list against a product's site.
func Check(ctx context.Context, w io.Writer, c *Config, o Options) (int, error) {
	rt, err := o.roundTripper(c.Site)
	if err != nil {
		return 0, err
	}
	rep := NewReport(w, c.Blocked, c.secrets()...)
	start := time.Now()
	signedOut(ctx, rep, c.Site, c.API, rt)
	user := c.Identities[RoleUser]

	rep.Run(CheckWrongPassword, func() error {
		pr, err := providerOf(user)
		if err != nil {
			return err
		}
		p := newPerson(ctx, c.Site, rt)
		form, err := p.open(c.Site + "/")
		if err != nil {
			return err
		}
		wrong := user
		wrong.Password = "not-" + rand16()
		a, err := pr.submit(p, form, wrong)
		if err != nil {
			return err
		}
		if a, err = p.follow(a, nil); err != nil {
			return err
		}
		if !pr.atForm(a) {
			return errors.New("the identity provider did not ask again: " + where(a))
		}
		if p.sessionCookie() != nil {
			return errors.New("a wrong password got a session cookie")
		}
		a, err = p.get(c.API)
		return want(a, err, http.StatusUnauthorized)
	})

	p := newPerson(ctx, c.Site, rt)
	signedIn := rep.Run(CheckSignIn, func() error {
		if _, err := signIn(p, user); err != nil {
			return err
		}
		a, err := p.get(c.API)
		return want(a, err, http.StatusOK)
	})
	// needs is the start of a check that works with the signed-in person.
	needs := func(configured bool, what string, check func() error) func() error {
		return func() error {
			switch {
			case !configured:
				return blocked("the product file has no " + what)
			case !signedIn:
				return blocked("nobody is signed in")
			}
			return check()
		}
	}

	rep.Run(CheckCSRFHeader, needs(c.Change != "", "change", func() error {
		a, err := p.post(c.Change, true)
		if err != nil {
			return err
		}
		if a.Status/100 != 2 {
			return errors.New("a page's call with the header is not taken: " + where(a))
		}
		return nil
	}))
	rep.Run(CheckCSRFNoHeader, needs(c.Change != "", "change", func() error {
		a, err := p.post(c.Change, false)
		return want(a, err, http.StatusForbidden)
	}))
	rep.Run(CheckPermitted, needs(c.Restricted != "", "restricted", func() error {
		a, err := p.get(c.Restricted)
		return want(a, err, http.StatusOK)
	}))
	rep.Run(CheckRefused, func() error {
		outsider, ok := c.Identities[RoleOutsider]
		if c.Restricted == "" || !ok {
			return blocked("the product file has no restricted path or no outsider")
		}
		q := newPerson(ctx, c.Site, rt)
		if _, err := signIn(q, outsider); err != nil {
			return err
		}
		a, err := q.get(c.Restricted)
		return want(a, err, http.StatusForbidden)
	})
	rep.Run(CheckBearer, func() error {
		if c.Token == nil || c.Token.Route == "" {
			return blocked("the product file has no token.route")
		}
		token, err := accessToken(ctx, c.Token, user, rt)
		if err != nil {
			return err
		}
		a, err := newPerson(ctx, c.Site, rt).do(http.MethodGet, c.Site+c.Token.Route,
			http.Header{"Authorization": {"Bearer " + token}, "Accept": {"application/json"}}, "")
		return want(a, err, http.StatusOK)
	})
	rep.Run(CheckBackChannel, func() error {
		if c.BackChannel == nil {
			return blocked("the product file has no backchannel")
		}
		q := newPerson(ctx, c.Site, rt)
		if _, err := signIn(q, user); err != nil {
			return err
		}
		if err := logoutAll(ctx, c.BackChannel, user.Username, rt); err != nil {
			return err
		}
		var a answer
		var err error
		for range 50 {
			if a, err = q.get(c.API); err != nil || a.Status == http.StatusUnauthorized {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		return want(a, err, http.StatusUnauthorized)
	})

	// The back-channel logout ends every session of the person, the first one among them: sign in again for the sign-out.
	if signedIn && c.BackChannel != nil {
		p = newPerson(ctx, c.Site, rt)
		if _, err := signIn(p, user); err != nil {
			signedIn = false
		}
	}
	var old *http.Cookie
	if signedIn {
		old = p.sessionCookie()
	}
	signedOutNow := rep.Run(CheckSignOut, needs(true, "", func() error {
		a, err := p.post("/_session/logout", true)
		if err != nil {
			return err
		}
		var out struct {
			LogoutURL string `json:"logout_url"`
		}
		if a.Status != http.StatusOK || json.Unmarshal([]byte(a.Body), &out) != nil || out.LogoutURL == "" {
			return errors.New("the logout answers no logout_url: " + where(a))
		}
		if _, err = p.open(out.LogoutURL); err != nil {
			return err
		}
		a, err = p.get(c.API)
		return want(a, err, http.StatusUnauthorized)
	}))
	rep.Run(CheckDeadCookie, func() error {
		if !signedOutNow || old == nil {
			return blocked("nobody signed out")
		}
		q := newPerson(ctx, c.Site, rt)
		u, err := url.Parse(c.Site + "/")
		if err != nil {
			return err
		}
		q.jar.SetCookies(u, []*http.Cookie{{Name: old.Name, Value: old.Value, Path: "/", Secure: true, HttpOnly: true,
			SameSite: http.SameSiteLaxMode}})
		a, err := q.get(c.API)
		return want(a, err, http.StatusUnauthorized)
	})
	rep.Run(CheckNotSilent, func() error {
		if !signedOutNow {
			return blocked("nobody signed out")
		}
		pr, err := providerOf(user)
		if err != nil {
			return err
		}
		a, err := p.open(c.Site + "/")
		if err != nil {
			return err
		}
		if !pr.atForm(a) {
			return errors.New("the next sign-in did not ask who the person is: " + where(a))
		}
		return nil
	})

	browserChecks(ctx, rep, c, o.Browser)
	rep.Summary()
	_, _ = fmt.Fprintf(w, "took %.1f s\n", time.Since(start).Seconds())
	return rep.Code(), nil
}
