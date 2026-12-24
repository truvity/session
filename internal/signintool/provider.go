package signintool

import (
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"

	"github.com/chromedp/chromedp"
)

// provider is how one kind of test identity proves itself at the identity provider's page. It is the one place that knows
// that page: another way to sign in (a test identity provider behind the realm, a passkey) is another provider here, and no
// check changes.
type provider interface {
	// atForm says whether an answer is the page where the person proves who they are.
	atForm(a answer) bool
	// submit proves the identity on that page and returns the first answer after it.
	submit(p *person, form answer, id Identity) (answer, error)
	// browser does the same in a real browser that shows the page.
	browser(id Identity) []chromedp.Action[chromedp.Void]
	// formSelector is the element that says the browser shows the page.
	formSelector() string
}

func providerOf(id Identity) (provider, error) {
	switch id.With {
	case "", "password":
		return keycloakPassword{}, nil
	case "mimic":
		return nil, blocked("identities with mimic are not supported yet")
	}
	return nil, blocked("an identity with " + id.With + " is not supported")
}

// keycloakPassword is a user of the realm at Keycloak's login form.
type keycloakPassword struct{}

var formAction = regexp.MustCompile(`<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"`)

func (keycloakPassword) atForm(a answer) bool {
	return a.Status == http.StatusOK && formAction.MatchString(a.Body)
}

func (keycloakPassword) submit(p *person, form answer, id Identity) (answer, error) {
	m := formAction.FindStringSubmatch(form.Body)
	if m == nil {
		return form, errors.New("no login form: " + where(form))
	}
	if id.Password == "" {
		return form, blocked("the identity has no password in this run")
	}
	return p.do(http.MethodPost, html.UnescapeString(m[1]), http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		url.Values{"username": {id.Username}, "password": {id.Password}}.Encode())
}

func (keycloakPassword) browser(id Identity) []chromedp.Action[chromedp.Void] {
	return []chromedp.Action[chromedp.Void]{
		chromedp.SendKeys(chromedp.ID("username"), id.Username),
		chromedp.SendKeys(chromedp.ID("password"), id.Password),
		chromedp.Click(chromedp.ID("kc-login")),
	}
}

func (keycloakPassword) formSelector() string { return "#kc-form-login" }
