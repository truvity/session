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
// check changes. A provider sends the identity's secret to the issuer's origin only.
type provider interface {
	// atForm says whether an answer is the page where the person proves who they are.
	atForm(a answer) bool
	// submit proves the identity on that page and returns the first answer after it.
	submit(p *person, form answer, id Identity) (answer, error)
	// browser does the same in a real browser that shows the page.
	browser(id Identity) []chromedp.Action[chromedp.Void]
	// formSelector is the element that says the browser shows the page.
	formSelector() string
	// formScript is the address that the browser would send the page's form to.
	formScript() string
}

func providerOf(id Identity, issuer string) (provider, error) {
	switch id.With {
	case "", "password":
		return keycloakPassword{issuer: issuer}, nil
	case "mimic":
		return nil, blocked("identities with mimic are not supported yet")
	}
	return nil, blocked("an identity with " + id.With + " is not supported")
}

// keycloakPassword is a user of the realm at Keycloak's login form.
type keycloakPassword struct{ issuer string }

var formAction = regexp.MustCompile(`<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"`)

func (k keycloakPassword) atForm(a answer) bool {
	return a.Status == http.StatusOK && onOrigin(k.issuer, a.URL.String()) == nil && formAction.MatchString(a.Body)
}

func (k keycloakPassword) submit(p *person, form answer, id Identity) (answer, error) {
	m := formAction.FindStringSubmatch(form.Body)
	if m == nil {
		return form, errors.New("no login form: " + where(form))
	}
	action, err := form.URL.Parse(html.UnescapeString(m[1]))
	if err != nil {
		return form, errors.New("the login form posts to no address")
	}
	if err := formOnIssuer(k.issuer, form.URL.String(), action.String()); err != nil {
		return form, err
	}
	if id.Password == "" {
		return form, blocked("the identity has no password in this run")
	}
	return p.do(http.MethodPost, action.String(), http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		url.Values{"username": {id.Username}, "password": {id.Password}}.Encode())
}

// formOnIssuer checks that a login form, shown at page and posting to action, is the issuer's.
func formOnIssuer(issuer, page, action string) error {
	if err := onOrigin(issuer, page); err != nil {
		return errors.New("the login form is " + err.Error())
	}
	if err := onOrigin(issuer, action); err != nil {
		return errors.New("the login form posts to an address " + err.Error())
	}
	return nil
}

func (keycloakPassword) browser(id Identity) []chromedp.Action[chromedp.Void] {
	return []chromedp.Action[chromedp.Void]{
		chromedp.SendKeys(chromedp.ID("username"), id.Username),
		chromedp.SendKeys(chromedp.ID("password"), id.Password),
		chromedp.Click(chromedp.ID("kc-login")),
	}
}

func (keycloakPassword) formSelector() string { return "#kc-form-login" }

func (keycloakPassword) formScript() string {
	return `(() => {
		const f = document.querySelector("#kc-form-login"), b = document.querySelector("#kc-login");
		return new URL((b && b.getAttribute("formaction")) || f.getAttribute("action") || "", document.baseURI).href;
	})()`
}
