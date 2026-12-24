package signintool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

// browserChecks signs in, clicks the product's button and signs out in a real headless Chromium, whose DevTools address is
// browser. The page's own script sends the click's call, so a page that forgets the CSRF header fails here and nowhere else.
// The browser must trust the site's certificate by its own settings.
func browserChecks(ctx context.Context, rep *Report, c *Config, browser string) {
	ready := func() error {
		switch {
		case browser == "":
			return blocked("no browser: give --browser")
		case c.Button == nil:
			return blocked("the product file has no button")
		}
		return nil
	}
	var tab *tab
	var done []context.CancelFunc
	defer func() {
		for i := len(done) - 1; i >= 0; i-- {
			done[i]()
		}
	}()
	user := c.Identities[RoleUser]

	signedIn := rep.Run(CheckBrowserSignIn, func() error {
		if err := ready(); err != nil {
			return err
		}
		pr, err := providerOf(user, c.Issuer)
		if err != nil {
			return err
		}
		alloc, cancel := remote.NewAllocator(ctx, browser)
		done = append(done, cancel)
		root, cancel := chromedp.NewContext(alloc)
		done = append(done, cancel)
		if err := chromedp.Do(root); err != nil {
			return fmt.Errorf("no browser at the address given: %w", err)
		}
		// A profile of its own: no cookie of an earlier run.
		own, cancel := chromedp.NewContext(root, chromedp.WithNewBrowserContext())
		done = append(done, cancel)
		if err := chromedp.Do(own); err != nil {
			return err
		}
		if tab, err = newTab(own, c.Site); err != nil {
			return err
		}
		if err := tab.do(chromedp.Navigate(c.Site + c.Button.Page)); err != nil {
			return err
		}
		if err := tab.wait("the login form", func() bool { return tab.has(pr.formSelector()) }); err != nil {
			return err
		}
		// The password is typed only into the issuer's own form.
		if err := formOnIssuer(c.Issuer, tab.location(), evaluate[string](tab, pr.formScript())); err != nil {
			return err
		}
		if err := tab.do(pr.browser(user)...); err != nil {
			return err
		}
		return tab.wait("the product's page with its button", func() bool {
			return strings.HasPrefix(tab.location(), c.Site+"/") && tab.has(c.Button.Selector)
		})
	})

	rep.Run(CheckBrowserClick, func() error {
		if err := ready(); err != nil {
			return err
		}
		if !signedIn {
			return blocked("the browser is not signed in")
		}
		tab.calls.forget()
		if err := tab.do(chromedp.Click(c.Button.Selector)); err != nil {
			return err
		}
		err := tab.wait("the answer to the click's call to "+c.Button.Request, func() bool {
			return tab.calls.settled(c.Button.Request, time.Now())
		})
		// A refused call says more than the wait that did not end.
		if refused := tab.calls.judge(); refused != nil {
			return refused
		}
		return err
	})

	rep.Run(CheckBrowserSignOut, func() error {
		if err := ready(); err != nil {
			return err
		}
		if !signedIn {
			return blocked("the browser is not signed in")
		}
		pr, err := providerOf(user, c.Issuer)
		if err != nil {
			return err
		}
		// session's own sign-out page (decision 0054), so that the product needs no code for this.
		if err := tab.do(chromedp.Navigate(c.Site+"/_session/signout"), chromedp.Click(chromedp.ID("sign-out"))); err != nil {
			return err
		}
		if err := tab.wait("the identity provider's session to end", func() bool {
			return !strings.HasSuffix(tab.location(), "/_session/signout")
		}); err != nil {
			return err
		}
		if err := tab.do(chromedp.Navigate(c.Site + c.Button.Page)); err != nil {
			return err
		}
		return tab.wait("the login form, not a silent sign-in", func() bool { return tab.has(pr.formSelector()) })
	})
}

// quiet is how long no call of the click may start or end before its calls are judged: a second call follows the first.
const quiet = time.Second

// calls are the state-changing calls to the site's origin that the page sent after forget.
type calls struct {
	origin string

	mu   sync.Mutex
	all  []*call
	open map[network.RequestID]*call
	last time.Time
}

type call struct {
	path   string
	status int
	failed bool
}

func newCalls(site string) (*calls, error) {
	u, err := url.Parse(site)
	if err != nil {
		return nil, err
	}
	return &calls{origin: originOf(u), open: map[network.RequestID]*call{}}, nil
}

// event takes one network event of the page.
func (c *calls) event(ev any, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch e := ev.(type) {
	case *network.EventRequestWillBeSent:
		// A redirect is the same request again: what was sent before it is answered by it.
		if old := c.open[e.RequestID]; old != nil && e.RedirectResponse != nil {
			old.status, c.last = int(e.RedirectResponse.Status), now
			delete(c.open, e.RequestID)
		}
		switch e.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			return
		}
		u, err := url.Parse(e.Request.URL)
		if err != nil || originOf(u) != c.origin {
			return
		}
		sent := &call{path: u.Path}
		c.all, c.open[e.RequestID], c.last = append(c.all, sent), sent, now
	case *network.EventResponseReceived:
		if sent := c.open[e.RequestID]; sent != nil {
			sent.status, c.last = int(e.Response.Status), now
		}
	case *network.EventLoadingFailed:
		if sent := c.open[e.RequestID]; sent != nil && sent.status == 0 {
			sent.failed, c.last = true, now
		}
	}
}

func (c *calls) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.all, c.open = nil, map[network.RequestID]*call{}
}

// settled says that the call to path was sent, that no call is pending, and that it has been quiet since.
func (c *calls) settled(path string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	sent := false
	for _, one := range c.all {
		if one.status == 0 && !one.failed {
			return false
		}
		sent = sent || one.path == path
	}
	return sent && now.Sub(c.last) >= quiet
}

// judge refuses a call that failed or was answered with anything but 2xx.
func (c *calls) judge() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, one := range c.all {
		if one.failed {
			return errors.New("a call of the click got no answer: " + one.path)
		}
		if one.status != 0 && one.status/100 != 2 {
			return fmt.Errorf("the click's call to %s was answered %d: a 403 here is often a call without the X-Requested-With header",
				one.path, one.status)
		}
	}
	return nil
}

// tab is one tab and the state-changing calls its page made.
type tab struct {
	ctx   context.Context
	calls *calls
}

func newTab(ctx context.Context, site string) (*tab, error) {
	seen, err := newCalls(site)
	if err != nil {
		return nil, err
	}
	t := &tab{ctx: ctx, calls: seen}
	err = chromedp.Listen(ctx, func(ev any) { seen.event(ev, time.Now()) })
	if err != nil {
		return nil, err
	}
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := chromedp.Call(c, network.Enable, network.EnableParams{}); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *tab) do(actions ...chromedp.Action[chromedp.Void]) error {
	ctx, cancel := context.WithTimeout(t.ctx, 30*time.Second)
	defer cancel()
	if err := chromedp.Do(ctx, actions...); err != nil {
		return errors.New(Redact(err.Error()))
	}
	return nil
}

func evaluate[T any](t *tab, js string) (v T) {
	ctx, cancel := context.WithTimeout(t.ctx, 5*time.Second)
	defer cancel()
	v, _ = chromedp.Run(ctx, chromedp.Evaluate[T](js)) // a page that is being replaced answers nothing: ask again
	return v
}

func (t *tab) location() string { return evaluate[string](t, `location.href`) }

func (t *tab) has(selector string) bool {
	s, _ := json.Marshal(selector)
	return evaluate[bool](t, `document.readyState === "complete" && !!document.querySelector(`+string(s)+`)`)
}

func (t *tab) wait(what string, cond func() bool) error {
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			return errors.New(Redact("waited for " + what + "; the browser is at " + t.location()))
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}
