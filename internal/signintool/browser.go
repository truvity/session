package signintool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		pr, err := providerOf(user)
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
		if tab, err = newTab(own); err != nil {
			return err
		}
		if err := tab.do(chromedp.Navigate(c.Site + c.Button.Page)); err != nil {
			return err
		}
		if err := tab.wait("the login form", func() bool { return tab.has(pr.formSelector()) }); err != nil {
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
		tab.forget()
		if err := tab.do(chromedp.Click(c.Button.Selector)); err != nil {
			return err
		}
		if err := tab.wait("an answer to a state-changing call of the click", func() bool { return len(tab.changes()) > 0 }); err != nil {
			return err
		}
		for _, status := range tab.changes() {
			if status/100 != 2 {
				return fmt.Errorf("the click's call was answered %d: a 403 here is often a call without the X-Requested-With header", status)
			}
		}
		return nil
	})

	rep.Run(CheckBrowserSignOut, func() error {
		if err := ready(); err != nil {
			return err
		}
		if !signedIn {
			return blocked("the browser is not signed in")
		}
		pr, err := providerOf(user)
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

// tab is one tab and the answers to the state-changing calls its page made.
type tab struct {
	ctx context.Context

	mu      sync.Mutex
	methods map[network.RequestID]string
	status  []int
}

func newTab(ctx context.Context) (*tab, error) {
	t := &tab{ctx: ctx, methods: map[network.RequestID]string{}}
	err := chromedp.Listen(ctx, func(ev any) {
		t.mu.Lock()
		defer t.mu.Unlock()
		switch e := ev.(type) {
		case *network.EventRequestWillBeSent:
			t.methods[e.RequestID] = e.Request.Method
		case *network.EventResponseReceived:
			if m := t.methods[e.RequestID]; m != "" && m != "GET" && m != "HEAD" && m != "OPTIONS" {
				t.status = append(t.status, int(e.Response.Status))
			}
		}
	})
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

func (t *tab) forget() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.status = nil
}

func (t *tab) changes() []int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]int(nil), t.status...)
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
