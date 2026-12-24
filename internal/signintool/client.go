package signintool

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"time"
)

// Transport is how the tool reaches the site and the issuer.
type Transport struct {
	// CA is a PEM file of the certificate authority of the site or the issuer, beside the system's. Optional.
	CA string
	// Resolve is an address to connect to instead of the DNS answer for the site's host. Optional.
	Resolve string
}

func (t Transport) roundTripper(site string) (http.RoundTripper, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	if t.CA != "" {
		pem, err := os.ReadFile(t.CA)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("--ca: no certificate in the file")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	if t.Resolve != "" {
		u, err := url.Parse(site)
		if err != nil {
			return nil, err
		}
		host := u.Hostname()
		dial := (&net.Dialer{Timeout: 10 * time.Second}).DialContext
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if h, port, err := net.SplitHostPort(addr); err == nil && h == host {
				addr = net.JoinHostPort(t.Resolve, port)
			}
			return dial(ctx, network, addr)
		}
	}
	return tr, nil
}

// person is one caller with its own cookies. Redirects are followed by hand, so that a check can read each answer.
type person struct {
	ctx    context.Context
	site   string
	client *http.Client
	jar    *cookiejar.Jar
	// authorization is the last answer that sent the caller to an authorization endpoint.
	visited []string
}

// answer is one response, its body already read.
type answer struct {
	URL      *url.URL
	Status   int
	Header   http.Header
	Body     string
	Location string
}

func newPerson(ctx context.Context, site string, rt http.RoundTripper) *person {
	jar, _ := cookiejar.New(nil) // never fails without a public suffix list
	return &person{ctx: ctx, site: site, jar: jar, client: &http.Client{
		Transport: rt, Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// where describes an answer without its query or its body.
func where(a answer) string {
	return fmt.Sprintf("status %d from %s%s", a.Status, a.URL.Host, a.URL.Path)
}

func (p *person) do(method, target string, header http.Header, body string) (answer, error) {
	req, err := http.NewRequestWithContext(p.ctx, method, target, strings.NewReader(body))
	if err != nil {
		return answer{}, errors.New(Redact(err.Error()))
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := p.client.Do(req)
	if err != nil {
		return answer{}, errors.New(Redact(err.Error()))
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return answer{}, errors.New(Redact(err.Error()))
	}
	p.visited = append(p.visited, method+" "+req.URL.Host+req.URL.Path)
	return answer{URL: req.URL, Status: res.StatusCode, Header: res.Header, Body: string(b), Location: res.Header.Get("Location")}, nil
}

// navigation is what a browser sends when a person opens an address.
func navigation() http.Header {
	return http.Header{"Accept": {"text/html"}, "Sec-Fetch-Mode": {"navigate"}}
}

// follow follows the redirects of a as a navigation does. It stops at the first answer that is no redirect, or before asking
// for an address that stop admits.
func (p *person) follow(a answer, stop func(*url.URL) bool) (answer, error) {
	for range 15 {
		switch a.Status {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect:
		default:
			return a, nil
		}
		next, err := a.URL.Parse(a.Location)
		if err != nil {
			return a, errors.New("a redirect to no address")
		}
		if stop != nil && stop(next) {
			return a, nil
		}
		if a, err = p.do(http.MethodGet, next.String(), navigation(), ""); err != nil {
			return a, err
		}
	}
	return a, errors.New("too many redirects")
}

func (p *person) open(target string) (answer, error) {
	a, err := p.do(http.MethodGet, target, navigation(), "")
	if err != nil {
		return a, err
	}
	return p.follow(a, nil)
}

// get is a page's own read of a path of the site.
func (p *person) get(path string) (answer, error) {
	return p.do(http.MethodGet, p.site+path, http.Header{"Accept": {"application/json"}}, "")
}

// post is a page's own state-changing call: same origin, with or without the CSRF header.
func (p *person) post(path string, csrf bool) (answer, error) {
	h := http.Header{"Accept": {"application/json"}, "Origin": {p.site}, "Sec-Fetch-Site": {"same-origin"}}
	if csrf {
		h.Set("X-Requested-With", "XMLHttpRequest")
	}
	return p.do(http.MethodPost, p.site+path, h, "")
}

// sessionCookie is the cookie session set for the site: a __Host- cookie that is not a sign-in's binding cookie.
func (p *person) sessionCookie() *http.Cookie {
	u, err := url.Parse(p.site + "/")
	if err != nil {
		return nil
	}
	for _, c := range p.jar.Cookies(u) {
		if strings.HasPrefix(c.Name, "__Host-") && !strings.HasSuffix(c.Name, "-signin") && !strings.HasSuffix(c.Name, "-issuer") {
			return c
		}
	}
	return nil
}

func want(a answer, err error, status int) error {
	if err != nil {
		return err
	}
	if a.Status != status {
		return fmt.Errorf("want %d, got %s", status, where(a))
	}
	return nil
}
