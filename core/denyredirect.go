package core

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// A header matcher beside a route's unauthenticated setting (decision 0041, the small settings): a request that would be sent to
// sign in is answered with a 401 instead when one of the route's matchers matches a header of it. It is Envoy Gateway's
// oidc.denyRedirect: an XHR or a client that cannot follow a redirect says so by a header, and gets the JSON 401 and the login
// address, not a page. The navigation test of decision 0004 stays the default; the matchers only take the redirect away.

// MaxDenyRedirect is the most matchers a route has: what Envoy Gateway's denyRedirect takes.
const MaxDenyRedirect = 16

const (
	maxHeaderMatchValue = 1024
	// maxHeaderMatchedLen bounds the part of a header value a matcher reads: a longer value is cut, never refused.
	maxHeaderMatchedLen = 4096
)

// HeaderMatch matches one request header: its name, and exactly one of Exact, Prefix, Suffix and Regex (RE2, which must match the
// whole value, as Envoy's does). The name is matched without regard to case, the value with it.
type HeaderMatch struct {
	Name   string
	Exact  string
	Prefix string
	Suffix string
	Regex  string

	re *regexp.Regexp // Regex, compiled by WithDefaults
}

func (m HeaderMatch) kinds() (n int) {
	for _, v := range []string{m.Exact, m.Prefix, m.Suffix, m.Regex} {
		if v != "" {
			n++
		}
	}
	return n
}

// validToken says that s is an HTTP token (RFC 9110), which is what a header name is.
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", c):
		default:
			return false
		}
	}
	return true
}

// compile returns the matcher with its regular expression compiled, or the reason it cannot be.
func (m HeaderMatch) compile() (HeaderMatch, error) {
	if m.Regex == "" {
		return m, nil
	}
	re, err := regexp.Compile(`^(?:` + m.Regex + `)$`)
	if err != nil {
		return m, fmt.Errorf("regex %q: %w", m.Regex, err)
	}
	m.re = re
	return m, nil
}

func (m HeaderMatch) validate() error {
	switch {
	case !validToken(m.Name):
		return fmt.Errorf("name %q: an HTTP header name", m.Name)
	case m.kinds() != 1:
		return fmt.Errorf("header %s: exactly one of exact, prefix, suffix and regex", m.Name)
	case len(m.Exact) > maxHeaderMatchValue || len(m.Prefix) > maxHeaderMatchValue || len(m.Suffix) > maxHeaderMatchValue ||
		len(m.Regex) > maxHeaderMatchValue:
		return fmt.Errorf("header %s: a value of at most %d characters", m.Name, maxHeaderMatchValue)
	}
	_, err := m.compile()
	return err
}

// matches says whether any value of the header matches.
func (m HeaderMatch) matches(h http.Header) bool {
	for _, v := range h.Values(m.Name) {
		if len(v) > maxHeaderMatchedLen {
			v = v[:maxHeaderMatchedLen]
		}
		switch {
		case m.Exact != "":
			if v == m.Exact {
				return true
			}
		case m.Prefix != "":
			if strings.HasPrefix(v, m.Prefix) {
				return true
			}
		case m.Suffix != "":
			if strings.HasSuffix(v, m.Suffix) {
				return true
			}
		case m.re != nil:
			if m.re.MatchString(v) {
				return true
			}
		}
	}
	return false
}

// deniesRedirect says whether one of the route's matchers matches the request: it is not sent to sign in.
func (r Route) deniesRedirect(h http.Header) bool {
	for _, m := range r.DenyRedirect {
		if m.matches(h) {
			return true
		}
	}
	return false
}

// validateDenyRedirect checks a route's matchers.
func (r Route) validateDenyRedirect(at string) []error {
	if len(r.DenyRedirect) == 0 {
		return nil
	}
	var errs []error
	switch {
	case r.Mode == ModePublic:
		errs = append(errs, fmt.Errorf("%s: a public route needs no session, so it never redirects: no deny_redirect", at))
	case r.callers() == CallersBearer:
		errs = append(errs, fmt.Errorf("%s: a route for bearer callers never redirects: no deny_redirect", at))
	case r.Unauthenticated == Unauthenticated401:
		errs = append(errs, fmt.Errorf("%s: unauthenticated 401 never redirects: remove deny_redirect, or set unauthenticated to redirect or leave it out", at))
	}
	if len(r.DenyRedirect) > MaxDenyRedirect {
		errs = append(errs, fmt.Errorf("%s: deny_redirect: at most %d header matchers", at, MaxDenyRedirect))
	}
	for i, m := range r.DenyRedirect {
		if err := m.validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: deny_redirect[%d]: %w", at, i, err))
		}
	}
	return errs
}

// compileDenyRedirect returns a copy of the route's matchers with their expressions compiled. A matcher that does not compile is
// kept as it is, for Validate to refuse, and never matches.
func (r Route) compileDenyRedirect() []HeaderMatch {
	if len(r.DenyRedirect) == 0 {
		return nil
	}
	out := make([]HeaderMatch, 0, len(r.DenyRedirect))
	for _, m := range r.DenyRedirect {
		if c, err := m.compile(); err == nil {
			m = c
		}
		out = append(out, m)
	}
	return out
}
