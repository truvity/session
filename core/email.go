package core

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The email header (decision 0057): a plain, unsigned request header with the signed-in person's email, for an upstream that
// cannot verify the identity header. A site names it, or has none. Because nothing signs it, the check's part is that a
// caller's own header never passes: the names below are removed on every allow answer of every site.

// wellKnownEmailHeaders are removed on every site, with the feature on or off: an upstream that once stood behind another
// proxy may still read one of them.
var wellKnownEmailHeaders = []string{"x-auth-request-email", "x-forwarded-email"}

const (
	maxEmailHeaderName = 64
	maxEmailValue      = 254
)

var emailHeaderName = regexp.MustCompile(`^x-[a-z0-9]+(-[a-z0-9]+)*$`)

// reservedHeaders start with x- and belong to the proxy, to session or to the check.
var reservedHeaders = []string{
	"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port", "x-original-uri", "x-original-method",
	"x-requested-with", "x-real-ip", "x-request-id",
}

// CheckEmailHeader says whether s may be the email header of a site: empty (none), or a lower-case x- header name that is not
// the proxy's or session's.
func CheckEmailHeader(s string) error {
	switch {
	case s == "":
		return nil
	case len(s) > maxEmailHeaderName || !emailHeaderName.MatchString(s):
		return fmt.Errorf("%q: a header name that starts with x-, of lower-case letters, digits and single '-', at most %d characters", s, maxEmailHeaderName)
	case strings.HasPrefix(s, "x-session-") || strings.HasPrefix(s, "x-envoy-") || slices.Contains(reservedHeaders, s):
		return fmt.Errorf("%q: a header of the proxy or of session", s)
	}
	return nil
}

// emailHeaders are the headers to remove for these names: each name, and its spelling with '_', which some application servers
// read as the same header.
func emailHeaders(names ...string) []string {
	var out []string
	for _, n := range append(append([]string(nil), wellKnownEmailHeaders...), names...) {
		if n == "" {
			continue
		}
		for _, h := range []string{n, strings.ReplaceAll(n, "-", "_")} {
			if !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
	}
	return out
}

// emailValue says whether s can go in a header as it is: visible ASCII only, so no line break, control character or space,
// and no longer than an address can be. Anything else is not sent.
func emailValue(s string) bool {
	if s == "" || len(s) > maxEmailValue {
		return false
	}
	for i := range len(s) {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// setEmail adds the site's email header to the headers an allow answer sets, when the site has one and the person has an email.
func (c *Core) setEmail(set map[string]string, email string) {
	if c.rules.EmailHeader != "" && emailValue(email) {
		set[c.rules.EmailHeader] = email
	}
}
