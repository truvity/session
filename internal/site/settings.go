package site

import (
	"fmt"
	"net/url"
	"slices"

	"github.com/truvity/session/core"
)

// The small settings of decision 0041, the ones Envoy Gateway's oidc and jwt filters have and the site file lacked: the resource
// indicators and the endpoint overrides of an issuer, the post-logout redirect of the site, the header matchers of a route's
// redirect, and the list form of a bearer audience (the last is in RouteBearer). Their types and their checks are here, so that
// site.go changes by a field and a call each.

// Endpoints overrides endpoints of an issuer's discovery document (decision 0041; Envoy Gateway's provider.authorizationEndpoint,
// tokenEndpoint and endSessionEndpoint). An endpoint left out is the discovery's. The issuer's discovery is read in every case.
type Endpoints struct {
	Authorization string `yaml:"authorization"`
	Token         string `yaml:"token"`
	EndSession    string `yaml:"end_session"`
}

// DenyRedirect holds the header matchers of a route (Envoy Gateway's oidc.denyRedirect): a request one of them matches gets the
// 401 instead of the redirect to sign in.
type DenyRedirect struct {
	Headers []HeaderMatch `yaml:"headers"`
}

// HeaderMatch matches one header: its name and exactly one of exact, prefix, suffix and regex.
type HeaderMatch struct {
	Name   string `yaml:"name"`
	Exact  string `yaml:"exact"`
	Prefix string `yaml:"prefix"`
	Suffix string `yaml:"suffix"`
	Regex  string `yaml:"regex"`
}

// maxResources is the most resource indicators an issuer's entry has.
const maxResources = 8

// checkIssuerSettings checks the small settings of an issuer's entry.
func checkIssuerSettings(at string, is Issuer) []error {
	var errs []error
	for name, v := range map[string]string{"authorization": is.Endpoints.Authorization, "token": is.Endpoints.Token,
		"end_session": is.Endpoints.EndSession} {
		if v == "" {
			continue
		}
		if u, err := url.Parse(v); err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" || u.User != nil {
			errs = append(errs, fmt.Errorf("%s.endpoints.%s %q: an https URL", at, name, v))
		}
	}
	if len(is.Resources) > maxResources {
		errs = append(errs, fmt.Errorf("%s.resources: at most %d", at, maxResources))
	}
	for i, r := range is.Resources {
		// RFC 8707 section 2: an absolute URI with no fragment. https only: a resource names an API the caller will send tokens to.
		if u, err := url.Parse(r); err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" || u.User != nil || len(r) > 256 {
			errs = append(errs, fmt.Errorf("%s.resources[%d] %q: an https URL with no fragment, at most 256 characters (RFC 8707)", at, i, r))
		}
		if slices.Index(is.Resources, r) != i {
			errs = append(errs, fmt.Errorf("%s.resources[%d] %q: listed twice", at, i, r))
		}
	}
	return errs
}

// matchers turns the file's header matchers into the core's.
func (d *DenyRedirect) matchers() []core.HeaderMatch {
	if d == nil {
		return nil
	}
	out := make([]core.HeaderMatch, 0, len(d.Headers))
	for _, h := range d.Headers {
		out = append(out, core.HeaderMatch{Name: h.Name, Exact: h.Exact, Prefix: h.Prefix, Suffix: h.Suffix, Regex: h.Regex})
	}
	return out
}

// PostLogoutRedirect is the site's post-logout redirect setting: empty (the site's root), core.PostLogoutNone, a path of the site
// or an https URL.
func (f *File) PostLogoutRedirect() string { return f.SignIn.PostLogoutRedirect }

// checkPostLogoutRedirect checks the setting; the result is nil or the problem.
func (f *File) checkPostLogoutRedirect() error {
	if err := core.CheckPostLogoutRedirect(f.SignIn.PostLogoutRedirect); err != nil {
		return fmt.Errorf("signin.post_logout_redirect: %w", err)
	}
	return nil
}
