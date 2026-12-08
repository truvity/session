package core

import (
	"fmt"
	"net/url"
	"strings"
)

// The post-logout redirect of a site (decision 0041, the small settings): where the issuer sends the browser after its end-session,
// the post_logout_redirect_uri of OpenID Connect RP-Initiated Logout. It is Envoy Gateway's oidc.postLogoutRedirect. Unset it is the
// site's root, as before.

// PostLogoutNone is the setting that sends no post_logout_redirect_uri: the issuer decides where the person lands.
const PostLogoutNone = "none"

const maxPostLogoutRedirect = 2048

// CheckPostLogoutRedirect says whether s is a setting the site file may hold: empty (the site's root), "none", a path of the site
// (starts with one /), or an absolute https URL with no fragment and no user information. The address must also be registered at
// the issuer for the client; that is the issuer's check.
func CheckPostLogoutRedirect(s string) error {
	switch {
	case s == "" || s == PostLogoutNone:
		return nil
	case len(s) > maxPostLogoutRedirect:
		return fmt.Errorf("at most %d characters", maxPostLogoutRedirect)
	case strings.ContainsAny(s, " \t\r\n\\") || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return fmt.Errorf("%q: no white space, control character or backslash", s)
	case strings.HasPrefix(s, "/"):
		if strings.HasPrefix(s, "//") || strings.Contains(s, "#") {
			return fmt.Errorf("%q: a path of the site: one / at the start and no fragment", s)
		}
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(s, "#") {
		return fmt.Errorf("%q: %q, a path of the site, or an https URL with no fragment and no user information", s, PostLogoutNone)
	}
	return nil
}

// PostLogoutTarget resolves the setting for the site at origin (https://<host>): param is the post_logout_redirect_uri to send, or
// "" to send none; landing is where the browser goes when the issuer has no end-session endpoint to carry it.
func PostLogoutTarget(origin, setting string) (param, landing string) {
	switch {
	case setting == "":
		return origin + "/", origin + "/"
	case setting == PostLogoutNone:
		return "", origin + "/"
	case strings.HasPrefix(setting, "/"):
		return origin + setting, origin + setting
	}
	return setting, setting
}
