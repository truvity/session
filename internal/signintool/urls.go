package signintool

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// loopback says whether a host is this machine by its name alone: "localhost" or a loopback address. A name that only
// resolves to it does not count.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// secure says whether what is sent to u stays private: https, or plain http on the loopback.
func secure(u *url.URL) bool {
	if u.Host == "" || u.User != nil {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && loopback(u.Hostname()))
}

// originOf is scheme://host:port of u, the default port written out.
func originOf(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// onOrigin checks that target may be sent a secret that belongs to base: it is secure and on base's origin.
func onOrigin(base, target string) error {
	b, err := url.Parse(base)
	if err != nil || !secure(b) {
		return errors.New("an issuer's address is https, or http on the loopback")
	}
	t, err := url.Parse(target)
	if err != nil || !secure(t) || originOf(t) != originOf(b) {
		where := "an address that cannot be read"
		if err == nil {
			where = t.Scheme + "://" + t.Host
		}
		return errors.New("not on the issuer's origin " + originOf(b) + ": " + where)
	}
	return nil
}

// checkPath refuses a path that, appended to the site's origin, could name another host.
func checkPath(p string) error {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, `\`) {
		return errors.New(`a path that starts with one / and has no \`)
	}
	return nil
}

// checkBase is an address of the product file that is sent a credential.
func checkBase(s string) error {
	u, err := url.Parse(s)
	if err != nil || !secure(u) || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("an https address, or http on the loopback, with no user, query or fragment")
	}
	return nil
}
