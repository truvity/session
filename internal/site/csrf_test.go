package site_test

import (
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/site"
)

const formsRoute = `  - name: forms
    match: { prefix: /forms/ }
    mode: session
    csrf: same-origin
`

// A route's csrf is read from the site file (decision 0049): same-origin and header are accepted, a route without the key is
// the default, and only the route that says it has it.
func TestRouteCSRF(t *testing.T) {
	for _, mode := range []string{"session", "exchange\n    audience: billing", "identity-header"} {
		text := bearerFile(strings.Replace(formsRoute, "mode: session", "mode: "+mode, 1))
		f, err := site.Parse([]byte(text))
		if err != nil {
			t.Fatalf("mode %s: %v", mode, err)
		}
		r, err := f.Rules()
		if err != nil {
			t.Fatal(err)
		}
		if r.Routes[0].Name != "forms" || r.Routes[0].CSRF != core.CSRFModeSameOrigin {
			t.Fatalf("mode %s: %+v", mode, r.Routes[0])
		}
		for _, rt := range r.Routes[1:] {
			if rt.CSRF != "" {
				t.Fatalf("a route without the key has csrf %q: %+v", rt.CSRF, rt)
			}
		}
	}
	f, err := site.Parse([]byte(bearerFile(strings.Replace(formsRoute, "same-origin", "header", 1))))
	if err != nil {
		t.Fatalf("csrf: header: %v", err)
	}
	if r, _ := f.Rules(); r.Routes[0].CSRF != core.CSRFModeHeader {
		t.Fatalf("%+v", r.Routes[0])
	}
	// A route that takes both callers has a cookie path.
	both := strings.Replace(bothRoute, "    callers: both\n", "    callers: both\n    csrf: same-origin\n", 1)
	if _, err := site.Parse([]byte(bearerFile(both))); err != nil {
		t.Fatalf("callers both: %v", err)
	}
}

func TestBadCSRFSettingsAreRefused(t *testing.T) {
	cases := map[string]string{
		"an unknown value":     bearerFile(strings.Replace(formsRoute, "same-origin", "none", 1)),
		"a boolean":            bearerFile(strings.Replace(formsRoute, "same-origin", "false", 1)),
		"another spelling":     bearerFile(strings.Replace(formsRoute, "same-origin", "same_origin", 1)),
		"same-site":            bearerFile(strings.Replace(formsRoute, "same-origin", "same-site", 1)),
		"a public route":       bearerFile(strings.Replace(formsRoute, "mode: session", "mode: public", 1)),
		"a route for bearers":  bearerFile(strings.Replace(bothRoute, "callers: both", "callers: bearer\n    csrf: same-origin", 1)),
		"a list":               bearerFile(strings.Replace(formsRoute, "same-origin", "[same-origin]", 1)),
		"the key twice":        bearerFile(formsRoute + "    csrf: header\n"),
		"the old name, a flag": bearerFile(strings.Replace(formsRoute, "csrf: same-origin", "csrf_header: false", 1)),
	}
	for name, text := range cases {
		_, err := site.Parse([]byte(text))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if name == "a public route" || name == "a route for bearers" || name == "an unknown value" {
			if !strings.Contains(err.Error(), "csrf") {
				t.Errorf("%s: the error does not name the setting: %v", name, err)
			}
		}
	}
}

// A file without the key is what it was: no route has a csrf mode.
func TestAFileWithoutCSRFIsUnchanged(t *testing.T) {
	f, err := site.Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := f.Rules()
	for _, rt := range r.Routes {
		if rt.CSRF != "" {
			t.Fatalf("%+v", rt)
		}
	}
}
