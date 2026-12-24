package signintool

import (
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// The results of a check. BLOCKED is a check that could not run; it is never a pass.
const (
	Pass    = "PASS"
	Fail    = "FAIL"
	Blocked = "BLOCKED"
)

// Report prints each check as it ends and counts the results.
type Report struct {
	w       io.Writer
	secrets []string
	// declared are the checks the product file says it cannot run, with the reason.
	declared map[string]string

	Results map[string]string
	order   []string
}

// NewReport is a report on w. secrets are removed from every line.
func NewReport(w io.Writer, declared map[string]string, secrets ...string) *Report {
	return &Report{w: w, declared: declared, secrets: secrets, Results: map[string]string{}}
}

func (r *Report) line(result, name, detail string) {
	r.Results[name] = result
	r.order = append(r.order, name)
	if detail != "" {
		detail = "  (" + Redact(detail, r.secrets...) + ")"
	}
	_, _ = fmt.Fprintf(r.w, "%-7s %s%s\n", result, name, detail)
}

// Run runs one check: nil is PASS, errBlocked is BLOCKED, any other error is FAIL. It answers whether it passed. A check the
// product file declares blocked does not run.
func (r *Report) Run(name string, check func() error) bool {
	if reason, ok := r.declared[name]; ok {
		r.line(Blocked, name, "declared: "+reason)
		return false
	}
	err := check()
	switch e := err.(type) { //nolint:errorlint // a check returns blocked bare
	case nil:
		r.line(Pass, name, "")
		return true
	case blocked:
		r.line(Blocked, name, string(e))
	default:
		r.line(Fail, name, err.Error())
	}
	return false
}

// blocked is the error of a check that cannot run.
type blocked string

func (b blocked) Error() string { return string(b) }

// Code is the exit status: 1 when a check failed, 2 when one was blocked without the product file declaring it or none
// passed, 0 otherwise.
func (r *Report) Code() int {
	code, passed := 0, false
	for _, name := range r.order {
		switch r.Results[name] {
		case Pass:
			passed = true
		case Fail:
			return 1
		case Blocked:
			if _, ok := r.declared[name]; !ok {
				code = 2
			}
		}
	}
	if !passed {
		return 2
	}
	return code
}

// Summary prints the counts.
func (r *Report) Summary() {
	count := func(result string) int {
		return len(slices.DeleteFunc(slices.Clone(r.order), func(n string) bool { return r.Results[n] != result }))
	}
	_, _ = fmt.Fprintf(r.w, "%d passed, %d failed, %d blocked\n", count(Pass), count(Fail), count(Blocked))
}

var (
	// A URL's query and fragment carry one-time values: codes, states, request URIs, token hints.
	queryPattern = regexp.MustCompile(`(https?://[^\s"'?#]*|/[^\s"'?#]*)[?#][^\s"']*`)
	// A JWS or a JWE.
	tokenPattern = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]*){2,4}`)
	// A cookie of session.
	cookiePattern = regexp.MustCompile(`(__Host-[A-Za-z0-9_-]+=)[^;\s"']+`)
)

// Redact removes from s what a public log must not hold: queries and fragments of addresses, tokens, session cookies and the
// secrets given.
func Redact(s string, secrets ...string) string {
	s = queryPattern.ReplaceAllString(s, "$1?[redacted]")
	s = tokenPattern.ReplaceAllString(s, "[token]")
	s = cookiePattern.ReplaceAllString(s, "$1[redacted]")
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[secret]")
		}
	}
	return s
}
