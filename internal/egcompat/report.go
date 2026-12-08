package egcompat

import (
	"fmt"
	"strings"
)

// Outcome says what became of one field of the policy.
type Outcome string

// The outcomes. A line of the report has exactly one.
const (
	// Carried: the same setting in session, and the behaviour a person sees is the same.
	Carried Outcome = "carried"
	// Mapped: carried to a session setting whose behaviour differs in a way the line says.
	Mapped Outcome = "mapped"
	// NotCarried: nothing of session answers it, on purpose or by default; the line says why, and what to do.
	NotCarried Outcome = "not carried"
	// Refused: a field of level 2 (decision 0041). It is never guessed at; the rest is still written.
	Refused Outcome = "refused"
	// Open: a setting the record lists that is not built yet.
	Open Outcome = "open"
	// Note: not a field: a default the generator chose, or a thing to do.
	Note Outcome = "note"
)

// Line is one line of the report.
type Line struct {
	Outcome Outcome
	Field   string
	Why     string
	Record  string
}

// Report is the lines in the order of the policy's fields.
type Report struct {
	Lines []Line
	// NoLogin says that every issuer of the site is verify-only: nobody signs in, so the notes of a sign-in do not apply.
	NoLogin bool
}

func (r *Report) add(o Outcome, field, why, record string) {
	r.Lines = append(r.Lines, Line{o, field, why, record})
}

// Count says how many lines have the outcome.
func (r *Report) Count(o Outcome) (n int) {
	for _, l := range r.Lines {
		if l.Outcome == o {
			n++
		}
	}
	return n
}

// rest reports every key of the object that nothing read.
func (r *Report) rest(o *obj, what string) {
	for _, p := range o.rest() {
		r.add(NotCarried, p, "not a field this generator knows"+what+"; nothing of it is carried over, and nothing is guessed", "0041")
	}
}

// The records the report cites.
const (
	rec0001 = "0001"
	rec0004 = "0004"
	rec0005 = "0005"
	rec0006 = "0006"
	rec0011 = "0011"
	rec0015 = "0015"
	rec0016 = "0016"
	rec0031 = "0031"
	rec0033 = "0033"
	rec0034 = "0034"
	rec0040 = "0040"
	rec0041 = "0041"
)

// Markdown renders the report: the lines grouped by outcome, refusals first, then what stays different after the move.
func (r *Report) Markdown(policy string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Report: SecurityPolicy %s\n\n", policy)
	fmt.Fprintf(&b, "Every field of the policy has a line. Records are cited by number: they are in docs/decisions of the session repository, and 0041 sets what \"drop-in\" promises.\n\n")
	fmt.Fprintf(&b, "%d carried, %d mapped with a difference, %d not carried, %d refused (level 2), %d open (a setting not built yet), %d notes.\n\n",
		r.Count(Carried), r.Count(Mapped), r.Count(NotCarried), r.Count(Refused), r.Count(Open), r.Count(Note))
	for _, g := range []struct {
		o     Outcome
		title string
	}{
		{Refused, "Refused: level 2, which breaks 0001 and 0005"},
		{NotCarried, "Not carried"},
		{Open, "Open: settings 0041 lists that are not built yet"},
		{Mapped, "Carried with a difference"},
		{Carried, "Carried"},
		{Note, "Notes and things to do"},
	} {
		var lines []Line
		for _, l := range r.Lines {
			if l.Outcome == g.o {
				lines = append(lines, l)
			}
		}
		if len(lines) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s\n\n", g.title)
		for _, l := range lines {
			fmt.Fprintf(&b, "- `%s`: %s", l.Field, l.Why)
			if l.Record != "" {
				fmt.Fprintf(&b, " (%s)", citeRecords(l.Record))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	if r.NoLogin {
		b.WriteString(staysDifferentNoLogin)
	} else {
		b.WriteString(staysDifferent)
	}
	return b.String()
}

func citeRecords(s string) string {
	parts := strings.Split(s, ",")
	for i, p := range parts {
		parts[i] = "record " + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}

// staysDifferent is the migration note of 0041, which holds whatever the policy says: what a person or an app still has to change.
const staysDifferent = `## What stays different after the move

These hold for every policy; they are not gaps of the generator (record 0041, "what stays different after the generator").

- The client is registered again at the issuer with session's key set and private_key_jwt, in place of the client secret (records 0005, 0033). See client-registration.txt.
- The callback is https://<host>/_session/callback and the logout is POST /_session/logout. There is no /oauth2/callback alias and no /logout alias (record 0041, the design-owner defaults).
- A front-end sends X-Requested-With: XMLHttpRequest on every state-changing request (record 0015).
- The tokens are never in cookies: one sealed session cookie (__Host-<site>) replaces Envoy Gateway's token cookies (records 0004, 0006).
- An app that read the sign-in token in Authorization moves to an exchange route or to the signed identity header X-Session-Identity (records 0016, 0035, 0041).
`

// staysDifferentNoLogin is the same note for a site whose issuers are all verify-only (the policy has no oidc): there is no sign-in to
// move, so there is no client, no callback and no cookie, and what is left is the bearer.
const staysDifferentNoLogin = `## What stays different after the move

These hold for every policy; they are not gaps of the generator (record 0041, "what stays different after the generator").

- Every issuer of this site is verify-only (login: false): nobody signs in, so there is no client to register, no callback, no logout, no cookie and no client-assertion key set (records 0040, 0041). See client-registration.txt.
- The routes take a bearer only: Authorization: Bearer <token> from an issuer of the site, with the aud the route names. A token in a query parameter or a cookie is not read (record 0040).
- A policy with claimToHeaders gets route mode identity-header: the upstream reads the claims in X-Session-Identity, a JWS signed by session, in place of one header for each claim (records 0016, 0035).
`
