// Package site reads a site file: one YAML document per site (design section 10), decoded strictly. An unknown key, a
// duplicate key, a second document or a value the check cannot serve is refused with every problem named.
package site

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/truvity/session/core"
)

// File is the site file as written.
type File struct {
	Site string `yaml:"site"`
	Host string `yaml:"host"`
	// Issuers are the site's issuers, one or more (decision 0034). With one, the sign-in goes to it at once; with several, the
	// person picks one on the sign-in page.
	Issuers []Issuer `yaml:"issuers"`
	SignIn  SignIn   `yaml:"signin"`
	Session Session  `yaml:"session"`
	Policy  *Policy  `yaml:"policy"`
	// ErrorPage names a document of the source port: the HTML page a navigation gets when the issuer refuses the exchange of
	// its route. Empty is the built-in page.
	ErrorPage string  `yaml:"error_page"`
	Routes    []Route `yaml:"routes"`
	// EmailHeader names a plain, unsigned request header that carries the person's email to the upstream (decision 0057).
	// Empty, the default, sends none.
	EmailHeader string `yaml:"email_header"`

	// The keys of one issuer before decision 0034, decoded only to name the move when a file still has them.
	OldIssuer any `yaml:"issuer"`
	OldClient any `yaml:"client"`
	OldScopes any `yaml:"scopes"`
}

// Issuer is one issuer of the site and, unless it is verify-only, the site's client at it.
type Issuer struct {
	// ID names the issuer in the site: ?issuer=<id> of the sign-in paths, and the remembered choice. 1 to 32 lower-case letters,
	// digits and '-'.
	ID string `yaml:"id"`
	// Login says whether people sign in at the issuer: true (the default when the key is absent) or false, a verify-only issuer
	// (decision 0040) that only vouches for bearer tokens. A verify-only issuer has an id, an issuer and bearer settings, and no
	// label, client or scopes: it is not on the sign-in page, and the site has no client at it.
	Login *bool `yaml:"login"`
	// Label is what the sign-in page shows: "Sign in with <label>".
	Label string `yaml:"label"`
	// Issuer is the issuer identifier, an https URL; its discovery document is <issuer>/.well-known/openid-configuration.
	Issuer string   `yaml:"issuer"`
	Client Client   `yaml:"client"`
	Scopes []string `yaml:"scopes"`
	// Bearer holds what this issuer's access tokens look like to a route that takes a bearer (decision 0040).
	Bearer IssuerBearer `yaml:"bearer"`
	// Resources are the RFC 8707 resource indicators of the sign-in: each goes as resource= on the authorization request and on the
	// redeeming of the code, for an issuer that binds the audience of the access token to the resource (decision 0041).
	Resources []string `yaml:"resources"`
	// Endpoints overrides endpoints of the issuer's discovery document (decision 0041).
	Endpoints Endpoints `yaml:"endpoints"`
}

// CanLogin says that people sign in at the issuer: it is not verify-only.
func (i Issuer) CanLogin() bool { return i.Login == nil || *i.Login }

// HasLoginIssuer says that the site has an issuer people sign in at.
func (f *File) HasLoginIssuer() bool {
	for _, is := range f.Issuers {
		if is.CanLogin() {
			return true
		}
	}
	return false
}

// IssuerBearer is the issuer's settings for bearer callers: the typ of its access tokens, and whether each accepted one is audited.
type IssuerBearer struct {
	// Typ is the typ of the JWS header of the issuer's access tokens: at+jwt (RFC 9068, the default) or JWT, for an issuer that
	// does not use RFC 9068, such as sluis v1.
	Typ string `yaml:"typ"`
	// Audit is "accepted" to write an audit record for each bearer of this issuer that session accepts (decision 0040, for an issuer
	// whose mints are not in the installation's audit). Unset, the default, writes none: an accepted bearer is a metric.
	Audit string `yaml:"audit"`
}

// SignIn holds the settings of the sign-in page.
type SignIn struct {
	// RememberChoice, when set, keeps the issuer a person signed in with in a cookie for that long, and the next sign-in that
	// names no issuer goes to it without the page. Unset (the default) remembers nothing.
	RememberChoice string `yaml:"remember_choice"`
	// PostLogoutRedirect is where the issuer sends the browser after its end-session (decision 0041): a path of the site, an https
	// URL, or "none" for no post_logout_redirect_uri. Unset is the site's root.
	PostLogoutRedirect string `yaml:"post_logout_redirect"`
}

// Client is the site's client at the issuer. Its key is the key port's purpose client-assertion; which key driver holds it is a
// start-up setting, not part of the site file (design section 10).
type Client struct {
	ID   string `yaml:"id"`
	Auth string `yaml:"auth"`
	// PAR is whether the sign-in at this issuer uses a pushed authorization request (RFC 9126, S3): "required" (the default,
	// also when empty) or "unavailable", for an issuer that has no PAR endpoint, such as sluis v1 (decision 0033). With
	// "unavailable" the authorization request goes on the browser's URL; session refuses to start when the issuer's discovery
	// does offer PAR, so the setting never turns PAR off at an issuer that has it.
	PAR string `yaml:"par"`
}

// The values of client.par.
const (
	PARRequired    = "required"
	PARUnavailable = "unavailable"
)

// WithoutPAR reports that the client signs in at its issuer without a pushed authorization request.
func (c Client) WithoutPAR() bool { return c.PAR == PARUnavailable }

// Session holds the lifetimes.
type Session struct {
	Idle string `yaml:"idle"`
	Max  string `yaml:"max"`
	// PersistentCookie gives the session cookie an end date, max after the sign-in (decision 0062). Off by default.
	PersistentCookie bool `yaml:"persistent_cookie"`
	// RefreshEveryRoute asks the issuer for new tokens when the sign-in token ends, on every route with a session (decision 0061).
	RefreshEveryRoute bool `yaml:"refresh_every_route"`
}

// Policy names the policy, a plain Cedar bundle document of the source port: the JSON object of a schema and the policies, with no
// signature and no key to pin (decision 0051). Without it the route table decides alone.
type Policy struct {
	// Document is the name of the policy document in the source port (a file driver serves it as <name>.jws, whatever it holds).
	Document string `yaml:"document"`

	// The keys of the signed bundle before decision 0051, decoded only to refuse them with a message that names the move.
	OldBundle    yaml.Node `yaml:"bundle"`
	OldVerifyKey yaml.Node `yaml:"verify_key"`
}

// Route is one row of the route table.
type Route struct {
	Name            string `yaml:"name"`
	Match           Match  `yaml:"match"`
	Mode            string `yaml:"mode"`
	Unauthenticated string `yaml:"unauthenticated"`
	// Audience is the API audience of mode exchange, and the aud of the identity header of mode identity-header.
	Audience string `yaml:"audience"`
	// Callers is who may call the route (decision 0040): browser (the default), bearer or both.
	Callers string `yaml:"callers"`
	// Bearer is what a bearer must be for this route; required with callers bearer or both, and refused without them.
	Bearer *RouteBearer `yaml:"bearer"`
	// DenyRedirect are header matchers: a request one of them matches gets the 401 where the route would send it to sign in
	// (decision 0041).
	DenyRedirect *DenyRedirect `yaml:"deny_redirect"`
	// CSRF is the route's CSRF rule on the cookie path (decision 0049): header (the default) or same-origin, which keeps the
	// Origin and Sec-Fetch-Site checks and drops the custom header, for an upstream that has forms of its own.
	CSRF string `yaml:"csrf"`
}

// RouteBearer is a route's bearer settings (decision 0040).
type RouteBearer struct {
	// Audience is what the token's aud must contain: a declared exchange client of the issuer, or the exact https resource URL.
	// The site file is refused when it equals the client id of any of the site's issuers.
	Audience string `yaml:"audience"`
	// Audiences is the list form of Audience (decision 0041): the token's aud must contain one of them. Set one of the two.
	Audiences []string `yaml:"audiences"`
	// MaxTTL is the cap on the token's exp - iat: a duration of at most 15m, which is also the default.
	MaxTTL string `yaml:"max_ttl"`
	// Scopes are advertised in the route's protected resource metadata and in its challenge (decision 0058); never checked.
	Scopes []string `yaml:"scopes"`
	// Clients are the only clients whose tokens the route takes (decision 0058): exact client ids, a Client ID Metadata
	// Document's URL or a plain id. A node, so that a key with no value, which would read as no list, is refused as an empty one.
	Clients yaml.Node `yaml:"clients"`
	// Issuers are the ids of the only issuers whose tokens the route takes and whose identifiers its metadata lists
	// (decision 0058). A node for the same reason as Clients.
	Issuers yaml.Node `yaml:"issuers"`
	// Delegation lets a route of mode exchange take a bearer, by a delegated exchange (decision 0058).
	Delegation bool `yaml:"delegation"`
}

// list reads a key that is a list and that must not read as absent when it is there with no value: nil when the key is left out,
// else a list, which the rules refuse when it is empty.
func list(n yaml.Node) ([]string, error) {
	if n.IsZero() {
		return nil, nil
	}
	out := []string{}
	err := n.Decode(&out)
	if out == nil {
		out = []string{}
	}
	return out, err
}

// Match is a route's path match: one of prefix and exact.
type Match struct {
	Prefix string `yaml:"prefix"`
	Exact  string `yaml:"exact"`
}

// Parse decodes and checks a site file.
func Parse(b []byte) (*File, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("site file: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("site file: one YAML document only")
	}
	if _, err := f.Rules(); err != nil {
		return nil, err
	}
	return &f, nil
}

func duration(name, s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s %q: a positive duration such as 30m or 8h", name, s)
	}
	return d, nil
}

// Remember is the lifetime of the remembered choice of issuer; 0 remembers nothing.
func (f *File) Remember() time.Duration {
	d, err := duration("signin.remember_choice", f.SignIn.RememberChoice, 0)
	if err != nil {
		return 0
	}
	return d
}

// checkIssuers checks the issuers: one or more, each id and issuer identifier once; each issuer that people sign in at with its
// label, client and scopes, and each verify-only issuer (login: false) with none of them, and with no resources or endpoints.
func (f *File) checkIssuers() []error {
	var errs []error
	if f.OldIssuer != nil || f.OldClient != nil || f.OldScopes != nil {
		errs = append(errs, errors.New("issuer, client and scopes: moved into an entry of issuers (decision 0034)"))
	}
	if len(f.Issuers) == 0 {
		errs = append(errs, errors.New("issuers: at least one issuer"))
	}
	ids, urls := map[string]bool{}, map[string]bool{}
	for i, is := range f.Issuers {
		at := fmt.Sprintf("issuers[%d]", i)
		if !core.ValidSiteName(is.ID) {
			errs = append(errs, fmt.Errorf("%s.id %q: 1 to 32 lower-case letters, digits and '-'", at, is.ID))
		}
		if ids[is.ID] {
			errs = append(errs, fmt.Errorf("%s.id %q: used twice", at, is.ID))
		}
		ids[is.ID] = true
		if is.CanLogin() && (strings.TrimSpace(is.Label) == "" || len(is.Label) > 64) {
			errs = append(errs, fmt.Errorf("%s.label: the name the sign-in page shows, at most 64 characters", at))
		}
		if u, err := url.Parse(is.Issuer); err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			// An issuer on plain HTTP is accepted only on the loopback, for tests against a local Keycloak.
			if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
				errs = append(errs, fmt.Errorf("%s.issuer %q: an https URL", at, is.Issuer))
			}
		}
		if urls[is.Issuer] {
			errs = append(errs, fmt.Errorf("%s.issuer %q: used twice", at, is.Issuer))
		}
		urls[is.Issuer] = true
		if !is.CanLogin() {
			errs = append(errs, verifyOnlyErrors(at, is)...)
			continue
		}
		if is.Client.ID == "" {
			errs = append(errs, fmt.Errorf("%s.client.id: required", at))
		}
		if is.Client.Auth != "private_key_jwt" {
			errs = append(errs, fmt.Errorf("%s.client.auth %q: private_key_jwt (S3)", at, is.Client.Auth))
		}
		if is.Client.PAR != "" && is.Client.PAR != PARRequired && is.Client.PAR != PARUnavailable {
			errs = append(errs, fmt.Errorf("%s.client.par %q: %s (the default) or %s (decision 0033)", at, is.Client.PAR,
				PARRequired, PARUnavailable))
		}
		if !slices.Contains(is.Scopes, "openid") {
			errs = append(errs, fmt.Errorf("%s.scopes: must include openid", at))
		}
		errs = append(errs, checkIssuerSettings(at, is)...)
	}
	return errs
}

// verifyOnlyErrors are what is wrong with the entry of a verify-only issuer (login: false): it is only there to vouch for bearer
// tokens, so a client, scopes, a label, resources or endpoints is a setting for a sign-in that never happens (decision 0040).
func verifyOnlyErrors(at string, is Issuer) []error {
	var errs []error
	if is.Client != (Client{}) {
		errs = append(errs, fmt.Errorf("%s.client: not allowed with login: false; a verify-only issuer has no client "+
			"(remove it, or remove login: false to sign people in at the issuer)", at))
	}
	if len(is.Scopes) > 0 {
		errs = append(errs, fmt.Errorf("%s.scopes: not allowed with login: false; nobody signs in at a verify-only issuer", at))
	}
	if is.Label != "" {
		errs = append(errs, fmt.Errorf("%s.label: not allowed with login: false; a verify-only issuer is not on the sign-in page", at))
	}
	if len(is.Resources) > 0 {
		errs = append(errs, fmt.Errorf("%s.resources: not allowed with login: false; they are sent on the authorization request of a "+
			"sign-in, and nobody signs in at a verify-only issuer", at))
	}
	if is.Endpoints != (Endpoints{}) {
		errs = append(errs, fmt.Errorf("%s.endpoints: not allowed with login: false; they replace the endpoints of a sign-in, and a "+
			"verify-only issuer's discovery is read for its jwks_uri alone", at))
	}
	return errs
}

// Rules turns the file into the core's rules, and checks what the core does not: the issuers, their clients and scopes.
func (f *File) Rules() (core.Rules, error) {
	var errs []error
	idle, err := duration("session.idle", f.Session.Idle, core.DefaultIdle)
	errs = append(errs, err)
	maxLife, err := duration("session.max", f.Session.Max, core.DefaultMax)
	errs = append(errs, err)
	_, err = duration("signin.remember_choice", f.SignIn.RememberChoice, 0)
	errs = append(errs, err)
	errs = append(errs, f.checkIssuers()...)
	if err := f.checkPostLogoutRedirect(); err != nil {
		errs = append(errs, err)
	}
	if f.Policy != nil {
		switch {
		case !f.Policy.OldBundle.IsZero() || !f.Policy.OldVerifyKey.IsZero():
			errs = append(errs, errors.New("policy.bundle and policy.verify_key: removed: the policy is unsigned now, a plain Cedar bundle "+
				"document with no key to pin (decision 0051); name the document with policy.document and drop verify_key"))
		case f.Policy.Document == "":
			errs = append(errs, errors.New("policy.document: the name of the plain Cedar bundle document"))
		}
	}
	if f.ErrorPage != "" && (f.ErrorPage == "site" || (f.Policy != nil && f.ErrorPage == f.Policy.Document)) {
		errs = append(errs, fmt.Errorf("error_page %q: a document of its own", f.ErrorPage))
	}
	if err := core.CheckEmailHeader(f.EmailHeader); err != nil {
		errs = append(errs, fmt.Errorf("email_header: %w", err))
	}
	r := core.Rules{Site: f.Site, Host: f.Host, Idle: idle, Max: maxLife, EmailHeader: f.EmailHeader,
		PersistentCookie: f.Session.PersistentCookie, RefreshEveryRoute: f.Session.RefreshEveryRoute}
	for _, is := range f.Issuers {
		r.Issuers = append(r.Issuers, core.SiteIssuer{ID: is.ID, Identifier: is.Issuer, BearerTyp: is.Bearer.Typ, BearerAudit: is.Bearer.Audit, VerifyOnly: !is.CanLogin()})
	}
	clients := map[string]bool{}
	for _, is := range f.Issuers {
		if is.Client.ID != "" {
			clients[is.Client.ID] = true
		}
	}
	for i, rt := range f.Routes {
		route := core.Route{Name: rt.Name, Prefix: rt.Match.Prefix, Exact: rt.Match.Exact,
			Mode: core.Mode(rt.Mode), Unauthenticated: core.Unauthenticated(rt.Unauthenticated), Audience: rt.Audience,
			Callers: core.Callers(rt.Callers), DenyRedirect: rt.DenyRedirect.matchers(), CSRF: core.CSRFMode(rt.CSRF)}
		if rt.Bearer != nil {
			at := fmt.Sprintf("routes[%d]", i)
			route.Bearer.Audience = rt.Bearer.Audience
			route.Bearer.Audiences = rt.Bearer.Audiences
			route.Bearer.Scopes = rt.Bearer.Scopes
			callers, err := list(rt.Bearer.Clients)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s.bearer.clients: a list of client ids: %w", at, err))
			}
			issuers, err := list(rt.Bearer.Issuers)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s.bearer.issuers: a list of issuer ids: %w", at, err))
			}
			route.Bearer.Clients, route.Bearer.Issuers, route.Bearer.Delegation = callers, issuers, rt.Bearer.Delegation
			ttl, err := duration(at+".bearer.max_ttl", rt.Bearer.MaxTTL, 0)
			errs = append(errs, err)
			route.Bearer.MaxTTL = ttl
			// A token whose audience is a sign-in client of the site is an ID token, or could pass for one: the route's audience is an
			// exchange client, never the client that signs people in (decision 0040).
			for _, a := range append([]string{rt.Bearer.Audience}, rt.Bearer.Audiences...) {
				if a != "" && clients[a] {
					errs = append(errs, fmt.Errorf("%s.bearer.audience %q: the client id of one of the site's issuers; "+
						"a bearer's audience is an exchange client of the issuer, never a sign-in client (decision 0040)", at, a))
				}
			}
		}
		r.Routes = append(r.Routes, route)
	}
	full := r.WithDefaults()
	if err := full.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return core.Rules{}, fmt.Errorf("site file: %w", err)
	}
	return r, nil
}

// HostOf reads the host of a site file that Parse refused, as far as the file can be read at all: the host a site that is not
// served answers 503 on (decision 0039, D4). Empty when there is none to read.
func HostOf(b []byte) string {
	var f struct {
		Host string `yaml:"host"`
	}
	_ = yaml.Unmarshal(b, &f)
	return f.Host
}

// Distinct refuses the site files of one installation when two of them name one site or one host, so that no request can reach the
// wrong one (decision 0039, D2 and D4). Hosts are compared as the installation compares them (core.NormalHost).
func Distinct(files []*File) error {
	var errs []error
	names, hosts := map[string]bool{}, map[string]bool{}
	for _, f := range files {
		if names[f.Site] {
			errs = append(errs, fmt.Errorf("the site %q is in two files", f.Site))
		}
		names[f.Site] = true
		h := core.NormalHost(f.Host)
		if hosts[h] {
			errs = append(errs, fmt.Errorf("the host %q is used by two sites", f.Host))
		}
		hosts[h] = true
	}
	return errors.Join(errs...)
}
