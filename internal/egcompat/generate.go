package egcompat

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/site"
)

// Options are what the manifests do not say, or what the person overrides.
type Options struct {
	// Site is the site's name (the cookie is __Host-<Site>); default: the SecurityPolicy's name.
	Site string
	// Host is the site's host; default: the first hostname of the HTTPRoute, else the host of oidc.redirectURL.
	Host string
	// ClientID is the site's client id at the issuer; default: oidc.clientID. It wins over the policy's: a move that keeps the old
	// client until it is over names a new one here. A policy that names its client by clientIDRef needs it, or gets session-<site>.
	// A policy with no oidc has no client: every issuer is verify-only, and the option is not used.
	ClientID string
	// NoPAR writes client.par: unavailable, for a sign-in issuer with no pushed authorization request endpoint (decision 0033).
	// Without it the site file asks for PAR, and session does not start at an issuer that has none.
	NoPAR bool
	// PolicyName picks one SecurityPolicy when the input has several.
	PolicyName string
	// SessionService is the name of session's Service in the cluster; default session.
	SessionService string
}

// The ports of session's Service, as examples/envoy-gateway/site.yaml has them.
const (
	sessionHTTPPort = 8080 // the sign-in paths and the metadata (--listen)
	sessionGRPCPort = 9001 // the check (--check-grpc)
)

// Result is what Generate made.
type Result struct {
	Site, Host string
	Policy     string // the SecurityPolicy's name
	Files      []File
	Report     *Report
}

// File is one file of the output.
type File struct {
	Name string
	Data []byte
}

// The names of the output files.
const (
	FileSite         = "site.yaml"
	FileExtAuth      = "extauth-securitypolicy.yaml"
	FileRoutes       = "session-routes.yaml"
	FileRegistration = "client-registration.txt"
	FileReport       = "report.md"
)

type issuerPlan struct {
	id, label, url, client string
	scopes, resources      []string
	authz, token, endSess  string
	login                  bool // from oidc: the issuer that signs people in; false is a verify-only issuer (login: false), which has no label, client, scopes, resources or endpoints
}

type headerMatch struct{ name, kind, value string }

type routeMatch struct{ prefix, exact string }

// plan is what the policy comes to, before it is written.
type plan struct {
	site, host, policy string
	issuers            []issuerPlan
	postLogout         string
	callers, mode      string
	redirect           bool
	deny               []headerMatch
	audiences          []string
	routes             []routeMatch
	oidcRedirect       string // the redirectURL as written, when it is a plain URL
	gateway            string // the Gateway the policy targets, when it targets one
	publicMetadata     bool   // the check sees the metadata path, and a public route lets it through
	noPAR              bool   // Options.NoPAR
}

var reTemplate = regexp.MustCompile(`^%REQ\(x-forwarded-proto\)%://%REQ\(:authority\)%(/.*)?$`)

// Generate turns the policy and its route into the files and the report.
func Generate(in *Input, o Options) (*Result, error) {
	pol, err := pick(in, o.PolicyName)
	if err != nil {
		return nil, err
	}
	rep := &Report{}
	spec := asObj("", pol.Body["spec"])
	if spec == nil {
		return nil, fmt.Errorf("SecurityPolicy %s: no spec", pol.Name)
	}
	oidc, jwt := spec.child("oidc"), spec.child("jwt")
	if oidc == nil && jwt == nil {
		return nil, fmt.Errorf("SecurityPolicy %s: neither spec.oidc nor spec.jwt: there is nothing to replace", pol.Name)
	}
	p := &plan{policy: pol.Name, noPAR: o.NoPAR && oidc != nil}

	// What the policy protects.
	targets := targetFields(spec)
	for _, k := range []string{"targetRef", "targetRefs", "targetSelectors", "mergeType"} {
		if _, ok := targets.raw[k]; ok {
			rep.add(Carried, k, "kept as written in the new policy: it is attached to what the old one was", "")
		}
	}
	route, routeNote := findRoute(in, targets, pol.Namespace)
	if routeNote != "" {
		rep.add(Note, "targetRefs", routeNote, "")
	}
	p.gateway = gatewayTarget(targets)

	if err := p.name(o, pol, route, oidc); err != nil {
		return nil, err
	}

	if oidc != nil {
		if iss, _ := oidc.child("provider").str("issuer"); !okIssuer(iss) {
			return nil, fmt.Errorf("oidc.provider.issuer %q: an https URL is needed (the issuer's discovery document is read from it)", iss)
		}
	}

	// The caller mode comes from how oidc and jwt meet.
	pass, _ := oidc.flag("passThroughAuthHeader")
	switch {
	case oidc != nil && jwt != nil && pass:
		p.callers = string(core.CallersBoth)
		rep.add(Mapped, "oidc.passThroughAuthHeader", "true with a jwt filter: the route takes a person's session or a caller's bearer, callers: both. A bearer that is presented is judged alone, and a bad one is a 401, never a redirect and never the cookie", rec0040)
	case oidc != nil:
		p.callers = string(core.CallersBrowser)
		switch {
		case jwt != nil:
			rep.add(Note, "oidc.passThroughAuthHeader", "false or unset with a jwt filter: Envoy Gateway's oidc filter still wants its own cookie on every request, so a caller's token never got in on its own; the route is callers: browser, and the jwt providers below are not carried. Set passThroughAuthHeader to true to get callers: both", rec0040)
		case pass:
			rep.add(NotCarried, "oidc.passThroughAuthHeader", "true without a jwt filter: it skips the oidc filter for a request with a token the jwt filter would read, and there is none; no effect, so callers: browser", rec0040)
		}
	default:
		p.callers = string(core.CallersBearer)
	}
	bearer := p.callers != string(core.CallersBrowser)

	var forwardID, claimHeaders bool
	if oidc != nil {
		forwardID = p.oidc(oidc, jwt, rep, o)
		p.redirect = true
	}
	if jwt != nil {
		if bearer {
			claimHeaders, err = p.jwt(jwt, rep)
			if err != nil {
				return nil, err
			}
		} else {
			rep.add(NotCarried, "jwt", "no route takes a bearer in the generated site (see oidc.passThroughAuthHeader), so the jwt providers verify nothing", rec0040)
			claimHeadersLost(jwt, rep)
		}
	}
	if oidc == nil && o.ClientID != "" {
		rep.add(Note, "--client-id", "not used: the policy has no oidc, so no issuer of the site is one people sign in at and none has a client", "0041")
	}
	p.mode = string(core.ModeSession)
	if forwardID || (bearer && claimHeaders) {
		p.mode = string(core.ModeIdentityHeader)
	}
	rep.rest(oidc, "")
	rep.rest(jwt, "")

	other, err := p.otherFields(spec, rep)
	if err != nil {
		return nil, err
	}
	rep.rest(spec, "")

	p.routes = routesOf(route, targets.sections(route), rep)
	p.finish(rep)
	rep.NoLogin = !p.hasLogin()

	res := &Result{Site: p.site, Host: p.host, Policy: pol.Name, Report: rep}
	siteYAML := p.siteYAML(pol.Name)
	if _, err := site.Parse(siteYAML); err != nil {
		return nil, fmt.Errorf("egcompat: the site file made does not pass the check (a bug of the generator, or a value it cannot carry): %w\n%s", err, siteYAML)
	}
	svc := cmpOr(o.SessionService, "session")
	res.Files = []File{
		{FileSite, siteYAML},
		{FileExtAuth, p.extAuthYAML(pol, targets, other, svc)},
		{FileRoutes, p.routesYAML(pol, route, svc)},
		{FileRegistration, p.registration()},
		{FileReport, []byte(rep.Markdown(pol.Name))},
	}
	return res, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// pick chooses the SecurityPolicy.
func pick(in *Input, name string) (*Doc, error) {
	if len(in.Policies) == 0 {
		return nil, errors.New("no SecurityPolicy in the input")
	}
	var names []string
	for _, d := range in.Policies {
		names = append(names, d.Name)
		if name != "" && d.Name == name {
			return d, nil
		}
	}
	switch {
	case name != "":
		return nil, fmt.Errorf("no SecurityPolicy named %q in the input (it has %s)", name, strings.Join(names, ", "))
	case len(in.Policies) > 1:
		return nil, fmt.Errorf("%d SecurityPolicies in the input (%s): name one with --name; one run makes one site, and several sites in one installation wait for record 0039", len(in.Policies), strings.Join(names, ", "))
	}
	return in.Policies[0], nil
}

// targetFields are the spec's keys that say what the policy is attached to; they go to the new policy as they are.
type targets struct {
	raw  map[string]any
	refs []map[string]any
}

func targetFields(spec *obj) targets {
	t := targets{raw: map[string]any{}}
	for _, k := range []string{"targetRef", "targetRefs", "targetSelectors", "mergeType"} {
		if v, ok := spec.take(k); ok {
			t.raw[k] = v
		}
	}
	if v, ok := t.raw["targetRef"].(map[string]any); ok {
		t.refs = append(t.refs, v)
	}
	if l, ok := t.raw["targetRefs"].([]any); ok {
		for _, e := range l {
			if m, ok := e.(map[string]any); ok {
				t.refs = append(t.refs, m)
			}
		}
	}
	return t
}

// sections are the rules of the route that the policy targets by sectionName. None means the whole route: a target without a
// sectionName covers every rule.
func (t targets) sections(route *Doc) []string {
	if route == nil {
		return nil
	}
	var out []string
	for _, r := range t.refs {
		if k, _ := r["kind"].(string); k != "HTTPRoute" || r["name"] != route.Name {
			continue
		}
		s, _ := r["sectionName"].(string)
		if s == "" {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// claimHeadersLost names the headers a jwt provider made from the claims of the token, when the jwt filter goes: an upstream that
// reads one of them gets none, and one that refuses a request without it refuses every request.
func claimHeadersLost(jwt *obj, rep *Report) {
	for i, pr := range jwt.objs("providers") {
		var inHeader, lost []string
		for _, ch := range pr.objs("claimToHeaders") {
			claim, _ := ch.str("claim")
			header, _ := ch.str("header")
			line := fmt.Sprintf("%s (%s)", header, claim)
			if claim == "sub" || claim == "groups" {
				inHeader = append(inHeader, line)
			} else {
				lost = append(lost, line)
			}
		}
		at := fmt.Sprintf("jwt.providers[%d].claimToHeaders", i)
		const strip = ". Keep the proxy's removal of a client's own header of that name: session sets none and removes none"
		if len(inHeader) > 0 {
			rep.add(Mapped, at, "the upstream no longer gets "+strings.Join(inHeader, ", ")+": the claim is in X-Session-Identity, which the upstream has to verify and read"+strip, "0016, 0035")
		}
		if len(lost) > 0 {
			rep.add(NotCarried, at, "the upstream no longer gets "+strings.Join(lost, ", ")+", and X-Session-Identity (sub, idp, groups) does not have the claim: an upstream that needs the header does not work behind session until it does without"+strip, "0016, 0035")
		}
	}
}

func gatewayTarget(t targets) string {
	for _, r := range t.refs {
		if k, _ := r["kind"].(string); k == "Gateway" {
			n, _ := r["name"].(string)
			return n
		}
	}
	return ""
}

// findRoute is the HTTPRoute the policy protects: the one it targets by name, or the ones of the Gateway it targets, or the only
// one in the input. A policy targets a route of its own namespace, so a route of the same name in another one is not it.
func findRoute(in *Input, t targets, namespace string) (*Doc, string) {
	for _, r := range t.refs {
		if k, _ := r["kind"].(string); k != "HTTPRoute" {
			continue
		}
		n, _ := r["name"].(string)
		for _, d := range in.Routes {
			if d.Name == n && (d.Namespace == namespace || d.Namespace == "" || namespace == "") {
				return d, ""
			}
		}
		return nil, fmt.Sprintf("the policy targets the HTTPRoute %q, which is not in the input: the routes of the site file are one catch-all, and the host must come from --host", n)
	}
	if g := gatewayTarget(t); g != "" {
		var found []*Doc
		for _, d := range in.Routes {
			spec, _ := d.Body["spec"].(map[string]any)
			refs, _ := spec["parentRefs"].([]any)
			for _, pr := range refs {
				if m, ok := pr.(map[string]any); ok && m["name"] == g {
					found = append(found, d)
					break
				}
			}
		}
		if len(found) == 1 {
			return found[0], fmt.Sprintf("the policy targets the Gateway %q: its only HTTPRoute in the input, %s, is used", g, found[0].Name)
		}
		return nil, fmt.Sprintf("the policy targets the Gateway %q, and %d HTTPRoutes of the input are attached to it: none is used, the routes of the site file are one catch-all, and the host must come from --host (one run makes one site)", g, len(found))
	}
	if len(in.Routes) == 1 {
		return in.Routes[0], fmt.Sprintf("the policy names no HTTPRoute: the only one in the input, %s, is used", in.Routes[0].Name)
	}
	return nil, "no HTTPRoute is known for the policy: the routes of the site file are one catch-all, and the host must come from --host"
}

var reSiteChars = regexp.MustCompile(`[^a-z0-9-]+`)

func sanitize(s string) string {
	s = strings.Trim(reSiteChars.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 32 {
		s = strings.Trim(s[:32], "-")
	}
	return s
}

// name fixes the site's name and host.
func (p *plan) name(o Options, pol *Doc, route *Doc, oidc *obj) error {
	p.site = cmpOr(o.Site, sanitize(pol.Name))
	if !core.ValidSiteName(p.site) {
		return fmt.Errorf("the site name %q (from the policy's name) is not valid: 1 to 32 lower-case letters, digits and '-': pass --site", p.site)
	}
	p.host = o.Host
	if p.host == "" && route != nil {
		spec, _ := route.Body["spec"].(map[string]any)
		hs, _ := spec["hostnames"].([]any)
		for _, h := range hs {
			if s, ok := h.(string); ok && s != "" && !strings.Contains(s, "*") {
				p.host = s
				break
			}
		}
	}
	if red, ok := oidc.str("redirectURL"); ok && !strings.Contains(red, "%") {
		if u, err := url.Parse(red); err == nil && u.Host != "" {
			p.oidcRedirect = red
			if p.host == "" {
				p.host = u.Host
			}
		}
	}
	if p.host == "" || strings.ContainsAny(p.host, "/ *") {
		return errors.New("the site's host is not in the input (no HTTPRoute with a plain hostname, no literal oidc.redirectURL): pass --host")
	}
	return nil
}

// hasLogin says that an issuer of the site signs people in: the one of the oidc filter. Without it every issuer is verify-only.
func (p *plan) hasLogin() bool {
	return slices.ContainsFunc(p.issuers, func(is issuerPlan) bool { return is.login })
}

func (p *plan) origin() string { return "https://" + p.host }

func okResource(r string) bool {
	u, err := url.Parse(r)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Fragment == "" && u.User == nil && len(r) <= 256
}

func okEndpoint(r string) bool {
	u, err := url.Parse(r)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Fragment == "" && u.User == nil
}

// oidc reads spec.oidc. It returns whether the policy forwards the ID token (the route then gets the identity header).
func (p *plan) oidc(oidc, jwt *obj, rep *Report, o Options) (forwardID bool) {
	is := issuerPlan{id: "login", login: true}
	prov := oidc.child("provider")
	is.url, _ = prov.str("issuer")
	is.label = hostOf(is.url)
	rep.add(Carried, "oidc.provider.issuer", "issuers[].issuer; its discovery document is read at start", rec0034)
	for _, e := range []struct{ key, field string }{{"authorizationEndpoint", "authorization"}, {"tokenEndpoint", "token"}, {"endSessionEndpoint", "end_session"}} {
		v, ok := prov.str(e.key)
		if !ok {
			continue
		}
		field := "oidc.provider." + e.key
		if !okEndpoint(v) {
			rep.add(NotCarried, field, "not an https URL, so session's endpoints."+e.field+" cannot hold it", rec0041)
			continue
		}
		switch e.field {
		case "authorization":
			is.authz = v
		case "token":
			is.token = v
		default:
			is.endSess = v
		}
		rep.add(Carried, field, "issuers[].endpoints."+e.field+", which replaces the discovery document's endpoint; the rest of the discovery is still read", rec0041)
	}
	for _, k := range []string{"backendRefs", "backendSettings"} {
		if prov.has(k) {
			rep.add(Open, "oidc.provider."+k, "an address override for the issuer (where session dials) is a small setting of record 0041 that is not built yet; session dials the issuer's URL", rec0041)
		}
	}
	if prov.has("backendRef") {
		rep.add(NotCarried, "oidc.provider.backendRef", "Envoy Gateway does not support it either; not carried", rec0041)
	}
	rep.rest(prov, " under oidc.provider")

	switch id, ok := oidc.str("clientID"); {
	case ok && id != "" && o.ClientID != "" && o.ClientID != id:
		is.client = o.ClientID
		rep.add(Mapped, "oidc.clientID", fmt.Sprintf("--client-id %s is issuers[].client.id: a new client, registered with private_key_jwt (see client-registration.txt). The old client %s and its secret stay at the issuer until the move is over, because a rollback needs them", o.ClientID, id), rec0005)
	case ok && id != "":
		is.client = id
		rep.add(Carried, "oidc.clientID", "issuers[].client.id; the client is registered again with private_key_jwt (see client-registration.txt)", rec0005)
	case o.ClientID != "":
		is.client = o.ClientID
	}
	if oidc.has("clientIDRef") {
		rep.add(NotCarried, "oidc.clientIDRef", "the client id lives in a Secret, which this generator does not read: it is --client-id, or session-<site>; a client id is no secret, and the site file holds it", rec0005)
	}
	if is.client == "" {
		is.client = "session-" + p.site
		rep.add(Note, "issuers[0].client.id", "the policy names no client id: session-"+p.site+" is made up; pass --client-id to name the client you registered", rec0005)
	}
	if oidc.has("clientSecret") {
		rep.add(Refused, "oidc.clientSecret", "session never holds a client secret: the client signs in with private_key_jwt, a key of session's own (the key port's client-assertion purpose, published at /_session/jwks). Register the client with that key set, and retire the secret when the move is over (a rollback needs it)", "0005, 0033")
	}

	is.scopes = []string{"openid"}
	for _, s := range oidc.strs("scopes") {
		if !slices.Contains(is.scopes, s) {
			is.scopes = append(is.scopes, s)
		}
	}
	rep.add(Carried, "oidc.scopes", "issuers[].scopes, with openid first: Envoy Gateway adds it itself and session wants it written", rec0034)
	for _, r := range oidc.strs("resources") {
		if !okResource(r) {
			rep.add(NotCarried, "oidc.resources", fmt.Sprintf("%q is not an https URL with no fragment (RFC 8707), which issuers[].resources takes", r), rec0041)
			continue
		}
		is.resources = append(is.resources, r)
	}
	if len(is.resources) > 0 {
		rep.add(Carried, "oidc.resources", "issuers[].resources: sent as resource= on the authorization request and on the redeeming of the code (RFC 8707)", rec0041)
	}

	if red, ok := oidc.str("redirectURL"); ok {
		rep.add(NotCarried, "oidc.redirectURL", fmt.Sprintf("the callback is https://%s/_session/callback and no alias is offered (%q is the old one): register the new redirect URI at the issuer and remove the old one after the move", p.host, red), "0004, 0041")
	}
	if v, ok := oidc.str("logoutPath"); ok {
		rep.add(NotCarried, "oidc.logoutPath", fmt.Sprintf("session's logout is POST /_session/logout with the CSRF header, which answers JSON or a 303; no GET signs out and there is no %s alias: change the app's sign-out link to that POST, or to the sign-out page /_session/signout", v), "0015, 0031, 0041, 0054")
	}
	if pl := oidc.child("postLogoutRedirect"); pl != nil {
		p.postLogoutRedirect(pl, rep)
	}
	if dr := oidc.child("denyRedirect"); dr != nil {
		p.denyRedirect(dr, rep)
	}
	if v, set := oidc.flag("forwardAccessToken"); set && v {
		rep.add(Refused, "oidc.forwardAccessToken", "one sign-in token valid on every API is what session's per-audience tokens replace. An app that needs a token gets an exchange route (mode exchange, a token for its own audience), or reads the signed identity header X-Session-Identity. An issuer with no token exchange (sluis v1) leaves the identity header alone. The route is written without the token: an app that reads it does not work until it is changed", "0005, 0016, 0033, 0041")
	} else if set {
		rep.add(Carried, "oidc.forwardAccessToken", "false is what session does: the sign-in token is never forwarded", rec0041)
	}
	if fi := oidc.child("forwardIDToken"); fi != nil {
		forwardID = true
		h, _ := fi.str("header")
		rep.add(Mapped, "oidc.forwardIDToken", fmt.Sprintf("route mode identity-header: the upstream gets X-Session-Identity, a JWS signed by session with sub, idp and groups, in place of the ID token in %q. The app verifies it against /_session/jwks", h), "0016, 0035")
		rep.rest(fi, "")
	}

	// Cookies: level 2.
	if oidc.has("cookieNames") {
		rep.add(Refused, "oidc.cookieNames", "the token cookies are not session's: Envoy Gateway keeps the tokens in eight cookies, session keeps one sealed session cookie (__Host-<site>, plus two short-lived ones for the sign-in) with no token in any of them", "0004, 0006, 0041")
	}
	if v, ok := oidc.str("cookieDomain"); ok {
		rep.add(Refused, "oidc.cookieDomain", fmt.Sprintf("the cookie is __Host-<site>, which a browser binds to one host and which cannot carry a Domain (%q): a site on several hosts is several sites, record 0039", v), "0004, 0041")
	}
	if cc := oidc.child("cookieConfig"); cc != nil {
		switch ss, _ := cc.str("sameSite"); ss {
		case "None":
			rep.add(Refused, "oidc.cookieConfig.sameSite", "None would drop the CSRF protection of the cookie; session's cookie is Lax and not a setting", "0004, 0041")
		case "Lax":
			rep.add(Carried, "oidc.cookieConfig.sameSite", "Lax is session's cookie, fixed", rec0004)
		default:
			rep.add(NotCarried, "oidc.cookieConfig.sameSite", fmt.Sprintf("session's cookie is Lax and not a setting (%q)", ss), rec0004)
		}
		rep.rest(cc, "")
	}
	if v, set := oidc.flag("disableTokenEncryption"); set && v {
		rep.add(Refused, "oidc.disableTokenEncryption", "a session record is always sealed, and no token leaves the server's store", "0006, 0041")
	} else if set {
		rep.add(Carried, "oidc.disableTokenEncryption", "false is what session does: the record is always sealed", rec0006)
	}

	// Lifetimes.
	if oidc.has("defaultTokenTTL") {
		rep.add(Open, "oidc.defaultTokenTTL", "a default lifetime for an exchanged token when the issuer sends no expires_in is a small setting of record 0041 that is not built yet; session reads expires_in and has no default", rec0041)
	}
	if v, set := oidc.flag("refreshToken"); set && v {
		rep.add(Mapped, "oidc.refreshToken", "session refreshes the sign-in token when a route of mode exchange needs a token, and ends the session on invalid_grant; a route of mode session notices that the access token ended only with session.refresh_every_route: true (record 0061)", rec0016)
	} else if set {
		rep.add(NotCarried, "oidc.refreshToken", "false cannot be said: session refreshes the sign-in token when a route of mode exchange needs a token (with session.refresh_every_route, on every route with a session), and ends the session on invalid_grant", rec0016)
	}
	if oidc.has("defaultRefreshTokenTTL") {
		rep.add(NotCarried, "oidc.defaultRefreshTokenTTL", "how long a session lives is session.idle and session.max, not the refresh token's lifetime", rec0016)
	}
	for _, k := range []string{"csrfTokenTTL", "codeVerifierTTL"} {
		if oidc.has(k) {
			rep.add(NotCarried, "oidc."+k, "the sign-in transaction (state, nonce, PKCE verifier) lives 10 minutes, sealed and used once, and is not a setting", rec0004)
		}
	}
	if v, set := oidc.flag("passThroughAuthHeader"); set && !v && jwt == nil {
		rep.add(Carried, "oidc.passThroughAuthHeader", "false is the default: the route is callers: browser", rec0040)
	}
	// Not a field of the policy: the redirect.
	rep.add(Mapped, "oidc (unauthenticated requests)", "Envoy Gateway redirects every unauthenticated request, so the routes are written with unauthenticated: redirect; a request a denyRedirect matcher matches gets the 401 and the login address instead", "0041")
	p.issuers = append(p.issuers, is)
	return forwardID
}

func (p *plan) postLogoutRedirect(pl *obj, rep *Report) {
	if v, set := pl.flag("disabled"); set && v {
		p.postLogout = core.PostLogoutNone
		rep.add(Carried, "oidc.postLogoutRedirect.disabled", "signin.post_logout_redirect: none; no post_logout_redirect_uri is sent", rec0041)
	}
	if uri, ok := pl.str("uri"); ok {
		switch m := reTemplate.FindStringSubmatch(uri); {
		case m != nil:
			path := cmpOr(m[1], "/")
			if path != "/" {
				p.postLogout = path
			}
			rep.add(Carried, "oidc.postLogoutRedirect.uri", fmt.Sprintf("signin.post_logout_redirect: the template names the request's own origin, so it is the path %s of the site; register https://%s%s as the post-logout redirect URI", path, p.host, path), rec0041)
		case strings.Contains(uri, "%"):
			rep.add(NotCarried, "oidc.postLogoutRedirect.uri", fmt.Sprintf("%q uses an Envoy command operator other than the origin of the request, which a site file cannot say; the site's root is used: write the address as a path or an https URL", uri), rec0041)
		default:
			if err := core.CheckPostLogoutRedirect(uri); err != nil || uri == "" {
				rep.add(NotCarried, "oidc.postLogoutRedirect.uri", fmt.Sprintf("%q is not a path of the site or an https URL; the site's root is used", uri), rec0041)
			} else {
				p.postLogout = uri
				rep.add(Carried, "oidc.postLogoutRedirect.uri", "signin.post_logout_redirect; it must be registered at the issuer for the client", rec0041)
			}
		}
	}
	rep.rest(pl, "")
}

func (p *plan) denyRedirect(dr *obj, rep *Report) {
	for i, h := range dr.objs("headers") {
		name, _ := h.str("name")
		typ, _ := h.str("type")
		val, _ := h.str("value")
		kind := map[string]string{"": "exact", "Exact": "exact", "Prefix": "prefix", "Suffix": "suffix", "RegularExpression": "regex"}[typ]
		field := fmt.Sprintf("oidc.denyRedirect.headers[%d]", i)
		switch {
		case name == "" || val == "" || kind == "":
			rep.add(NotCarried, field, fmt.Sprintf("a header matcher with name %q, type %q, value %q is not one session can read (exact, prefix, suffix or regex)", name, typ, val), rec0041)
		default:
			p.deny = append(p.deny, headerMatch{strings.ToLower(name), kind, val})
			rep.add(Carried, field, fmt.Sprintf("routes[].deny_redirect.headers: a request whose %s header matches (%s) gets the 401, not the redirect. The header is added to headersToExtAuth, or the check never sees it", strings.ToLower(name), kind), rec0041)
		}
		rep.rest(h, "")
	}
}

// jwt reads spec.jwt for a route that takes a bearer. It returns whether a provider asks for claimToHeaders.
func (p *plan) jwt(jwt *obj, rep *Report) (claimHeaders bool, err error) {
	if v, set := jwt.flag("optional"); set && !v {
		rep.add(Carried, "jwt.optional", "false is what session does: a route that takes a bearer needs one", rec0040)
	}
	if v, set := jwt.flag("failOpen"); set && !v {
		rep.add(Carried, "jwt.failOpen", "false is what session does: it fails closed", rec0011)
	}
	if v, set := jwt.flag("optional"); set && v {
		rep.add(NotCarried, "jwt.optional", "a route that takes no token is a public route, and session fails closed; a presented token that is bad is a 401 whatever the route", "0011, 0040")
	}
	if v, set := jwt.flag("failOpen"); set && v {
		rep.add(NotCarried, "jwt.failOpen", "session fails closed, always: a check that cannot decide is a 503 and never an allow", "0011, 0040")
	}
	var audiences []string
	var providers int
	for i, pr := range jwt.objs("providers") {
		at := fmt.Sprintf("jwt.providers[%d]", i)
		name, _ := pr.str("name")
		iss, hasIss := pr.str("issuer")
		switch {
		case !hasIss || iss == "":
			rep.add(NotCarried, at, fmt.Sprintf("provider %q names no issuer: session takes a token only from an issuer of the site, and finds the issuer by the token's iss, so a provider with no issuer cannot be carried; the provider is left out", name), rec0040)
			pr.skip("name", "audiences", "remoteJWKS", "localJWKS", "claimToHeaders", "recomputeRoute", "extractFrom")
			continue
		case !okIssuer(iss):
			rep.add(NotCarried, at, fmt.Sprintf("the issuer %q is not an https URL, which issuers[].issuer takes; the provider is left out", iss), rec0034)
			pr.skip("name", "audiences", "remoteJWKS", "localJWKS", "claimToHeaders", "recomputeRoute", "extractFrom")
			continue
		}
		providers++
		var is *issuerPlan
		for j := range p.issuers {
			if p.issuers[j].url == iss {
				is = &p.issuers[j]
			}
		}
		switch {
		case is == nil:
			// No oidc provider signs people in at this issuer: it only vouches for tokens, a verify-only entry (login: false, record 0041).
			p.issuers = append(p.issuers, issuerPlan{id: p.uniqueID(name, i), url: iss})
			is = &p.issuers[len(p.issuers)-1]
			rep.add(Note, at+".issuer", fmt.Sprintf("%s is no login issuer of this site (the oidc filter names another, or there is none): it becomes issuers[%d], id %s, verify-only (login: false): it has no client, is not on the sign-in page, and is trusted for the access tokens of callers alone, which are verified by the key set of its discovery document", iss, len(p.issuers)-1, is.id), "0040, 0041")
		case is.login:
			rep.add(Carried, at+".issuer", fmt.Sprintf("the same issuer as the oidc filter's: issuers[].id %s serves both, its tokens are verified by its discovery's key set", is.id), rec0040)
		default:
			rep.add(Carried, at+".issuer", fmt.Sprintf("the same issuer as an earlier provider's: issuers[].id %s (verify-only) serves both, its tokens are verified by its discovery's key set", is.id), rec0040)
		}
		aud := pr.strs("audiences")
		audiences = append(audiences, aud...)
		if len(aud) > 0 {
			rep.add(Carried, at+".audiences", "routes[].bearer.audiences: the token's aud must contain one of them, exactly. The pairing of an audience with its provider is lost: session has one list for the route, so a token of one issuer with another provider's audience would pass", "0040, 0041")
		}
		if rj := pr.child("remoteJWKS"); rj != nil {
			uri, _ := rj.str("uri")
			rep.add(Open, at+".remoteJWKS.uri", fmt.Sprintf("session reads the issuer's keys from the jwks_uri of its discovery document, which is right when %q is that address; a key-set URI override is a small setting of record 0041 that is not built yet", uri), rec0041)
			for _, k := range []string{"cacheDuration", "failedRefetchDuration"} {
				if rj.has(k) {
					rep.add(NotCarried, at+".remoteJWKS."+k, "session keeps the issuer's keys for its Cache-Control (one minute to an hour, five when it says nothing) and fetches at most once in 10 seconds: not a setting", rec0040)
				}
			}
			for _, k := range []string{"backendRefs", "backendSettings"} {
				if rj.has(k) {
					rep.add(Open, at+".remoteJWKS."+k, "an address override (where session dials for the key set) is a small setting of record 0041 that is not built yet", rec0041)
				}
			}
			rep.rest(rj, "")
		}
		if pr.has("localJWKS") {
			rep.add(Open, at+".localJWKS", "a local key set is a small setting of record 0041 that is not built yet; the issuer's keys come from its discovery document", rec0041)
		}
		if ch := pr.objs("claimToHeaders"); len(ch) > 0 {
			claimHeaders = true
			rep.add(Mapped, at+".claimToHeaders", "route mode identity-header: the upstream gets the claims it needs in X-Session-Identity, a JWS signed by session, in place of one header for each claim", "0016, 0035")
		}
		if pr.has("recomputeRoute") {
			rep.add(NotCarried, at+".recomputeRoute", "routing is the proxy's, and the check decides after the route is chosen", rec0011)
		}
		p.extractFrom(pr, at, rep)
		rep.add(Carried, at+".name", "issuers[].id "+is.id+": it is the idp claim of the identity header", "0035")
		pr.take("name")
		rep.rest(pr, "")
	}
	if providers == 0 {
		return false, errors.New("jwt: no provider that session can take (a provider needs an https issuer); nothing to build a route for a bearer from")
	}
	p.audiences = audiences
	return claimHeaders, nil
}

func okIssuer(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.RawQuery == "" && u.Fragment == ""
}

func hostOf(s string) string {
	u, _ := url.Parse(s)
	if u == nil {
		return s
	}
	return u.Host
}

func (p *plan) uniqueID(name string, i int) string {
	id := sanitize(name)
	if id == "" || id == "login" {
		id = fmt.Sprintf("issuer-%d", i+1)
	}
	for slices.ContainsFunc(p.issuers, func(x issuerPlan) bool { return x.id == id }) {
		id = sanitize(id + "-x")
	}
	return id
}

func (p *plan) extractFrom(pr *obj, at string, rep *Report) {
	ef := pr.child("extractFrom")
	if ef == nil {
		rep.add(NotCarried, at+".extractFrom (the default)", "Envoy Gateway reads the token from Authorization: Bearer and also from the access_token query parameter; session reads Authorization: Bearer only, because a token in a URL is logged and leaked", rec0040)
		return
	}
	headers := ef.objs("headers")
	ok := len(headers) > 0
	for _, h := range headers {
		n, _ := h.str("name")
		vp, _ := h.str("valuePrefix")
		if !strings.EqualFold(n, "authorization") || vp != "Bearer " {
			ok = false
			rep.add(NotCarried, at+".extractFrom.headers", fmt.Sprintf("a token in the header %q with the prefix %q: session reads Authorization: Bearer <token> only", n, vp), rec0040)
		}
	}
	if ok {
		rep.add(Carried, at+".extractFrom.headers", "Authorization: Bearer is what session reads", rec0040)
	}
	if ef.has("cookies") {
		rep.add(NotCarried, at+".extractFrom.cookies", "a token in a cookie is an ambient credential that a page can be made to send; a bearer is read from Authorization only", rec0040)
	}
	if ef.has("params") {
		rep.add(NotCarried, at+".extractFrom.params", "a token in the query is logged and leaked by referrers; a bearer is read from Authorization only", rec0040)
	}
	rep.rest(ef, "")
}

// otherFields handles the keys of the policy's spec that are neither oidc nor jwt nor the target. It returns the ones that go to the
// new policy as they are.
func (p *plan) otherFields(spec *obj, rep *Report) (map[string]any, error) {
	keep := map[string]any{}
	if v, ok := spec.take("cors"); ok {
		keep["cors"] = v
		rep.add(Carried, "cors", "kept as written in the new policy: the browser's cross-origin rules are the proxy's, and extAuth leaves them alone", "")
	}
	if spec.has("extAuth") {
		rep.add(NotCarried, "extAuth", "the policy already had an extAuth; the new policy has session's, and a route has one", rec0011)
	}
	if spec.has("authorization") {
		rep.add(NotCarried, "authorization", "its rules read the jwt filter's claims and the client's address, and the jwt filter is gone: say the same in session's route table and policy bundle (docs/policy.md), and keep a client-address rule in the proxy", "0007, 0011")
	}
	if spec.has("csrf") {
		rep.add(NotCarried, "csrf", "session has its own CSRF rule: X-Requested-With on a state-changing request, an Origin or Sec-Fetch-Site of the site's own; two schemes on one route would refuse each other. Envoy's filter compares the origin and asks for no header: the route key csrf: same-origin is the rule nearest to it, and the site's owner sets it", "0015, 0049")
	}
	for _, k := range []string{"basicAuth", "apiKeyAuth"} {
		if spec.has(k) {
			rep.add(NotCarried, k, "another authentication scheme beside the sign-in: session offers none, and a route has one front door", rec0001)
		}
	}
	return keep, nil
}

// finish adds the lines that are about the whole.
func (p *plan) finish(rep *Report) {
	if len(p.audiences) > 0 || p.callers != string(core.CallersBrowser) {
		p.audiences = p.checkAudiences(rep)
	}
	rep.add(Note, "issuers[].bearer.typ", "Envoy Gateway does not say what an issuer's access tokens look like; session wants the typ of the JWS header, at+jwt (RFC 9068) by default. An issuer whose tokens say JWT (sluis v1) needs issuers[].bearer.typ: JWT", rec0040)
	if p.callers != string(core.CallersBearer) {
		rep.add(Note, "routes[].csrf", "a state-changing request (any method but GET, HEAD and OPTIONS) without X-Requested-With: XMLHttpRequest gets a 403, reads that a front-end sends as a POST (gRPC-web, Connect) among them. Look at what the upstream's own pages send: when they send no such header, the page needs it, or the route needs csrf: same-origin (docs/migrating-from-envoy-gateway-oidc.md, \"State-changing requests\")", "0015, 0049")
	}
	if p.hasLogin() {
		if p.noPAR {
			rep.add(Note, "issuers[].client.par", "unavailable, by --no-par: the authorization request goes on the browser's URL. session does not start when the issuer's discovery document does offer PAR", rec0033)
		} else {
			rep.add(Note, "issuers[].client.par", "session asks the issuer for a pushed authorization request (PAR) and refuses to start at an issuer that has none; for an issuer with no PAR endpoint (sluis v1) pass --no-par, which writes client.par: unavailable. The generator reads no issuer, so it cannot tell", "0005, 0033")
		}
		rep.add(Note, "session", "session.idle and session.max are left to their defaults (30m and 8h): Envoy Gateway's token lifetimes are not session lifetimes", rec0016)
	} else {
		rep.add(Note, "issuers", "every issuer is verify-only (the policy has no oidc): nobody signs in at this site, so the site file has no client, no label and no scopes, and there is no client to register, no client-assertion key set and no session lifetime to set. The routes take a bearer only", "0040, 0041")
	}
	if len(p.routes) == 0 {
		rep.add(Note, "routes", "no path is known: one catch-all route, /, is written", "")
	}
	if p.gateway != "" && p.callers != string(core.CallersBrowser) {
		p.publicMetadata = true
		rep.add(Note, "targetRefs", "the policy is on the Gateway, so the check also sees the request for /.well-known/oauth-protected-resource, which session serves: the site file has a public route for it. /_session/ needs none, the check lets its own prefix through", rec0040)
	}
}

// checkAudiences keeps the audiences session takes, and says why for each it cannot. With none left, the site's own origin is the
// resource, which is what the protected resource metadata names.
func (p *plan) checkAudiences(rep *Report) []string {
	if p.callers == string(core.CallersBrowser) {
		return nil
	}
	clients := map[string]bool{}
	for _, is := range p.issuers {
		if is.client != "" { // a verify-only issuer has no client
			clients[is.client] = true
		}
	}
	var out []string
	for _, a := range p.audiences {
		switch {
		case slices.Contains(out, a):
		case clients[a]:
			rep.add(NotCarried, "jwt.providers[].audiences", fmt.Sprintf("%q is the client id of a sign-in client of the site: a token with that audience could be an ID token, and session refuses it as a route's audience (an exchange client of the issuer is what it names)", a), rec0040)
		case a == "" || len(a) > 256 || strings.ContainsAny(a, " \t\r\n") || (strings.Contains(a, "://") && !strings.HasPrefix(a, "https://")):
			rep.add(NotCarried, "jwt.providers[].audiences", fmt.Sprintf("%q is neither an exchange client's id nor an https URL, or has white space or is too long (record 0040)", a), rec0040)
		case len(out) >= core.MaxBearerAudiences:
			rep.add(NotCarried, "jwt.providers[].audiences", fmt.Sprintf("%q is past the %d audiences a route takes", a, core.MaxBearerAudiences), rec0041)
		default:
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		out = []string{p.origin() + "/"}
		rep.add(Note, "routes[].bearer.audience", fmt.Sprintf("no audience could be carried (Envoy Gateway checks none when a provider names none, session needs one): the site's own origin, %s/, is the audience, which is the resource of the protected resource metadata. The issuer must mint tokens whose aud is it (a resource= of RFC 8707), or name an exchange client of its own here", p.origin()), rec0040)
	}
	return out
}

// ruleName is the name of a rule of an HTTPRoute, which a policy targets as its sectionName.
func ruleName(rule any) string {
	m, _ := rule.(map[string]any)
	n, _ := m["name"].(string)
	return n
}

// literalPrefix is the path prefix that every match of the regular expression has, cut after its last '/': the literal text the
// expression starts with. It is "" when there is none.
func literalPrefix(expr string) string {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return ""
	}
	parts := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		parts = re.Sub
	}
	for len(parts) > 0 && (parts[0].Op == syntax.OpBeginText || parts[0].Op == syntax.OpBeginLine) {
		parts = parts[1:]
	}
	if len(parts) == 0 || parts[0].Op != syntax.OpLiteral || parts[0].Flags&syntax.FoldCase != 0 {
		return ""
	}
	lit := string(parts[0].Rune)
	if !strings.HasPrefix(lit, "/") {
		return ""
	}
	return lit[:strings.LastIndex(lit, "/")+1]
}

// routesOf turns the HTTPRoute's path matches into the site file's routes. sections names the rules the policy covers; empty is all.
func routesOf(route *Doc, sections []string, rep *Report) []routeMatch {
	if route == nil {
		return nil
	}
	spec, _ := route.Body["spec"].(map[string]any)
	rules, _ := spec["rules"].([]any)
	if len(sections) > 0 {
		// The check sees the requests of the rules the policy is on and of no other: a path of another rule is not this site's.
		covered := slices.DeleteFunc(slices.Clone(rules), func(r any) bool { return !slices.Contains(sections, ruleName(r)) })
		switch {
		case len(covered) == 0:
			rep.add(Note, "targetRefs", fmt.Sprintf("the policy targets the rule %s of the HTTPRoute %q, which has no rule of that name: every rule of it is a route of the site file", strings.Join(sections, ", "), route.Name), "")
		case len(covered) < len(rules):
			rep.add(Note, "targetRefs", fmt.Sprintf("the policy targets the rule %s of the HTTPRoute %q: the paths of its other rules are not routes of the site file, because the check never sees them", strings.Join(sections, ", "), route.Name), "")
			rules = covered
		}
	}
	var out []routeMatch
	add := func(m routeMatch) {
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	said := map[string]bool{} // a path that two matches have (GET and HEAD) has one line
	var otherMatch bool
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		matches, _ := rule["matches"].([]any)
		if len(matches) == 0 {
			add(routeMatch{prefix: "/"})
		}
		for _, mm := range matches {
			m, _ := mm.(map[string]any)
			for _, k := range []string{"headers", "queryParams", "method"} {
				if _, ok := m[k]; ok {
					otherMatch = true
				}
			}
			path, _ := m["path"].(map[string]any)
			typ, _ := path["type"].(string)
			val, _ := path["value"].(string)
			if path == nil {
				add(routeMatch{prefix: "/"})
				continue
			}
			if typ == "" {
				typ = "PathPrefix"
			}
			switch {
			case strings.HasPrefix(val, core.Prefix) || val == strings.TrimSuffix(core.Prefix, "/"):
				rep.add(NotCarried, "HTTPRoute path "+val, "the prefix /_session/ is session's own and runs without a check: the HTTPRoute of /_session/ in session-routes.yaml serves it, and a route of the site file may not match it", "0004")
			case typ == "Exact":
				add(routeMatch{exact: val})
			case typ == "PathPrefix":
				// The Gateway API's prefix is by path element: /app is /app and /app/..., and not /apple. session's is by characters.
				v := strings.TrimSuffix(val, "/")
				if v == "" {
					add(routeMatch{prefix: "/"})
				} else {
					add(routeMatch{exact: v})
					add(routeMatch{prefix: v + "/"})
				}
			case said[val]:
			default:
				said[val] = true
				lit := ""
				if typ == "RegularExpression" {
					lit = literalPrefix(val)
				}
				if lit == "" || strings.HasPrefix(lit, core.Prefix) {
					rep.add(NotCarried, "HTTPRoute path "+val, fmt.Sprintf("a %s match is implementation-specific and session's routes are exact paths and prefixes: write the paths the expression covers as prefixes in the site file, or the check refuses them", typ), rec0011)
					continue
				}
				// Wider than the expression, and never open: every route has the same mode, and the proxy still routes by the expression.
				add(routeMatch{prefix: lit})
				rep.add(Mapped, "HTTPRoute path "+val, fmt.Sprintf("session's routes are exact paths and prefixes: the prefix %s, which every path of the expression has, is a route of the site file. It covers more than the expression, and the proxy still sends the check only what the expression matches", lit), rec0011)
			}
		}
	}
	if otherMatch {
		rep.add(Note, "HTTPRoute matches", "a match on a header, a query parameter or the method is not carried: session's routes match on the path only, so a route that the HTTPRoute split by those is one route here", rec0011)
	}
	slices.SortFunc(out, func(a, b routeMatch) int {
		la, lb := len(a.prefix+a.exact), len(b.prefix+b.exact)
		if la != lb {
			return lb - la // the longest first: the first match wins
		}
		return strings.Compare(a.prefix+a.exact, b.prefix+b.exact)
	})
	return out
}
