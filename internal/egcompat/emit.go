package egcompat

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/truvity/session/core"
)

// q quotes a string for YAML when it needs it.
func q(s string) string {
	b, _ := yaml.Marshal(s)
	return strings.TrimSpace(string(b))
}

func qlist(l []string) string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = q(s)
	}
	return "[" + strings.Join(out, ", ") + "]"
}

// block marshals v as YAML indented by n spaces, below a key at n-2 or a list item.
func block(v any, n int) string {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	_ = enc.Encode(v)
	_ = enc.Close()
	pad := strings.Repeat(" ", n)
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	for i, l := range lines {
		lines[i] = pad + l
	}
	return strings.Join(lines, "\n") + "\n"
}

const generated = "# Made by `session from-securitypolicy` from the SecurityPolicy %q (record 0041, the level-1 drop-in). Read report.md with it: it\n# names every field of the policy that was not carried over, and why.\n"

// hasPathResource says that an audience of the site is a URL of its own host with a path: session serves a metadata document for it
// below the well-known path (decision 0058), which the proxy must route.
func (p *plan) hasPathResource() bool {
	r := core.Rules{Host: p.host}
	return slices.ContainsFunc(p.audiences, func(a string) bool { return r.MetadataPath(a) != "" })
}

// siteYAML is the site file.
func (p *plan) siteYAML(policy string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, generated, policy)
	fmt.Fprintf(&b, "# Install it as the site document (examples/site.yaml says how) and check it with `session check --site site.yaml`.\n")
	fmt.Fprintf(&b, "site: %s\nhost: %s\nissuers:\n", q(p.site), q(p.host))
	for _, is := range p.issuers {
		if !is.login {
			// A verify-only issuer: an id, an issuer and bearer settings, and nothing of a sign-in (internal/site refuses the rest).
			fmt.Fprintf(&b, "  - id: %s\n    login: false\n    issuer: %s\n", q(is.id), q(is.url))
		} else {
			fmt.Fprintf(&b, "  - id: %s\n    label: %s\n    issuer: %s\n", q(is.id), q(is.label), q(is.url))
			fmt.Fprintf(&b, "    client:\n      id: %s\n      auth: private_key_jwt\n", q(is.client))
			if p.noPAR {
				fmt.Fprintf(&b, "      par: unavailable            # the issuer has no pushed authorization request endpoint (record 0033)\n")
			} else {
				fmt.Fprintf(&b, "      # par: unavailable          # for an issuer with no pushed authorization request endpoint (record 0033)\n")
			}
			fmt.Fprintf(&b, "    scopes: %s\n", qlist(is.scopes))
			if len(is.resources) > 0 {
				fmt.Fprintf(&b, "    resources: %s\n", qlist(is.resources))
			}
			if is.authz != "" || is.token != "" || is.endSess != "" {
				b.WriteString("    endpoints:\n")
				for _, e := range []struct{ k, v string }{{"authorization", is.authz}, {"token", is.token}, {"end_session", is.endSess}} {
					if e.v != "" {
						fmt.Fprintf(&b, "      %s: %s\n", e.k, q(e.v))
					}
				}
			}
		}
		if p.callers != string(core.CallersBrowser) {
			fmt.Fprintf(&b, "    # bearer:\n    #   typ: JWT                     # when the issuer's access tokens say JWT, not at+jwt (sluis v1)\n")
		}
	}
	if p.postLogout != "" {
		fmt.Fprintf(&b, "signin:\n  post_logout_redirect: %s\n", q(p.postLogout))
	}
	b.WriteString("routes:\n")
	routes := p.routes
	if len(routes) == 0 {
		routes = []routeMatch{{prefix: "/"}}
	}
	if p.publicMetadata {
		fmt.Fprintf(&b, "  - match: { exact: %s }       # served by session itself; the policy is on the Gateway, so the check sees it\n    mode: public\n", q(core.PathProtectedResource))
		if p.hasPathResource() {
			fmt.Fprintf(&b, "  - match: { prefix: %s }      # and the metadata of a resource with a path (decision 0058)\n    mode: public\n", q(core.PathProtectedResource+"/"))
		}
	}
	for _, r := range routes {
		if r.exact != "" {
			fmt.Fprintf(&b, "  - match: { exact: %s }\n", q(r.exact))
		} else {
			fmt.Fprintf(&b, "  - match: { prefix: %s }\n", q(r.prefix))
		}
		fmt.Fprintf(&b, "    mode: %s\n", p.mode)
		if p.callers != string(core.CallersBearer) && p.redirect {
			b.WriteString("    unauthenticated: redirect\n")
		}
		if len(p.deny) > 0 && p.callers != string(core.CallersBearer) {
			b.WriteString("    deny_redirect:\n      headers:\n")
			for _, d := range p.deny {
				fmt.Fprintf(&b, "        - { name: %s, %s: %s }\n", q(d.name), d.kind, q(d.value))
			}
		}
		if p.callers != string(core.CallersBrowser) {
			fmt.Fprintf(&b, "    callers: %s\n    bearer:\n", p.callers)
			if len(p.audiences) == 1 {
				fmt.Fprintf(&b, "      audience: %s\n", q(p.audiences[0]))
			} else {
				fmt.Fprintf(&b, "      audiences: %s\n", qlist(p.audiences))
			}
		}
	}
	return []byte(b.String())
}

// headersToExtAuth are the request headers the proxy sends to the check: the ones the example has, authorization for a route that
// takes a bearer, and the headers a deny_redirect matcher reads.
func (p *plan) headersToExtAuth() []string {
	h := []string{"cookie"}
	if p.callers != string(core.CallersBrowser) {
		h = append(h, "authorization")
	}
	h = append(h, "accept", "sec-fetch-mode", "sec-fetch-site", "origin", "x-requested-with")
	for _, d := range p.deny {
		if !slices.Contains(h, d.name) {
			h = append(h, d.name)
		}
	}
	return h
}

func meta(pol *Doc, name string) map[string]any {
	m := map[string]any{"name": name}
	if pol.Namespace != "" {
		m["namespace"] = pol.Namespace
	}
	return m
}

// extAuthYAML is the SecurityPolicy that replaces the policy: the same name and targets, extAuth in place of oidc and jwt.
func (p *plan) extAuthYAML(pol *Doc, t targets, keep map[string]any, svc string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, generated, pol.Name)
	b.WriteString("# It replaces the SecurityPolicy of the same name: replace the object (kubectl replace), do not merge it into the old one, or oidc stays.\n")
	b.WriteString("# Without sec-fetch-mode every navigation becomes a 401; without x-requested-with every state-changing request is a CSRF refusal;\n")
	b.WriteString("# without authorization a bearer is never seen (record 0040), and the proxy's access log must not print it.\n")
	b.WriteString("apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: SecurityPolicy\nmetadata:\n")
	b.WriteString(block(meta(pol, pol.Name), 2))
	b.WriteString("spec:\n")
	spec := map[string]any{}
	for k, v := range t.raw {
		spec[k] = v
	}
	for k, v := range keep {
		spec[k] = v
	}
	spec["extAuth"] = map[string]any{
		"failOpen":         false,
		"headersToExtAuth": toAny(p.headersToExtAuth()),
		"grpc": map[string]any{
			"backendRefs": []any{map[string]any{"name": svc, "port": sessionGRPCPort}},
		},
	}
	b.WriteString(block(spec, 2))
	return []byte(b.String())
}

func toAny(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// routesYAML are the HTTPRoute of /_session/ and, for a site with a route for a bearer, of the metadata document: neither has a
// SecurityPolicy, because they run before a session exists.
func (p *plan) routesYAML(pol *Doc, route *Doc, svc string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, generated, pol.Name)
	b.WriteString("# No SecurityPolicy goes on this route: /_session/ runs before a session exists (record 0011). The Service named session is session's\n")
	fmt.Fprintf(&b, "# --listen port (%d), and the check of the SecurityPolicy is its --check-grpc port (%d).\n", sessionHTTPPort, sessionGRPCPort)
	var parents any
	switch {
	case route != nil:
		spec, _ := route.Body["spec"].(map[string]any)
		parents = spec["parentRefs"]
	case p.gateway != "":
		parents = []any{map[string]any{"name": p.gateway}}
	}
	if parents == nil {
		parents = []any{map[string]any{"name": "REPLACE-WITH-YOUR-GATEWAY"}}
		b.WriteString("# parentRefs: the policy and the input name no Gateway; replace the name below.\n")
	}
	rules := []any{map[string]any{
		"matches":     []any{map[string]any{"path": map[string]any{"type": "PathPrefix", "value": core.Prefix}}},
		"backendRefs": []any{map[string]any{"name": svc, "port": sessionHTTPPort}},
	}}
	if p.callers != string(core.CallersBrowser) {
		// The documents of a resource with a path are served below the well-known path (decision 0058).
		match := "Exact"
		if p.hasPathResource() {
			match = "PathPrefix"
		}
		rules = append(rules, map[string]any{
			"matches":     []any{map[string]any{"path": map[string]any{"type": match, "value": core.PathProtectedResource}}},
			"backendRefs": []any{map[string]any{"name": svc, "port": sessionHTTPPort}},
		})
	}
	b.WriteString("apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n")
	b.WriteString(block(meta(pol, p.site+"-session-paths"), 2))
	b.WriteString("spec:\n")
	b.WriteString(block(map[string]any{"parentRefs": parents, "hostnames": []any{p.host}, "rules": rules}, 2))
	return []byte(b.String())
}

// registration is what to ask of the issuer's administrator for each issuer of the site that people sign in at. A verify-only issuer
// has no client, so it has nothing to register.
func (p *plan) registration() []byte {
	var b strings.Builder
	if !p.hasLogin() {
		fmt.Fprintf(&b, "Client registration for the site %s (%s): none.\n", p.site, p.host)
		b.WriteString("Made by `session from-securitypolicy` (record 0041). Every issuer of this site is verify-only (login: false): nobody signs in, so there is no\n")
		b.WriteString("client to register, no redirect URI, no client assertion and no key set to publish for one. The issuers below are trusted for the access\n")
		b.WriteString("tokens of callers, which session verifies with the key set of each issuer's discovery document.\n")
		b.WriteString("This site has no client-assertion ring: no client-assertion key is made or published for it.\n")
		p.verifyOnlyList(&b)
		return []byte(b.String())
	}
	fmt.Fprintf(&b, "Client registration for the site %s (%s), at each issuer below.\n", p.site, p.host)
	b.WriteString("Made by `session from-securitypolicy` (record 0041). Register the client again; do not change the policy before the issuer has the new key set.\n")
	postParam, _ := core.PostLogoutTarget(p.origin(), p.postLogout)
	for _, is := range p.issuers {
		if !is.login {
			continue
		}
		fmt.Fprintf(&b, "\nIssuer %s (%s)\n", is.url, is.id)
		fmt.Fprintf(&b, "  client id                  %s\n", is.client)
		b.WriteString("  application type           web, confidential (a client that holds a key, not a secret)\n")
		fmt.Fprintf(&b, "  redirect URI               %s%s\n", p.origin(), core.PathCallback)
		if postParam != "" {
			fmt.Fprintf(&b, "  post-logout redirect URI   %s\n", postParam)
		} else {
			b.WriteString("  post-logout redirect URI   none (signin.post_logout_redirect: none sends no post_logout_redirect_uri)\n")
		}
		fmt.Fprintf(&b, "  back-channel logout URI    %s%s\n", p.origin(), core.PathBackChannel)
		b.WriteString("                             (the logout token carries sid; session ends the sessions of it, or of the subject)\n")
		b.WriteString("  token endpoint auth        private_key_jwt (no client secret; the old client and its secret stay until the move is over: a rollback needs them)\n")
		fmt.Fprintf(&b, "  JWKS                       %s%s\n", p.origin(), core.PathJWKS)
		b.WriteString("                             (the client assertion's key, ES256; an issuer that cannot read a JWKS URL gets the key set pasted)\n")
		b.WriteString("  grant types                authorization_code, refresh_token\n")
		if p.noPAR {
			b.WriteString("  PAR                        not used: the issuer has none (--no-par)\n")
		} else {
			b.WriteString("  PAR                        required (a pushed authorization request); an issuer without it needs client.par: unavailable in the site file (--no-par)\n")
		}
		b.WriteString("  PKCE                       S256\n")
		fmt.Fprintf(&b, "  scopes                     %s\n", strings.Join(is.scopes, " "))
		for _, r := range is.resources {
			fmt.Fprintf(&b, "  resource (RFC 8707)        %s: the issuer must accept it for this client\n", r)
		}
		if is.login && p.oidcRedirect != "" {
			fmt.Fprintf(&b, "  to remove afterwards       the redirect URI %s of the Envoy Gateway filter\n", p.oidcRedirect)
		}
	}
	p.verifyOnlyList(&b)
	return []byte(b.String())
}

// verifyOnlyList names the verify-only issuers of the site, which need no registration.
func (p *plan) verifyOnlyList(b *strings.Builder) {
	for _, is := range p.issuers {
		if !is.login {
			fmt.Fprintf(b, "\nIssuer %s (%s)\n  verify-only: no client, nothing to register; its access tokens are verified by its discovery's key set\n", is.url, is.id)
		}
	}
}
