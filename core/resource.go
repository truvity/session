package core

import (
	"encoding/json"
	"slices"
	"strings"
)

// Protected resource metadata (RFC 9728, decisions 0040 and 0058). session serves one document for the site's origin, and one more
// for each bearer audience that is an https URL of this site with a path, such as https://site.example/mcp: RFC 9728 section 3.1 puts
// it at the well-known path followed by the resource's own path, and its `resource` is exactly that URL.

// MaxBearerScopes and maxScope bound a route's bearer.scopes.
const (
	MaxBearerScopes = 16
	maxScope        = 64
)

// MetadataPath is the path at which the metadata of the resource audience is served on this site: the well-known path followed by the
// resource's path. It is "" for an audience that is not an https URL of this site's own host, written as the site file writes it,
// with a path other than "/": an exchange client's id, the origin itself, another site's URL, a URL with a query, a fragment or a
// percent-encoding, and a path under session's own prefix. No document is ever made for those, so no document of this site names a
// resource of another one.
func (r Rules) MetadataPath(audience string) string {
	path, ok := strings.CutPrefix(audience, "https://"+r.Host)
	if !ok || r.Host == "" || !strings.HasPrefix(path, "/") || path == "/" || strings.HasPrefix(path, Prefix) || !cleanPath(path) {
		return ""
	}
	// Only the unreserved characters and the slash: what every proxy routes as it is written, and what a WWW-Authenticate value
	// can quote.
	for _, c := range path {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~', c == '/':
		default:
			return ""
		}
	}
	return PathProtectedResource + path
}

// routeMetadataPath is the path of the document a route's challenge names: that of the first of its audiences that has one of its
// own, or the origin's.
func (r Rules) routeMetadataPath(rt Route) string {
	for _, a := range rt.Bearer.accepted() {
		if p := r.MetadataPath(a); p != "" {
			return p
		}
	}
	return PathProtectedResource
}

type resourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
}

// metadataDocument names the issuers that takes says yes to: those whose tokens a route of the document's resource takes.
func (c *Core) metadataDocument(resource string, scopes []string, takes func(id string) bool) ([]byte, bool) {
	servers := make([]string, 0, len(c.rules.Issuers))
	for _, is := range c.rules.Issuers {
		if takes(is.ID) {
			servers = append(servers, is.Identifier)
		}
	}
	doc, err := json.Marshal(resourceMetadata{resource, servers, []string{"header"}, scopes})
	if err != nil {
		return nil, false
	}
	return doc, true
}

func anyTakes(routes []BearerRoute, id string) bool {
	return slices.ContainsFunc(routes, func(b BearerRoute) bool { return b.takesIssuer(id) })
}

// addScopes appends the scopes that all does not hold yet, keeping the order in which the route table names them.
func addScopes(all, scopes []string) []string {
	for _, s := range scopes {
		if !slices.Contains(all, s) {
			all = append(all, s)
		}
	}
	return all
}

// ProtectedResource is the protected resource metadata document of the site's origin (RFC 9728, decision 0040): the resource is the
// origin, the authorization servers are the identifiers of the site's issuers, and the token goes in the header. ok is false for a
// site with no route that takes a bearer: it serves no document.
func (c *Core) ProtectedResource() (doc []byte, ok bool) {
	if !c.rules.HasBearerRoutes() {
		return nil, false
	}
	var scopes []string
	var routes []BearerRoute
	for _, rt := range c.rules.Routes {
		if rt.acceptsBearer() && c.rules.routeMetadataPath(rt) == PathProtectedResource {
			scopes = addScopes(scopes, rt.Bearer.Scopes)
			routes = append(routes, rt.Bearer)
		}
	}
	// With no route of its own, the origin's document names every issuer, as it did before there were documents of paths.
	return c.metadataDocument(c.Origin(), scopes, func(id string) bool { return len(routes) == 0 || anyTakes(routes, id) })
}

// PathResources are the documents of the bearer audiences that are URLs of this site with a path, by the path at which each is
// served (MetadataPath). Each document's resource is that audience exactly, and its scopes are those of every route that accepts it.
func (c *Core) PathResources() map[string][]byte {
	resources := map[string]string{} // the metadata path to the resource URL
	scopes := map[string][]string{}
	routes := map[string][]BearerRoute{}
	for _, rt := range c.rules.Routes {
		if !rt.acceptsBearer() {
			continue
		}
		for _, a := range rt.Bearer.accepted() {
			p := c.rules.MetadataPath(a)
			if p == "" {
				continue
			}
			resources[p] = a
			scopes[p] = addScopes(scopes[p], rt.Bearer.Scopes)
			routes[p] = append(routes[p], rt.Bearer)
		}
	}
	docs := map[string][]byte{}
	for p, resource := range resources {
		if doc, ok := c.metadataDocument(resource, scopes[p], func(id string) bool { return anyTakes(routes[p], id) }); ok {
			docs[p] = doc
		}
	}
	return docs
}

// PRMURL is the absolute address of the metadata of the site's origin.
func (c *Core) PRMURL() string { return c.Origin() + PathProtectedResource }

// challenge is the WWW-Authenticate value of a bearer route's 401: the address of the route's metadata, the route's scopes when it
// names any, and error="invalid_token" when a token was presented (RFC 6750). It says no more about why a token failed.
func (c *Core) challenge(route Route, presented bool) string {
	v := `Bearer resource_metadata="` + c.Origin() + c.rules.routeMetadataPath(route) + `"`
	if len(route.Bearer.Scopes) > 0 {
		v += `, scope="` + strings.Join(route.Bearer.Scopes, " ") + `"`
	}
	if presented {
		v += `, error="invalid_token"`
	}
	return v
}

// validScope is a scope token of RFC 6749 section 3.3: visible ASCII without the quote and the backslash.
func validScope(s string) bool {
	if s == "" || len(s) > maxScope {
		return false
	}
	for _, c := range []byte(s) {
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}
