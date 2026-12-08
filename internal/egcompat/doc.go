// Package egcompat is the level-1 drop-in for Envoy Gateway's OIDC filter (decision 0041): it reads an Envoy Gateway SecurityPolicy
// with oidc and/or jwt, and the HTTPRoute it protects, and writes what session needs in their place: a site file, the extAuth
// SecurityPolicy, the HTTPRoute of /_session/ and of the protected resource metadata, and the text to register the client again at
// the issuer. It also writes a report with one line for every field of the policy: what became of it, and why, with the record.
//
// It reads the manifests as plain YAML into maps, not through Envoy Gateway's Go API types. Those pull in Kubernetes' client
// libraries, which session does not otherwise carry, and a map lets the generator say so for every field it does not know,
// where a typed struct would drop it without a word. It makes no network call and reads no cluster.
//
// A field of level 2 (decision 0041: the token cookies, cookieDomain, forwarding the sign-in token, a client secret) is never
// guessed at: the report names it and says why, and the rest is still written.
package egcompat
