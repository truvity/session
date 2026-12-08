# Report: SecurityPolicy api-jwt

Every field of the policy has a line. Records are cited by number: they are in docs/decisions of the session repository, and 0041 sets what "drop-in" promises.

5 carried, 0 mapped with a difference, 3 not carried, 0 refused (level 2), 2 open (a setting not built yet), 6 notes.

## Not carried

- `jwt.providers[0].extractFrom (the default)`: Envoy Gateway reads the token from Authorization: Bearer and also from the access_token query parameter; session reads Authorization: Bearer only, because a token in a URL is logged and leaked (record 0040)
- `jwt.providers[1].extractFrom (the default)`: Envoy Gateway reads the token from Authorization: Bearer and also from the access_token query parameter; session reads Authorization: Bearer only, because a token in a URL is logged and leaked (record 0040)
- `jwt.providers[2]`: provider "legacy" names no issuer: session takes a token only from an issuer of the site, and finds the issuer by the token's iss, so a provider with no issuer cannot be carried; the provider is left out (record 0040)

## Open: settings 0041 lists that are not built yet

- `jwt.providers[0].remoteJWKS.uri`: session reads the issuer's keys from the jwks_uri of its discovery document, which is right when "https://issuer.example.com/realms/corp/protocol/openid-connect/certs" is that address; a key-set URI override is a small setting of record 0041 that is not built yet (record 0041)
- `jwt.providers[1].remoteJWKS.uri`: session reads the issuer's keys from the jwks_uri of its discovery document, which is right when "https://partner.example.net/jwks" is that address; a key-set URI override is a small setting of record 0041 that is not built yet (record 0041)

## Carried

- `targetRefs`: kept as written in the new policy: it is attached to what the old one was
- `jwt.providers[0].audiences`: routes[].bearer.audiences: the token's aud must contain one of them, exactly. The pairing of an audience with its provider is lost: session has one list for the route, so a token of one issuer with another provider's audience would pass (record 0040, record 0041)
- `jwt.providers[0].name`: issuers[].id corp: it is the idp claim of the identity header (record 0035)
- `jwt.providers[1].audiences`: routes[].bearer.audiences: the token's aud must contain one of them, exactly. The pairing of an audience with its provider is lost: session has one list for the route, so a token of one issuer with another provider's audience would pass (record 0040, record 0041)
- `jwt.providers[1].name`: issuers[].id partner: it is the idp claim of the identity header (record 0035)

## Notes and things to do

- `targetRefs`: the policy targets the Gateway "api-gateway": its only HTTPRoute in the input, api, is used
- `jwt.providers[0].issuer`: https://issuer.example.com/realms/corp is no login issuer of this site (the oidc filter names another, or there is none): it becomes issuers[0], id corp, verify-only (login: false): it has no client, is not on the sign-in page, and is trusted for the access tokens of callers alone, which are verified by the key set of its discovery document (record 0040, record 0041)
- `jwt.providers[1].issuer`: https://partner.example.net is no login issuer of this site (the oidc filter names another, or there is none): it becomes issuers[1], id partner, verify-only (login: false): it has no client, is not on the sign-in page, and is trusted for the access tokens of callers alone, which are verified by the key set of its discovery document (record 0040, record 0041)
- `issuers[].bearer.typ`: Envoy Gateway does not say what an issuer's access tokens look like; session wants the typ of the JWS header, at+jwt (RFC 9068) by default. An issuer whose tokens say JWT (sluis v1) needs issuers[].bearer.typ: JWT (record 0040)
- `issuers`: every issuer is verify-only (the policy has no oidc): nobody signs in at this site, so the site file has no client, no label and no scopes, and there is no client to register, no client-assertion key set and no session lifetime to set. The routes take a bearer only (record 0040, record 0041)
- `targetRefs`: the policy is on the Gateway, so the check also sees the request for /.well-known/oauth-protected-resource, which session serves: the site file has a public route for it. /_session/ needs none, the check lets its own prefix through (record 0040)

## What stays different after the move

These hold for every policy; they are not gaps of the generator (record 0041, "what stays different after the generator").

- Every issuer of this site is verify-only (login: false): nobody signs in, so there is no client to register, no callback, no logout, no cookie and no client-assertion key set (records 0040, 0041). See client-registration.txt.
- The routes take a bearer only: Authorization: Bearer <token> from an issuer of the site, with the aud the route names. A token in a query parameter or a cookie is not read (record 0040).
- A policy with claimToHeaders gets route mode identity-header: the upstream reads the claims in X-Session-Identity, a JWS signed by session, in place of one header for each claim (records 0016, 0035).
