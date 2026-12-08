# Report: SecurityPolicy api-jwt

Every field of the policy has a line. Records are cited by number: they are in docs/decisions of the session repository, and 0041 sets what "drop-in" promises.

5 carried, 0 mapped with a difference, 3 not carried, 0 refused (level 2), 2 open (a setting not built yet), 7 notes.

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
- `jwt.providers[0].issuer`: https://issuer.example.com/realms/corp is no login issuer of this site (the oidc filter names another, or there is none): it becomes issuers[0], id corp, for its tokens only. A verify-only entry (login: false, no client) is an amendment of record 0040 that 0041 decides and this change does not build, so the entry carries a login client, session-api, which must exist at that issuer or be taken out once the amendment lands, and the sign-in page lists it (record 0040, record 0041)
- `jwt.providers[1].issuer`: https://partner.example.net is no login issuer of this site (the oidc filter names another, or there is none): it becomes issuers[1], id partner, for its tokens only. A verify-only entry (login: false, no client) is an amendment of record 0040 that 0041 decides and this change does not build, so the entry carries a login client, session-api, which must exist at that issuer or be taken out once the amendment lands, and the sign-in page lists it (record 0040, record 0041)
- `issuers[].bearer.typ`: Envoy Gateway does not say what an issuer's access tokens look like; session wants the typ of the JWS header, at+jwt (RFC 9068) by default. An issuer whose tokens say JWT (sluis v1) needs issuers[].bearer.typ: JWT (record 0040)
- `issuers[].client.par`: session asks the issuer for a pushed authorization request (PAR) and refuses to start at an issuer that has none; for an issuer with no PAR endpoint (sluis v1) set client.par: unavailable. The generator reads no issuer, so it cannot tell (record 0005, record 0033)
- `session`: session.idle and session.max are left to their defaults (30m and 8h): Envoy Gateway's token lifetimes are not session lifetimes (record 0016)
- `targetRefs`: the policy is on the Gateway, so the check also sees the request for /.well-known/oauth-protected-resource, which session serves: the site file has a public route for it. /_session/ needs none, the check lets its own prefix through (record 0040)

## What stays different after the move

These hold for every policy; they are not gaps of the generator (record 0041, "what stays different after the generator").

- The client is registered again at the issuer with session's key set and private_key_jwt, in place of the client secret (records 0005, 0033). See client-registration.txt.
- The callback is https://<host>/_session/callback and the logout is POST /_session/logout. There is no /oauth2/callback alias and no /logout alias (record 0041, the design-owner defaults).
- A front-end sends X-Requested-With: XMLHttpRequest on every state-changing request (record 0015).
- The tokens are never in cookies: one sealed session cookie (__Host-<site>) replaces Envoy Gateway's token cookies (records 0004, 0006).
- An app that read the sign-in token in Authorization moves to an exchange route or to the signed identity header X-Session-Identity (records 0016, 0035, 0041).
