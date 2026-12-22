# Report: SecurityPolicy portal-auth

Every field of the policy has a line. Records are cited by number: they are in docs/decisions of the session repository, and 0041 sets what "drop-in" promises.

9 carried, 2 mapped with a difference, 2 not carried, 1 refused (level 2), 2 open (a setting not built yet), 5 notes.

## Refused: level 2, which breaks 0001 and 0005

- `oidc.clientSecret`: session never holds a client secret: the client signs in with private_key_jwt, a key of session's own (the key port's client-assertion purpose, published at /_session/jwks). Register the client with that key set, and retire the secret when the move is over (a rollback needs it) (record 0005, record 0033)

## Not carried

- `jwt.providers[0].extractFrom (the default)`: Envoy Gateway reads the token from Authorization: Bearer and also from the access_token query parameter; session reads Authorization: Bearer only, because a token in a URL is logged and leaked (record 0040)
- `jwt.providers[1].extractFrom (the default)`: Envoy Gateway reads the token from Authorization: Bearer and also from the access_token query parameter; session reads Authorization: Bearer only, because a token in a URL is logged and leaked (record 0040)

## Open: settings 0041 lists that are not built yet

- `jwt.providers[0].remoteJWKS.uri`: session reads the issuer's keys from the jwks_uri of its discovery document, which is right when "https://issuer.example.com/realms/corp/protocol/openid-connect/certs" is that address; a key-set URI override is a small setting of record 0041 that is not built yet (record 0041)
- `jwt.providers[1].remoteJWKS.uri`: session reads the issuer's keys from the jwks_uri of its discovery document, which is right when "https://robots.example.net/realms/robots/protocol/openid-connect/certs" is that address; a key-set URI override is a small setting of record 0041 that is not built yet (record 0041)

## Carried with a difference

- `oidc.passThroughAuthHeader`: true with a jwt filter: the route takes a person's session or a caller's bearer, callers: both. A bearer that is presented is judged alone, and a bad one is a 401, never a redirect and never the cookie (record 0040)
- `oidc (unauthenticated requests)`: Envoy Gateway redirects every unauthenticated request, so the routes are written with unauthenticated: redirect; a request a denyRedirect matcher matches gets the 401 and the login address instead (record 0041)

## Carried

- `targetRefs`: kept as written in the new policy: it is attached to what the old one was
- `oidc.provider.issuer`: issuers[].issuer; its discovery document is read at start (record 0034)
- `oidc.clientID`: issuers[].client.id; the client is registered again with private_key_jwt (see client-registration.txt) (record 0005)
- `oidc.scopes`: issuers[].scopes, with openid first: Envoy Gateway adds it itself and session wants it written (record 0034)
- `jwt.providers[0].issuer`: the same issuer as the oidc filter's: issuers[].id login serves both, its tokens are verified by its discovery's key set (record 0040)
- `jwt.providers[0].audiences`: routes[].bearer.audiences: the token's aud must contain one of them, exactly. The pairing of an audience with its provider is lost: session has one list for the route, so a token of one issuer with another provider's audience would pass (record 0040, record 0041)
- `jwt.providers[0].name`: issuers[].id login: it is the idp claim of the identity header (record 0035)
- `jwt.providers[1].audiences`: routes[].bearer.audiences: the token's aud must contain one of them, exactly. The pairing of an audience with its provider is lost: session has one list for the route, so a token of one issuer with another provider's audience would pass (record 0040, record 0041)
- `jwt.providers[1].name`: issuers[].id robots: it is the idp claim of the identity header (record 0035)

## Notes and things to do

- `jwt.providers[1].issuer`: https://robots.example.net/realms/robots is no login issuer of this site (the oidc filter names another, or there is none): it becomes issuers[1], id robots, verify-only (login: false): it has no client, is not on the sign-in page, and is trusted for the access tokens of callers alone, which are verified by the key set of its discovery document (record 0040, record 0041)
- `issuers[].bearer.typ`: Envoy Gateway does not say what an issuer's access tokens look like; session wants the typ of the JWS header, at+jwt (RFC 9068) by default. An issuer whose tokens say JWT (sluis v1) needs issuers[].bearer.typ: JWT (record 0040)
- `routes[].csrf`: a state-changing request (any method but GET, HEAD and OPTIONS) without X-Requested-With: XMLHttpRequest gets a 403, reads that a front-end sends as a POST (gRPC-web, Connect) among them. Look at what the upstream's own pages send: when they send no such header, the page needs it, or the route needs csrf: same-origin (docs/migrating-from-envoy-gateway-oidc.md, "State-changing requests") (record 0015, record 0049)
- `issuers[].client.par`: session asks the issuer for a pushed authorization request (PAR) and refuses to start at an issuer that has none; for an issuer with no PAR endpoint (sluis v1) pass --no-par, which writes client.par: unavailable. The generator reads no issuer, so it cannot tell (record 0005, record 0033)
- `session`: session.idle and session.max are left to their defaults (30m and 8h): Envoy Gateway's token lifetimes are not session lifetimes (record 0016)

## What stays different after the move

These hold for every policy; they are not gaps of the generator (record 0041, "what stays different after the generator").

- The client is registered again at the issuer with session's key set and private_key_jwt, in place of the client secret (records 0005, 0033). See client-registration.txt.
- The callback is https://<host>/_session/callback and the logout is POST /_session/logout. There is no /oauth2/callback alias and no /logout alias (record 0041, the design-owner defaults).
- A front-end sends X-Requested-With: XMLHttpRequest on every state-changing request (record 0015).
- The tokens are never in cookies: one sealed session cookie (__Host-<site>) replaces Envoy Gateway's token cookies (records 0004, 0006).
- An app that read the sign-in token in Authorization moves to an exchange route or to the signed identity header X-Session-Identity (records 0016, 0035, 0041).
