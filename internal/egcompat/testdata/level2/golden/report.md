# Report: SecurityPolicy shop

Every field of the policy has a line. Records are cited by number: they are in docs/decisions of the session repository, and 0041 sets what "drop-in" promises.

6 carried, 5 mapped with a difference, 17 not carried, 6 refused (level 2), 3 open (a setting not built yet), 4 notes.

## Refused: level 2, which breaks 0001 and 0005

- `oidc.clientSecret`: session never holds a client secret: the client signs in with private_key_jwt, a key of session's own (the key port's client-assertion purpose, published at /_session/jwks). Register the client with that key set, and retire the secret when the move is over (a rollback needs it) (record 0005, record 0033)
- `oidc.forwardAccessToken`: one sign-in token valid on every API is what session's per-audience tokens replace. An app that needs a token gets an exchange route (mode exchange, a token for its own audience), or reads the signed identity header X-Session-Identity. An issuer with no token exchange (sluis v1) leaves the identity header alone. The route is written without the token: an app that reads it does not work until it is changed (record 0005, record 0016, record 0033, record 0041)
- `oidc.cookieNames`: the token cookies are not session's: Envoy Gateway keeps the tokens in eight cookies, session keeps one sealed session cookie (__Host-<site>, plus two short-lived ones for the sign-in) with no token in any of them (record 0004, record 0006, record 0041)
- `oidc.cookieDomain`: the cookie is __Host-<site>, which a browser binds to one host and which cannot carry a Domain ("example.com"): a site on several hosts is several sites, record 0039 (record 0004, record 0041)
- `oidc.cookieConfig.sameSite`: None would drop the CSRF protection of the cookie; session's cookie is Lax and not a setting (record 0004, record 0041)
- `oidc.disableTokenEncryption`: a session record is always sealed, and no token leaves the server's store (record 0006, record 0041)

## Not carried

- `oidc.clientIDRef`: the client id lives in a Secret, which this generator does not read: it is --client-id, or session-<site>; a client id is no secret, and the site file holds it (record 0005)
- `oidc.redirectURL`: the callback is https://shop.example.com/_session/callback and no alias is offered ("%REQ(x-forwarded-proto)%://%REQ(:authority)%/auth/callback" is the old one): register the new redirect URI at the issuer and remove the old one after the move (record 0004, record 0041)
- `oidc.logoutPath`: session's logout is POST /_session/logout with the CSRF header, which answers JSON or a 303; no GET signs out and there is no /sign-out alias: change the app's sign-out link to that POST, or to the sign-out page /_session/signout (record 0015, record 0031, record 0041, record 0054)
- `oidc.postLogoutRedirect.uri`: "%REQ(x-forwarded-proto)%://shop-admin.example.com/bye" uses an Envoy command operator other than the origin of the request, which a site file cannot say; the site's root is used: write the address as a path or an https URL (record 0041)
- `oidc.refreshToken`: false cannot be said: session refreshes the sign-in token when a route of mode exchange needs a token (with session.refresh_every_route, on every route with a session), and ends the session on invalid_grant (record 0016)
- `oidc.csrfTokenTTL`: the sign-in transaction (state, nonce, PKCE verifier) lives 10 minutes, sealed and used once, and is not a setting (record 0004)
- `oidc.codeVerifierTTL`: the sign-in transaction (state, nonce, PKCE verifier) lives 10 minutes, sealed and used once, and is not a setting (record 0004)
- `jwt.optional`: a route that takes no token is a public route, and session fails closed; a presented token that is bad is a 401 whatever the route (record 0011, record 0040)
- `jwt.providers[0].remoteJWKS.cacheDuration`: session keeps the issuer's keys for its Cache-Control (one minute to an hour, five when it says nothing) and fetches at most once in 10 seconds: not a setting (record 0040)
- `jwt.providers[0].recomputeRoute`: routing is the proxy's, and the check decides after the route is chosen (record 0011)
- `jwt.providers[0].extractFrom.cookies`: a token in a cookie is an ambient credential that a page can be made to send; a bearer is read from Authorization only (record 0040)
- `jwt.providers[0].extractFrom.params`: a token in the query is logged and leaked by referrers; a bearer is read from Authorization only (record 0040)
- `oidc.newFieldOfALaterVersion`: not a field this generator knows; nothing of it is carried over, and nothing is guessed (record 0041)
- `extAuth`: the policy already had an extAuth; the new policy has session's, and a route has one (record 0011)
- `authorization`: its rules read the jwt filter's claims and the client's address, and the jwt filter is gone: say the same in session's route table and policy bundle (docs/policy.md), and keep a client-address rule in the proxy (record 0007, record 0011)
- `csrf`: session has its own CSRF rule: X-Requested-With on a state-changing request, an Origin or Sec-Fetch-Site of the site's own; two schemes on one route would refuse each other. Envoy's filter compares the origin and asks for no header: the route key csrf: same-origin is the rule nearest to it, and the site's owner sets it (record 0015, record 0049)
- `HTTPRoute path /_session/x`: the prefix /_session/ is session's own and runs without a check: the HTTPRoute of /_session/ in session-routes.yaml serves it, and a route of the site file may not match it (record 0004)

## Open: settings 0041 lists that are not built yet

- `oidc.provider.backendRefs`: an address override for the issuer (where session dials) is a small setting of record 0041 that is not built yet; session dials the issuer's URL (record 0041)
- `oidc.defaultTokenTTL`: a default lifetime for an exchanged token when the issuer sends no expires_in is a small setting of record 0041 that is not built yet; session reads expires_in and has no default (record 0041)
- `jwt.providers[0].remoteJWKS.uri`: session reads the issuer's keys from the jwks_uri of its discovery document, which is right when "https://issuer.example.com/realms/shop/certs" is that address; a key-set URI override is a small setting of record 0041 that is not built yet (record 0041)

## Carried with a difference

- `oidc.passThroughAuthHeader`: true with a jwt filter: the route takes a person's session or a caller's bearer, callers: both. A bearer that is presented is judged alone, and a bad one is a 401, never a redirect and never the cookie (record 0040)
- `oidc.forwardIDToken`: route mode identity-header: the upstream gets X-Session-Identity, a JWS signed by session with sub, idp and groups, in place of the ID token in "x-id-token". The app verifies it against /_session/jwks (record 0016, record 0035)
- `oidc (unauthenticated requests)`: Envoy Gateway redirects every unauthenticated request, so the routes are written with unauthenticated: redirect; a request a denyRedirect matcher matches gets the 401 and the login address instead (record 0041)
- `jwt.providers[0].claimToHeaders`: route mode identity-header: the upstream gets the claims it needs in X-Session-Identity, a JWS signed by session, in place of one header for each claim (record 0016, record 0035)
- `HTTPRoute path /orders/[0-9]+`: session's routes are exact paths and prefixes: the prefix /orders/, which every path of the expression has, is a route of the site file. It covers more than the expression, and the proxy still sends the check only what the expression matches (record 0011)

## Carried

- `targetRefs`: kept as written in the new policy: it is attached to what the old one was
- `oidc.provider.issuer`: issuers[].issuer; its discovery document is read at start (record 0034)
- `oidc.scopes`: issuers[].scopes, with openid first: Envoy Gateway adds it itself and session wants it written (record 0034)
- `jwt.providers[0].issuer`: the same issuer as the oidc filter's: issuers[].id login serves both, its tokens are verified by its discovery's key set (record 0040)
- `jwt.providers[0].audiences`: routes[].bearer.audiences: the token's aud must contain one of them, exactly. The pairing of an audience with its provider is lost: session has one list for the route, so a token of one issuer with another provider's audience would pass (record 0040, record 0041)
- `jwt.providers[0].name`: issuers[].id login: it is the idp claim of the identity header (record 0035)

## Notes and things to do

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
