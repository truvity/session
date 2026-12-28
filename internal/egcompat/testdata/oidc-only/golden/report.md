# Report: SecurityPolicy docs-oidc

Every field of the policy has a line. Records are cited by number: they are in docs/decisions of the session repository, and 0041 sets what "drop-in" promises.

11 carried, 3 mapped with a difference, 3 not carried, 1 refused (level 2), 0 open (a setting not built yet), 4 notes.

## Refused: level 2, which breaks 0001 and 0005

- `oidc.clientSecret`: session never holds a client secret: the client signs in with private_key_jwt, a key of session's own (the key port's client-assertion purpose, published at /_session/jwks). Register the client with that key set, and retire the secret when the move is over (a rollback needs it) (record 0005, record 0033)

## Not carried

- `oidc.redirectURL`: the callback is https://docs.example.com/_session/callback and no alias is offered ("https://docs.example.com/oauth2/callback" is the old one): register the new redirect URI at the issuer and remove the old one after the move (record 0004, record 0041)
- `oidc.logoutPath`: session's logout is POST /_session/logout with the CSRF header, which answers JSON or a 303; no GET signs out and there is no /logout alias: change the app's sign-out link to that POST, or to the sign-out page /_session/signout (record 0015, record 0031, record 0041, record 0054)
- `oidc.defaultRefreshTokenTTL`: how long a session lives is session.idle and session.max, not the refresh token's lifetime (record 0016)

## Carried with a difference

- `oidc.forwardIDToken`: route mode identity-header: the upstream gets X-Session-Identity, a JWS signed by session with sub, idp and groups, in place of the ID token in "x-id-token". The app verifies it against /_session/jwks (record 0016, record 0035)
- `oidc.refreshToken`: session refreshes the sign-in token when a route of mode exchange needs a token, and ends the session on invalid_grant; a route of mode session notices that the access token ended only with session.refresh_every_route: true (record 0061) (record 0016)
- `oidc (unauthenticated requests)`: Envoy Gateway redirects every unauthenticated request, so the routes are written with unauthenticated: redirect; a request a denyRedirect matcher matches gets the 401 and the login address instead (record 0041)

## Carried

- `targetRefs`: kept as written in the new policy: it is attached to what the old one was
- `oidc.provider.issuer`: issuers[].issuer; its discovery document is read at start (record 0034)
- `oidc.provider.authorizationEndpoint`: issuers[].endpoints.authorization, which replaces the discovery document's endpoint; the rest of the discovery is still read (record 0041)
- `oidc.clientID`: issuers[].client.id; the client is registered again with private_key_jwt (see client-registration.txt) (record 0005)
- `oidc.scopes`: issuers[].scopes, with openid first: Envoy Gateway adds it itself and session wants it written (record 0034)
- `oidc.resources`: issuers[].resources: sent as resource= on the authorization request and on the redeeming of the code (RFC 8707) (record 0041)
- `oidc.postLogoutRedirect.uri`: signin.post_logout_redirect: the template names the request's own origin, so it is the path /loggedout of the site; register https://docs.example.com/loggedout as the post-logout redirect URI (record 0041)
- `oidc.denyRedirect.headers[0]`: routes[].deny_redirect.headers: a request whose x-requested-with header matches (exact) gets the 401, not the redirect. The header is added to headersToExtAuth, or the check never sees it (record 0041)
- `oidc.denyRedirect.headers[1]`: routes[].deny_redirect.headers: a request whose accept header matches (prefix) gets the 401, not the redirect. The header is added to headersToExtAuth, or the check never sees it (record 0041)
- `oidc.cookieConfig.sameSite`: Lax is session's cookie, fixed (record 0004)
- `cors`: kept as written in the new policy: the browser's cross-origin rules are the proxy's, and extAuth leaves them alone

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
