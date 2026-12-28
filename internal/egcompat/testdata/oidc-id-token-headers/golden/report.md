# Report: SecurityPolicy console

Every field of the policy has a line. Records are cited by number: they are in docs/decisions of the session repository, and 0041 sets what "drop-in" promises.

4 carried, 6 mapped with a difference, 6 not carried, 1 refused (level 2), 0 open (a setting not built yet), 7 notes.

## Refused: level 2, which breaks 0001 and 0005

- `oidc.clientSecret`: session never holds a client secret: the client signs in with private_key_jwt, a key of session's own (the key port's client-assertion purpose, published at /_session/jwks). Register the client with that key set, and retire the secret when the move is over (a rollback needs it) (record 0005, record 0033)

## Not carried

- `oidc.redirectURL`: the callback is https://console.example.com/_session/callback and no alias is offered ("https://console.example.com/oauth2/callback" is the old one): register the new redirect URI at the issuer and remove the old one after the move (record 0004, record 0041)
- `oidc.logoutPath`: session's logout is POST /_session/logout with the CSRF header, which answers JSON or a 303; no GET signs out and there is no /logout alias: change the app's sign-out link to that POST, or to the sign-out page /_session/signout (record 0015, record 0031, record 0041, record 0054)
- `jwt`: no route takes a bearer in the generated site (see oidc.passThroughAuthHeader), so the jwt providers verify nothing (record 0040)
- `jwt.providers[0].claimToHeaders`: the upstream no longer gets x-email (email), and X-Session-Identity (sub, idp, groups) does not have the claim: an upstream that needs the header does not work behind session until it does without. Keep the proxy's removal of a client's own header of that name: session sets none and removes none (record 0016, record 0035)
- `csrf`: session has its own CSRF rule: X-Requested-With on a state-changing request, an Origin or Sec-Fetch-Site of the site's own; two schemes on one route would refuse each other. Envoy's filter compares the origin and asks for no header: the route key csrf: same-origin is the rule nearest to it, and the site's owner sets it (record 0015, record 0049)
- `HTTPRoute path [a-z]+/status`: a RegularExpression match is implementation-specific and session's routes are exact paths and prefixes: write the paths the expression covers as prefixes in the site file, or the check refuses them (record 0011)

## Carried with a difference

- `oidc.clientID`: --client-id console-session is issuers[].client.id: a new client, registered with private_key_jwt (see client-registration.txt). The old client console and its secret stay at the issuer until the move is over, because a rollback needs them (record 0005)
- `oidc.forwardIDToken`: route mode identity-header: the upstream gets X-Session-Identity, a JWS signed by session with sub, idp and groups, in place of the ID token in "x-id-token". The app verifies it against /_session/jwks (record 0016, record 0035)
- `oidc.refreshToken`: session refreshes the sign-in token when a route of mode exchange needs a token, and ends the session on invalid_grant; a route of mode session notices that the access token ended only with session.refresh_every_route: true (record 0061) (record 0016)
- `oidc (unauthenticated requests)`: Envoy Gateway redirects every unauthenticated request, so the routes are written with unauthenticated: redirect; a request a denyRedirect matcher matches gets the 401 and the login address instead (record 0041)
- `jwt.providers[0].claimToHeaders`: the upstream no longer gets x-user (sub): the claim is in X-Session-Identity, which the upstream has to verify and read. Keep the proxy's removal of a client's own header of that name: session sets none and removes none (record 0016, record 0035)
- `HTTPRoute path ^/v1/items/[^/]+/view$`: session's routes are exact paths and prefixes: the prefix /v1/items/, which every path of the expression has, is a route of the site file. It covers more than the expression, and the proxy still sends the check only what the expression matches (record 0011)

## Carried

- `targetRefs`: kept as written in the new policy: it is attached to what the old one was
- `oidc.provider.issuer`: issuers[].issuer; its discovery document is read at start (record 0034)
- `oidc.scopes`: issuers[].scopes, with openid first: Envoy Gateway adds it itself and session wants it written (record 0034)
- `oidc.cookieConfig.sameSite`: Lax is session's cookie, fixed (record 0004)

## Notes and things to do

- `oidc.passThroughAuthHeader`: false or unset with a jwt filter: Envoy Gateway's oidc filter still wants its own cookie on every request, so a caller's token never got in on its own; the route is callers: browser, and the jwt providers below are not carried. Set passThroughAuthHeader to true to get callers: both (record 0040)
- `targetRefs`: the policy targets the rule app of the HTTPRoute "console": the paths of its other rules are not routes of the site file, because the check never sees them
- `HTTPRoute matches`: a match on a header, a query parameter or the method is not carried: session's routes match on the path only, so a route that the HTTPRoute split by those is one route here (record 0011)
- `issuers[].bearer.typ`: Envoy Gateway does not say what an issuer's access tokens look like; session wants the typ of the JWS header, at+jwt (RFC 9068) by default. An issuer whose tokens say JWT (sluis v1) needs issuers[].bearer.typ: JWT (record 0040)
- `routes[].csrf`: a state-changing request (any method but GET, HEAD and OPTIONS) without X-Requested-With: XMLHttpRequest gets a 403, reads that a front-end sends as a POST (gRPC-web, Connect) among them. Look at what the upstream's own pages send: when they send no such header, the page needs it, or the route needs csrf: same-origin (docs/migrating-from-envoy-gateway-oidc.md, "State-changing requests") (record 0015, record 0049)
- `issuers[].client.par`: unavailable, by --no-par: the authorization request goes on the browser's URL. session does not start when the issuer's discovery document does offer PAR (record 0033)
- `session`: session.idle and session.max are left to their defaults (30m and 8h): Envoy Gateway's token lifetimes are not session lifetimes (record 0016)

## What stays different after the move

These hold for every policy; they are not gaps of the generator (record 0041, "what stays different after the generator").

- The client is registered again at the issuer with session's key set and private_key_jwt, in place of the client secret (records 0005, 0033). See client-registration.txt.
- The callback is https://<host>/_session/callback and the logout is POST /_session/logout. There is no /oauth2/callback alias and no /logout alias (record 0041, the design-owner defaults).
- A front-end sends X-Requested-With: XMLHttpRequest on every state-changing request (record 0015).
- The tokens are never in cookies: one sealed session cookie (__Host-<site>) replaces Envoy Gateway's token cookies (records 0004, 0006).
- An app that read the sign-in token in Authorization moves to an exchange route or to the signed identity header X-Session-Identity (records 0016, 0035, 0041).
