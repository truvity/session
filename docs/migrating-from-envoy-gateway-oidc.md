# Migrating from Envoy Gateway's OIDC filter

For a site that runs behind Envoy Gateway with a `SecurityPolicy` that has `oidc` (people), `jwt` (callers with a token), or both, and that moves to session. It is the level-1 drop-in of [record 0041](decisions/0041-session-as-the-single-login-component.md) as record [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md) builds it: the same configuration, mostly, and the same behaviour a person sees (sign in at the issuer, come back to the page, stay signed in, sign out), with the tokens never in cookies. It is not a byte-for-byte replacement. What stays different is listed below, and the generator's report lists what it could not carry over for your policy.

## What the generator does

```sh
session from-securitypolicy --out-dir out securitypolicy.yaml httproute.yaml
```

It reads the `SecurityPolicy` and the `HTTPRoute` it protects (any number of files, or `-` for standard input; the kinds it does not use are ignored) and writes five files to `out/`:

| File | What it is |
| --- | --- |
| `site.yaml` | The site file ([design section 10](design.md#10-site-configuration)). It passes `session check`, which the generator runs on it before it writes it |
| `extauth-securitypolicy.yaml` | The `SecurityPolicy` of the same name and targets, with `extAuth` in place of `oidc` and `jwt`, and `headersToExtAuth` |
| `session-routes.yaml` | The `HTTPRoute` of `/_session/`, and of the protected resource metadata when a route takes a bearer. No `SecurityPolicy` goes on it |
| `client-registration.txt` | What to ask of the issuer's administrator, for each issuer: the redirect URI, the post-logout redirect URI, the back-channel logout URI, the JWKS URL, `private_key_jwt` |
| `report.md` | A line for every field of the policy: carried, carried with a difference, not carried, refused, open, and why, with the record. Read it first |

Flags: `--name` picks one policy when the input has several (one run makes one site), `--site` and `--host` say what the manifests do not (the site's name, its host), `--client-id` names the client you register at the issuer (it has no use in a policy with no `oidc`), `--session-service` is the name of session's Service. It makes no network call and reads no cluster.

The report is the contract of the migration. A field of level 2 (below) is refused with its reason and the rest is still written. A field the generator does not know is named and not guessed at.

## The order of the move

1. **Run the generator and read `report.md`.** Decide each "refused", "not carried" and "open" line before anything else. Check `site.yaml`: the routes, the `deny_redirect` matchers, the audience of a bearer route.
2. **Install session for the site.** Start it with the site file (see [the README](../README.md) and [examples/site.yaml](../examples/site.yaml)). It needs the keys of [docs/key-rotation.md](key-rotation.md). The issuer's `typ` for access tokens (`bearer.typ`) and its PAR support (`client.par`) are things Envoy Gateway never asked, and the generator cannot read from the policy: the report says which to check.
3. **Register the client again** at each issuer, from `client-registration.txt`. The client signs in with a key of session's, not a secret. The simplest road is a new client beside the old one, and the new client's id as `--client-id` (and `client.id` in the site file). Nothing changes for the people on the old filter.
4. **Apply `session-routes.yaml`**, then **replace the `SecurityPolicy`** with `extauth-securitypolicy.yaml` (`kubectl replace`, not a merge into the old object, or `oidc` stays). The policy is attached to what the old one was.
5. **Change the apps**: a sign-out link becomes a `POST` to `/_session/logout`; a front-end sends `X-Requested-With: XMLHttpRequest` on every state-changing request; an app that read the sign-in token moves to an exchange route or to the signed identity header `X-Session-Identity` (below).
6. **Clean up**: delete the old client secret and the old redirect URI at the issuer. People sign in once more at the move: Envoy Gateway's cookies mean nothing to session.

A rollback is the old `SecurityPolicy` again; the old client at the issuer is still there until step 6.

## What stays different

These hold for every policy; they are the migration notes of record 0041, not gaps.

- **The client is registered again** with session's key set and `private_key_jwt` in place of a client secret (records 0005 and 0033).
- **The callback is `https://<host>/_session/callback` and the logout is `POST /_session/logout`.** There is no `/oauth2/callback` alias and no `/logout` alias, and no `GET` logout. 0004 keeps one prefix, `/_session/`, on every site.
- **A front-end sends `X-Requested-With: XMLHttpRequest`** on every state-changing request, with an `Origin` or `Sec-Fetch-Site` of the site's own (record 0015).
- **No token is in a cookie.** One sealed session cookie, `__Host-<site>`, and two short-lived ones for the sign-in. The tokens stay in session's store.
- **The app gets an identity header, not a token.** `X-Session-Identity` is a JWS signed by session with `sub`, `idp` and `groups`, verified against `/_session/jwks`. An app that needs a token for an API gets an exchange route: a token for that API's audience (RFC 8693), not the sign-in token.

## Level 2: refused

Record 0041 refuses these, because they break 0001 and 0005. The generator names each, with its reason, and writes the rest.

| Field | Why |
| --- | --- |
| `oidc.clientSecret` | session never holds a client secret: the client signs in with `private_key_jwt` |
| `oidc.forwardAccessToken: true` | One sign-in token valid on every API is what session's per-audience tokens replace |
| `oidc.cookieNames` | The eight token cookies are not session's: it keeps no token in a cookie |
| `oidc.cookieDomain` | `__Host-` cookies carry no `Domain`: a site on several hosts is several sites |
| `oidc.cookieConfig.sameSite: None` | It would drop the cookie's CSRF protection; session's cookie is `Lax` and not a setting |
| `oidc.disableTokenEncryption: true` | A session record is always sealed |

## The field table

Each field of `oidc` and `jwt`, and what the generator does with it. "Built" means a setting of the site file that this change adds (record 0043).

### `oidc`

| EG field | session | Outcome |
| --- | --- | --- |
| `provider.issuer` | `issuers[].issuer`; the discovery is read at start | carried |
| `provider.authorizationEndpoint`, `tokenEndpoint`, `endSessionEndpoint` | `issuers[].endpoints.authorization`, `.token`, `.end_session` (built) | carried |
| `provider.backendRefs`, `backendSettings` | an address override for the issuer | open (0041 lists it, not built) |
| `clientID` | `issuers[].client.id` | carried |
| `clientIDRef` | the client id is in a Secret the generator does not read: `--client-id` | not carried |
| `clientSecret` | `private_key_jwt` | **refused** |
| `scopes` | `issuers[].scopes`, `openid` first | carried |
| `resources` | `issuers[].resources` (built): `resource=` on the authorization request and the code request | carried |
| `redirectURL` | `https://<host>/_session/callback`; the old address is to be removed at the issuer | not carried |
| `logoutPath` | `POST /_session/logout` | not carried |
| `postLogoutRedirect.uri`, `.disabled` | `signin.post_logout_redirect` (built): a path, an `https` URL, or `none`. The template `%REQ(x-forwarded-proto)%://%REQ(:authority)%/path` becomes the path | carried |
| `denyRedirect.headers[]` | `routes[].deny_redirect.headers` (built): `exact`, `prefix`, `suffix`, `regex`. The headers go to `headersToExtAuth` | carried |
| `forwardAccessToken` | `true` is refused (level 2); `false` is what session does | **refused** when `true`, carried when `false` |
| `forwardIDToken.header` | route mode `identity-header` and `X-Session-Identity` | carried with a difference |
| `cookieNames`, `cookieDomain`, `cookieConfig.sameSite: None`, `disableTokenEncryption: true` | see the level 2 table above | **refused** |
| `cookieConfig.sameSite: Lax` | session's cookie is `Lax` | carried |
| `defaultTokenTTL` | a default lifetime for an exchange when the issuer omits `expires_in` | open (not built) |
| `refreshToken`, `defaultRefreshTokenTTL` | session refreshes under the exchange lock when a route needs a token; the session's life is `session.idle` and `session.max` | carried with a difference, or not carried |
| `csrfTokenTTL`, `codeVerifierTTL` | the sign-in transaction lives 10 minutes, fixed | not carried |
| `passThroughAuthHeader` | with `jwt`: `callers: both`. Without: `callers: browser` | carried with a difference |
| (the redirect of every unauthenticated request) | `unauthenticated: redirect` on every route | carried with a difference |

### `jwt`

| EG field | session | Outcome |
| --- | --- | --- |
| `providers[].name` | `issuers[].id`, the `idp` claim of the identity header | carried |
| `providers[].issuer` | the issuer of the token's `iss`; one of the site's issuers: the `oidc` issuer's entry when it is the same, else a verify-only entry (`login: false`, below). A provider with none is left out | carried, or not carried |
| `providers[].audiences` | `routes[].bearer.audiences` (built), up to 8; one for the whole route, not for each provider | carried with a difference |
| `providers[].remoteJWKS.uri` | the issuer's discovery `jwks_uri` | open (a key-set URI override is not built) |
| `providers[].remoteJWKS.cacheDuration`, `failedRefetchDuration` | session's own cache rules (the issuer's `Cache-Control`, a floor of 10 seconds) | not carried |
| `providers[].localJWKS` | a local key set | open (not built) |
| `providers[].claimToHeaders` | route mode `identity-header` | carried with a difference |
| `providers[].recomputeRoute` | routing is the proxy's | not carried |
| `providers[].extractFrom.headers` (`Authorization`, `Bearer `) | what session reads | carried |
| `providers[].extractFrom.cookies`, `.params`, and the default's `access_token` query parameter | a token in a cookie or a URL is not read | not carried |
| `optional`, `failOpen` | session fails closed; a route that takes no token is a `public` route | not carried |

An issuer is a login issuer when the policy's `oidc` section signs people in through it. A `jwt` provider whose issuer is the `oidc` issuer stays that one entry: it signs people in and verifies bearers. A `jwt` provider whose issuer no `oidc` provider names becomes a verify-only entry ([record 0040's amendment of 2026-12-08](decisions/0040-bearer-callers-beside-browsers.md#amendment-of-2026-12-08-verify-only-issuers-the-audience-list-and-what-is-on-master), record 0041):

```yaml
  - id: robots
    login: false
    issuer: https://robots.example.net/realms/robots
```

It has an `id` (from the provider's `name`), an `issuer` and, as a comment to uncomment, `bearer.typ`. It has no `client`, `scopes`, `label`, `resources` or `endpoints`: nobody signs in at it, it is not on the sign-in page, and `client-registration.txt` has nothing to register at it. Its discovery document is read at start for the `jwks_uri` that verifies its tokens.

A policy with `jwt` and no `oidc` has no login issuer, so every issuer is verify-only, and the site serves bearer routes (and the public route for the metadata) only. Such a site has no client, no sign-in and no client-assertion ring: `--client-id` has nothing to name (the report says so), `client-registration.txt` says that there is nothing to register, and the report's notes about a client, a callback and cookies are replaced by notes about the bearer.

An earlier version of the generator wrote a login client for such a provider. The output for a policy with a foreign `jwt` provider changed with this change: regenerate it, and take the client of that issuer out of the installation if it was made for it.

### Other fields of the policy

| EG field | Outcome |
| --- | --- |
| `targetRefs`, `targetRef`, `targetSelectors`, `mergeType` | kept as written in the new policy |
| `cors` | kept as written |
| `extAuth` (an existing one) | not carried: the new policy has session's |
| `authorization` | not carried: its rules read the jwt filter's claims; say the same in session's route table and policy bundle ([docs/policy.md](policy.md)) |
| `csrf` | not carried: session has its own rule (record 0015). A route whose upstream serves its own forms, which cannot send `X-Requested-With`, may set the route key `csrf: same-origin` in the site file (record 0049); the generator never writes it |
| `basicAuth`, `apiKeyAuth` | not carried: session offers one front door |
| anything else | named in the report, not carried, never guessed |

## The routes

A path of the `HTTPRoute` becomes a route of the site file. The Gateway API's `PathPrefix /app` is `/app` and `/app/...` and never `/apple`, so it becomes the exact route `/app` and the prefix route `/app/`. A path that is a regular expression, a path under `/_session/`, and a match on a header, a query parameter or the method are not carried (session routes on the path alone), and the report says so. With no `HTTPRoute` in the input, the site file has one catch-all route, `/`, and `--host` says the host. A policy attached to a `Gateway` gets a public route for `/.well-known/oauth-protected-resource`, because the check sees that request too.

## Example

An `oidc` policy with `denyRedirect`, `resources`, a post-logout redirect and `forwardIDToken` gives a site file like:

```yaml
site: docs
host: docs.example.com
issuers:
  - id: login
    label: issuer.example.com
    issuer: https://issuer.example.com/realms/corp
    client:
      id: docs-session
      auth: private_key_jwt
    scopes: [openid, profile, email]
    resources: [https://api.example.com/]
signin:
  post_logout_redirect: /loggedout
routes:
  - match: { prefix: /app/ }
    mode: identity-header
    unauthenticated: redirect
    deny_redirect:
      headers:
        - { name: x-requested-with, exact: XMLHttpRequest }
```

The test inputs and the generator's output for them are under [internal/egcompat/testdata](../internal/egcompat/testdata): an `oidc` policy, `oidc` with `jwt`, `jwt` alone, and one that has every field of level 2.

## Not done

Open points of record 0041 that stay open here: the address override, the default token lifetime, the key-set URI override and the local key set; several sites from several policies in one run (0039); a conformance scenario that runs the generated files through Envoy Gateway, which the suite does not run today.
