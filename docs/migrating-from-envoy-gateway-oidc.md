# Migrating from Envoy Gateway's OIDC filter

For a site that runs behind Envoy Gateway with a `SecurityPolicy` that has `oidc` (people), `jwt` (callers with a token), or both, and that moves to session. You keep your configuration, mostly, and a person sees the same behaviour (sign in at the issuer, come back to the page, stay signed in, sign out), with the tokens never in cookies. Records [0041](decisions/0041-session-as-the-single-login-component.md) and [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md) give the reasons. It is not a byte-for-byte replacement. What stays different is listed below, and the generator's report lists what it could not carry over for your policy.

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

Flags: `--name` picks one policy when the input has several (one run makes one site), `--site` and `--host` say what the manifests do not (the site's name, its host), `--client-id` names the client you register at the issuer, in place of the policy's (it has no use in a policy with no `oidc`), `--no-par` writes `client.par: unavailable` for an issuer with no pushed authorization request endpoint, `--session-service` is the name of session's Service. It makes no network call and reads no cluster.

The report is the contract of the migration. A field that session [refuses](#what-session-refuses) is named with its reason and the rest is still written. A field the generator does not know is named and not guessed at.

## The order of the move

1. **Run the generator and read `report.md`.** Decide each "refused", "not carried" and "open" line before anything else. Check `site.yaml`: the routes, the `deny_redirect` matchers, the audience of a bearer route.
2. **Install session for the site.** Start it with the site file (see [the README](../README.md) and [examples/site.yaml](../examples/site.yaml)). It needs the keys of [docs/key-rotation.md](key-rotation.md). The issuer's `typ` for access tokens (`bearer.typ`) and its PAR support (`client.par`) are things Envoy Gateway never asked, and the generator cannot read from the policy: the report says which to check.
3. **Register the client again** at each issuer, from `client-registration.txt`. The client signs in with a key of session's, not a secret. The simplest road is a new client beside the old one, and the new client's id as `--client-id` (and `client.id` in the site file). Nothing changes for the people on the old filter.
4. **Change the apps**: a sign-out link becomes a `POST` to `/_session/logout`, or a link to the sign-out page `/_session/signout`; a front-end sends `X-Requested-With: XMLHttpRequest` on every state-changing request, or its route sets `csrf: same-origin` ([State-changing requests](#state-changing-requests)); an app that read the sign-in token moves to an exchange route or to the signed identity header `X-Session-Identity` (below). An app that reads a header the policy made from a claim (`claimToHeaders`) gets it no longer.
5. **Apply `session-routes.yaml`, prove the sign-in, and switch the policy**: replace the `SecurityPolicy` with `extauth-securitypolicy.yaml` (`kubectl replace`, not a merge into the old object, or `oidc` stays). The policy is attached to what the old one was. [Proving it, and going back](#proving-it-and-going-back) says what can be seen before the switch and what cannot.
6. **Clean up, when the time you set for watching is over**: delete the old client, its secret and the old redirect URI at the issuer. Until then they stay as they are, because a rollback needs them. People sign in once more at the move: Envoy Gateway's cookies mean nothing to session.

## Proving it, and going back

**The two policies cannot both run on one target.** Envoy Gateway accepts one `SecurityPolicy` for a target, the oldest, and marks a later one `Conflicted`. So a check policy that is applied as a second object beside the `oidc` policy does nothing while the old one is there, and a sign-in on the site's pages is still Envoy Gateway's. A policy on one rule of a route (`sectionName`) is a different target from the whole route and wins over it for that rule: a check policy on a rule, beside an `oidc` policy on the whole route, is the switch.

**A switch on a route that is serving traffic is not atomic.** For up to about a minute on each gateway pod, requests on connections that were already open can reach the app with no check. [install.md](install.md#changing-the-policy-of-a-live-route-leaves-it-unchecked-for-a-while) says why, and the order that closes it. It applies to the switch below and to a rollback.

What can be seen before the switch, on the site's own host, is session's own part. `/_session/` has a route of its own with no policy, so `https://<host>/_session/login` signs a person in and `https://<host>/_session/whoami` then shows who it is. That proves the client at the issuer, the callback, the store and the keys. It does not prove the check in front of the app. For that there are two ways:

| | A second host name | The switch, with the way back prepared |
| --- | --- | --- |
| How | The app gets a second, temporary host name with its own listener, certificate, `HTTPRoute`, site file (`host` is the second name) and redirect URIs at the issuer. The check policy goes on that `HTTPRoute` | The check policy takes the place of the `oidc` policy on the real host, at a set time, with the change that brings the old one back written and reviewed before |
| What it proves | The whole path, the app's writes among it, with nobody affected | The real host itself |
| What it does not prove | The real host's own site file, redirect URI and policy: the switch still follows | Nothing is left unproven, but people meet a mistake until it is taken back |
| What it costs | The extra objects, and their removal | One more sign-in for everybody, and a second one after a rollback |

**Going back.** With one object that is replaced in place, a rollback is the old `SecurityPolicy` again under the same name. With two objects, the order matters: an old policy that was deleted and made again is now the *younger* one, so it is `Conflicted` until the check policy is gone; and a check policy that is deleted first leaves the route with no policy at all, which is open unless a policy on the listener or the gateway denies by default. So make the old policy again, see it in the cluster, delete the check policy, and see the old one `Accepted`. Either way the rollback needs the old client and its secret, and the old redirect URI at the issuer.

## State-changing requests

session refuses a request with a method other than `GET`, `HEAD` and `OPTIONS` that has no `X-Requested-With: XMLHttpRequest`, with a 403 `csrf` ([record 0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)). Envoy Gateway's `oidc` filter has no such rule, so a page that worked behind it can fail behind session. It is not only writes: a page that reads by `POST` (gRPC-web, Connect) shows nothing at all.

A page of your own sends the header. For a page you do not write, the route key `csrf: same-origin` ([record 0049](decisions/0049-csrf-by-origin-alone-on-a-route-whose-upstream-has-its-own-forms.md)) drops the header and keeps the `Origin` and `Sec-Fetch-Site` checks. A script of the page itself passes them. It gives up the defence against a form injected into the upstream's own pages, so the site's owner sets it, for that route, and the generator never does. A page served with `Referrer-Policy: no-referrer` makes a plain form send `Origin: null`, which is refused.

What some common upstreams send, read from their sources (none of them sends `X-Requested-With`):

| Upstream, version read | Requests that are not `GET`, `HEAD` or `OPTIONS` | Without `csrf: same-origin` |
| --- | --- | --- |
| Alertmanager 0.28.1 | `POST` and `DELETE` of a silence | Reading works; making and ending a silence is refused |
| karma 0.133 | `POST` of the alert list and of the history, which are reads; `POST` and `DELETE` of a silence | The page shows no alerts |
| Hubble UI 0.12.2 | `POST` for every call (gRPC-web) | The page shows no flows |
| OpenBAO UI 2.7.0 | `POST`, `PUT` and `DELETE` under `/v1/`, the sign-in among them | Nobody can sign in, unless `/v1/` has a route of its own that session does not check |

`csrf: same-origin` is enough for each of them, by session's rule and these sources; no browser run of these upstreams is recorded here. karma can take the person from a request header (its header authentication) and then answers 401 to a request without it: session sets no such header.

## What stays different

These hold for every policy; they are the migration notes of record 0041, not gaps.

- **The client is registered again** with session's key set and `private_key_jwt` in place of a client secret (records 0005 and 0033).
- **The callback is `https://<host>/_session/callback` and the logout is `POST /_session/logout`.** There is no `/oauth2/callback` alias and no `/logout` alias, and no `GET` logout: `GET /_session/signout` is a page whose button makes that `POST` ([record 0054](decisions/0054-a-sign-out-page.md)). 0004 keeps one prefix, `/_session/`, on every site.
- **A front-end sends `X-Requested-With: XMLHttpRequest`** on every state-changing request, with an `Origin` or `Sec-Fetch-Site` of the site's own (record 0015).
- **No token is in a cookie.** One sealed session cookie, `__Host-<site>`, and two short-lived ones for the sign-in. The tokens stay in session's store.
- **The app gets an identity header, not a token.** `X-Session-Identity` is a JWS signed by session with `sub`, `idp` and `groups`, verified against `/_session/jwks`. An app that needs a token for an API gets an exchange route: a token for that API's audience (RFC 8693), not the sign-in token.

## What session refuses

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
| `clientID` | `issuers[].client.id`. `--client-id` with another id wins: a new client beside the old one | carried, or carried with a difference |
| `clientIDRef` | the client id is in a Secret the generator does not read: `--client-id` | not carried |
| `clientSecret` | `private_key_jwt` | **refused** |
| `scopes` | `issuers[].scopes`, `openid` first | carried |
| `resources` | `issuers[].resources` (built): `resource=` on the authorization request and the code request | carried |
| `redirectURL` | `https://<host>/_session/callback`; the old address is to be removed at the issuer | not carried |
| `logoutPath` | `POST /_session/logout` | not carried |
| `postLogoutRedirect.uri`, `.disabled` | `signin.post_logout_redirect` (built): a path, an `https` URL, or `none`. The template `%REQ(x-forwarded-proto)%://%REQ(:authority)%/path` becomes the path | carried |
| `denyRedirect.headers[]` | `routes[].deny_redirect.headers` (built): `exact`, `prefix`, `suffix`, `regex`. The headers go to `headersToExtAuth` | carried |
| `forwardAccessToken` | `true` is [refused](#what-session-refuses); `false` is what session does | **refused** when `true`, carried when `false` |
| `forwardIDToken.header` | route mode `identity-header` and `X-Session-Identity` | carried with a difference |
| `cookieNames`, `cookieDomain`, `cookieConfig.sameSite: None`, `disableTokenEncryption: true` | see [What session refuses](#what-session-refuses) | **refused** |
| `cookieConfig.sameSite: Lax` | session's cookie is `Lax` | carried |
| `defaultTokenTTL` | a default lifetime for an exchange when the issuer omits `expires_in` | open (not built) |
| `refreshToken`, `defaultRefreshTokenTTL` | session refreshes when an exchange route needs a token, and on every route with a session if the site sets `session.refresh_every_route: true`; the session's life is `session.idle` and `session.max` | carried with a difference, or not carried |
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
| `providers[].claimToHeaders` | route mode `identity-header`. The upstream no longer gets the header: `sub` and `groups` are in `X-Session-Identity`, and any other claim (`email`, say) is not, which the report says for each | carried with a difference, or not carried |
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

A path of the `HTTPRoute` becomes a route of the site file. The Gateway API's `PathPrefix /app` is `/app` and `/app/...` and never `/apple`, so it becomes the exact route `/app` and the prefix route `/app/`. A regular expression becomes the prefix that every path of it has, cut after its last `/` (`^/v1/items/[^/]+/view$` is `/v1/items/`): wider than the expression, with the same mode, and the proxy still sends the check only what the expression matches. One that starts with no fixed text, a path under `/_session/`, and a match on a header, a query parameter or the method are not carried (session routes on the path alone), and the report says so. When the policy is on one rule of the `HTTPRoute` (`sectionName`), only the paths of that rule become routes: the check never sees the others. An `HTTPRoute` of the same name in another namespace is not read. With no `HTTPRoute` in the input, the site file has one catch-all route, `/`, and `--host` says the host. A policy attached to a `Gateway` gets a public route for `/.well-known/oauth-protected-resource`, because the check sees that request too.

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

The test inputs and the generator's output for them are under [internal/egcompat/testdata](../internal/egcompat/testdata): an `oidc` policy, `oidc` with `jwt`, `jwt` alone, one that has every refused field, and one whose ID token is turned into headers for the upstream.

## Not done

Open points of record 0041 that stay open here: the address override, the default token lifetime, the key-set URI override and the local key set; several sites from several policies in one run (0039); a conformance scenario that runs the generated files through Envoy Gateway, which the suite does not run today.
