# Design of truvity/session

`session` is a single login component, for browsers and for bearer callers ([0041](decisions/0041-session-as-the-single-login-component.md)). What is built and what is not is in [section 16](#16-status-and-next-steps).

The decisions are in [docs/decisions](decisions/README.md), one record for each subject. This document puts them together and shows how the parts work. Where it states a rule, the record has the reasons and the roads not taken.

Two subjects have pages of their own: [the settings of a site](site-settings.md) and [how session is tested](explanation/how-it-is-tested.md).

## 1. Purpose

`session` is the single login component of an installation ([0041](decisions/0041-session-as-the-single-login-component.md)): the one service that keeps a person's sign-in, that accepts a caller's access token, and that tells the upstream who the caller is. It is a relying-party component, not an issuer. The issuer is the one the site file names, such as Keycloak or sluis (section 12).

- **Browsers.** After the issuer has signed a person in, `session` keeps the website's browser session on the server ([0001](decisions/0001-purpose-scope-and-name.md)). The session cookie is opaque and carries only a session id. The access and refresh tokens never reach the browser. At sign-out the ID token goes to the issuer through the browser, as `id_token_hint`.
- **Bearer callers.** A route may take an access token of the site's issuer in `Authorization: Bearer`, from robots, command-line tools and MCP clients that have no browser ([0040](decisions/0040-bearer-callers-beside-browsers.md)). Such a caller has no session: its token is judged on every request.
- **The proxy asks** `session` before each request: may this pass, and with which headers?
- **Built on atoom.** What atoom can own, atoom owns, and what it lacks is asked of atoom (section 16). atoom knows no product ([0006](decisions/0006-built-on-atoom.md)).

It replaces the OIDC filter of Envoy Gateway, which keeps tokens in browser cookies, as a level-1 drop-in: the same configuration, and the same behaviour that a person sees, with the tokens never in cookies ([0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md), [migrating](migrating-from-envoy-gateway-oidc.md)). Level 2, which would carry the filter's token cookies, `cookieDomain`, the forwarded sign-in token and client secrets over, is refused. It has not been run with Envoy Gateway.

It does not replace any part of the sluis issuer core: `session` is a client of the issuer, not a second issuer, and it holds no API caller's session.

## 2. Goals and non-goals

| Goals | Non-goals |
| --- | --- |
| Server-side browser session for a website, and the access token of a caller that has no browser on a route that asks for it ([0040](decisions/0040-bearer-callers-beside-browsers.md)) | Being an identity provider, or holding an API caller's session |
| One check core for every proxy, one login component for every site of an installation | Authenticating a caller by anything but an issuer's access token, and the per-API door of sluis for callers it serves ([0040](decisions/0040-bearer-callers-beside-browsers.md)) |
| Per-API tokens, never one token valid everywhere | A policy language of its own. Cedar decides who may reach a route ([0007](decisions/0007-policy.md)); what a person may do inside an API is that API's decision |
| Works behind Envoy, nginx and AWS API Gateway (bearer routes on Envoy and nginx only), on every shape in the table of section 3 | Reading request bodies |
| Small, auditable, written in Go, built on atoom | Managing issuer clients or Keycloak realms |
| Security-audit events for sign-ins, logouts, bearer refusals and denials | Usage or billing records, ever ([0008](decisions/0008-audit.md)) |
| A level-1 drop-in for Envoy Gateway's OIDC filter: the same configuration and behaviour, by a generator ([0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) | Carrying the filter's token cookies, `cookieDomain`, the forwarded sign-in token or client secrets (level 2) |

## 3. Overview

```text
 browser  (cookie)         ->  host proxy  ->  site
 caller   (Authorization)  ->      |
                                   +--  "may this pass?"  -->  session check  -->  session store
                                                                    |
                                                                    +--  sign-in, token exchange, logout, keys  -->  issuer
```

One check core does the work. Adapters only translate between a proxy's protocol and the core.

| Piece | Job |
| --- | --- |
| Check core | Reads the cookie and loads the session, or verifies a presented bearer; decides allow, redirect or 401; builds the headers. It is a block ([0009](decisions/0009-session-core-block.md)), and it stays in `session` unless a second consumer of browser sessions appears ([0041](decisions/0041-session-as-the-single-login-component.md)) |
| Adapters | Envoy external authorisation (HTTP and gRPC), nginx `auth_request`, AWS API Gateway Lambda authorizer |
| Sign-in handler | Login, callback, logout, back-channel logout, whoami, jwks |
| Exchange client | Gets and caches a token for each API audience (RFC 8693) |
| atoom ports and blocks | `store`, `key`, `source`, `transport`, and the `seal` block, called through ConnectRPC clients (section 9). Cedar is a library |
| In-path mode | The same service as a reverse proxy, for sites where one more hop is fine (described, not built) |
| Site dispatcher | Several sites in one installation: finds the site by the host the proxy routed on, and gives each its own core, keys, store prefix and policy |
| Generator | `session from-securitypolicy`: from an Envoy Gateway `oidc` and `jwt` policy to a site file, an external-authorisation policy and the routes (level 1, [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) |

Libraries: `coreos/go-oidc`, `golang.org/x/oauth2`, `go-jose`, `cedar-go`. We write the glue, not the cryptography.

### Installation shapes

A shape is the consumer's wiring of atoom's drivers, not an atoom feature ([0041](decisions/0041-session-as-the-single-login-component.md)). The shapes, how far each is tested, and the steps are in [Choose an installation](choose-installation.md). The switches of each are in [section 9](#where-the-drivers-run). What is missing in the design:

| Shape | What is missing |
| --- | --- |
| Cluster, drivers linked in the process | Other sources, such as SSM |
| Drivers as processes of their own over a UNIX socket | The source is not on a socket: `--config-dir` or `--source-appconfig` |
| One Linux machine | A root key for real use that is not on AWS KMS |
| Lambda | A run on real AWS Lambda. It serves one site ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md)) and no bearer routes: the authorizer refuses them |
| A driver on another host, over TLS | It is not wired in `session`: it needs a client over TLS |
| Small arm64 board, the key on a hardware token (a PIV card), a replicated store (rqlite), systemd. The records call it the core node. A test shape, not run on a board | A way to give the token its PIN with nobody present ([atoom #164](https://github.com/truvity/atoom/issues/164)), and the plan of which keys live on the token ([0045](decisions/0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md), proposed) |

On the small board the token has one exclusive holder, the key driver. `session` is one client of that driver, beside any other, and does not open the token itself. Real use needs more: tokens provisioned for PIV, a person to unlock each token after a cold start, TLS and authentication on rqlite, memory limits on the units, and a proxy in front. What CI tests of this shape: [how session is tested](explanation/how-it-is-tested.md#drivers-over-a-socket).

## 4. Deployment: external authorisation

The host proxy asks `session` before each request. `session` is not in the data path ([0002](decisions/0002-own-go-service-and-external-authorisation.md)).

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant P as Host proxy
    participant S as Session check
    participant A as Site or API

    B->>P: GET /app with cookie
    P->>S: check request, method, path, headers
    S->>S: read cookie, load session, apply route rule and policy
    alt valid session
        S-->>P: allow, set Authorization or identity headers
        P->>A: request with headers set by the check
        A-->>P: response
        P-->>B: response
    else no session, top-level page
        S-->>P: deny, 302 to /_session/login with return_to
        P-->>B: 302 to sign-in
    else no session, API call
        S-->>P: deny, 401 with JSON body
        P-->>B: 401 JSON
    end
```

Rules of this mode:

- The proxy sends only headers. The check never sees the body.
- The proxy strips `Authorization`, `Cookie` and identity headers that came from the browser. The allow answer sets the real ones. The example configs ship this.
- The sign-in paths (`/_session/*`) are routed to the service without a check, because they run before a session exists.
- The check fails closed. If the store is down, the answer is 503, never allow. The check bounds every store call with its own timeout (`--store-timeout`, 1.5 s by default), and the proxy's timeout for the check is longer, so the check's 503 is the one the client sees. On nginx the example turns the check's markers, and a check that cannot be reached, into the same 503 ([0018](decisions/0018-nginx-adapter.md)).
- The check must see the same normalised path the proxy routes on. Each host example ships the settings for it.

Hosts (how to set up each proxy: [Connect your proxy](proxies.md)):

| Host | How it asks | Notes |
| --- | --- | --- |
| Envoy Gateway | Not run with it. `SecurityPolicy` with external authorisation. gRPC mode is preferred, HTTP mode is documented | Header removal (`headers_to_remove` in gRPC, `x-envoy-auth-headers-to-remove` in HTTP), `allowed_headers` with `x-requested-with`, path normalisation, per-route disable ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)) |
| nginx | `auth_request` with `auth_request_set` | Self-hosted installs. Every refusal is a 401 with markers that the example turns into the check's own answer; `$uri$is_args$args` set in the protected location; raw paths that differ from `$uri` refused; one `Set-Cookie`; 503 on failure ([0018](decisions/0018-nginx-adapter.md)) |
| AWS API Gateway | Lambda authorizer, for both the REST API and the HTTP API (payload 2.0). The docs default to the HTTP API | Cannot redirect, cannot set or remove headers, cannot send `Set-Cookie`. The authorizer cache is set to 0. Stripping is the integration's parameter mapping. The HTTP API cannot map `Authorization`, so the per-API token uses `X-Session-Token` |

The rules for each host, and the reasons, are in [0011](decisions/0011-host-adapter-rules.md), with [0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md) for Envoy and [0018](decisions/0018-nginx-adapter.md) for nginx. Every Lambda function runs behind the Web Adapter ([0012](decisions/0012-lambda.md)), except the authorizer, which is a native Go handler in the same binary ([0014](decisions/0014-authorizer-native-go-handler.md)).

The in-path mode is a plain reverse proxy that runs the same check, then forwards the request. It costs a hop, so it is for sites where that is fine.

## 5. Behaviour contract

These are the rules every host gets. They do not depend on the proxy ([0004](decisions/0004-browser-session-contract.md)).

| Id | Rule |
| --- | --- |
| S1 | Cookie `__Host-<site>`: opaque id, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, no `Domain`; no `Max-Age` unless the site sets `session.persistent_cookie` ([0062](decisions/0062-a-site-may-give-the-session-cookie-an-end-date.md)) |
| S2 | Sessions live on the server, sealed, in an atoom store driver. Each site has an idle and a maximum lifetime |
| S3 | Sign-in uses authorisation code with PKCE, always. PAR and `private_key_jwt` are used |
| S4 | Page without session: redirect to sign-in. API call: JSON 401. The API Gateway authorizer cannot redirect, so it returns the error `Unauthorized` (401, never a deny policy) and the front end starts sign-in. nginx makes the redirect and the 401 from the markers of the check's 401, with the check's own body. Browser path only: a request with a bearer has no redirect (section 5.4) |
| S5 | State-changing requests need CSRF protection: the header `X-Requested-With: XMLHttpRequest` plus `Origin` and `Sec-Fetch-Site` checks. Headers only ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)). A route may set [`csrf: same-origin`](site-settings.md#the-csrf-rule-of-a-route) to drop the header and keep the origin checks. Browser path only: a request with a bearer has no cookie, so there is nothing to ride and no CSRF check (section 5.4) |
| S6 | Logout is a POST with CSRF, then the issuer's end-session. Back-channel logout deletes the session on all replicas |
| S8 | The browser's `Authorization`, cookies and identity headers are stripped. In external authorisation the host strips and the allow answer sets them (section 4). On a route that takes a bearer the check reads `Authorization` first, as a credential, and strips it after (section 5.4) |

There is no S7. An error answer is `application/problem+json` and keeps its `error` and `login_url` members ([0063](decisions/0063-error-answers-are-problem-json.md)). The ids are the ones the conformance suite cites. S1 to S3 and S6 are rules of the browser path; a bearer caller has no session ([0040](decisions/0040-bearer-callers-beside-browsers.md), section 5.4).

### 5.1 Session record

| Field | Content |
| --- | --- |
| id | 256 random bits, only in the cookie. The store key is a keyed hash of it, so a store leak gives no usable cookie |
| subject, issuer, `sid` | From the ID token. The issuer is the session's own: on a site of several issuers, everything after the sign-in goes to it ([0034](decisions/0034-several-issuers-per-site.md)). Index entries for back-channel logout hold the session keys under `sid` and subject (section 8) |
| tokens | The sign-in access token and refresh token |
| exchanged tokens | Not in the record: one item for each audience under the session's store key, see section 7 |
| created, last seen, expires | Idle and maximum lifetime. `created` is in milliseconds, for the logout comparison (section 8) |
| claims | The person's claims cached at sign-in, which the policy decision reads (section 9). The groups follow the ID token of a refresh (section 7) |

The record is sealed by atoom's `seal` block and bound to its address (session id and purpose) as authenticated data. A record copied under another id does not open. The data keys are per purpose and installation and are wrapped by the key port, so they can be rotated.

A new id is issued at sign-in, so a session id set before sign-in is never reused (no fixation).

Idle time is refreshed at most once a minute, to keep writes down. The default lifetimes are 30 minutes idle and 8 hours maximum. Each site sets its own.

### 5.2 Paths

`session` owns one prefix on every site, `/_session/` by default.

| Path | Method | Purpose |
| --- | --- | --- |
| `/_session/login` | GET | Start sign-in. `return_to` must be a relative path of the same site. `issuer=<id>` names the issuer; a site of several issuers without it (and without a remembered choice) sends the browser to `/_session/signin` ([0034](decisions/0034-several-issuers-per-site.md)) |
| `/_session/signin` | GET | The sign-in page of a site of several issuers: one link for each, "Sign in with &lt;label&gt;", no script. `issuer=<id>` skips it. A site of one issuer has no page: it goes to the login at once |
| `/_session/callback` | GET | Receive the code from the issuer |
| `/_session/signout` | GET | The sign-out page: one button, which makes the `POST` to `/_session/logout`. Opening it ends nothing ([0054](decisions/0054-a-sign-out-page.md)) |
| `/_session/logout` | POST | End the session. Needs CSRF headers. Answers `200 {"logout_url"}` to a request that accepts JSON, else `303` to the issuer's end-session ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)) |
| `/_session/backchannel-logout` | POST | Called by the issuer |
| `/_session/whoami` | GET | JSON: the issuer's id (`idp`, [0035](decisions/0035-the-idp-claim.md)), subject, name, email, groups, session expiry |
| `/_session/jwks` | GET | Public keys of the service, for apps that verify the signed identity header |

### 5.3 Unauthenticated requests

A route says what to do without a session: `redirect` or `401`. The default is `redirect` for a top-level navigation (`GET`, `Sec-Fetch-Mode: navigate`, `Accept` includes `text/html`) and `401` for everything else. The 401 body is JSON with `error: login_required` and a `login_url`. On a route that takes a bearer the 401 also carries a `WWW-Authenticate` challenge (section 5.4).

### 5.4 Bearer callers

A route's caller mode ([`callers`](site-settings.md#who-may-call-a-route)) says who may call it: `browser` (the default), `bearer` or `both`. The browser path above is unchanged, and a site file without the setting behaves as before ([0040](decisions/0040-bearer-callers-beside-browsers.md)).

- **A bearer is presented** when `Authorization` has the scheme `Bearer` and a token. On a `bearer` or `both` route a presented bearer is judged alone: the cookie is not read, there is no CSRF check, and a bad token is a 401, never a fall back to the cookie. A request with no bearer on a `both` route takes the browser path with every rule above.
- **What is checked.** The signature against the issuer's keys (asymmetric algorithms only), `iss` one of the site's issuers (a verify-only issuer too), `aud` containing the route's `bearer.audience` exactly (or one of its `bearer.audiences`, [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)), the JWS `typ` the issuer's entry names, `exp` and `iat` with `exp - iat` at most the route's `max_ttl` (15 minutes at most), `sub` present; a token with a `nonce` or an `at_hash` is an ID token and is refused. Over 8 KiB is refused before any parsing.
- **No session, no replay record.** The cap on `exp - iat` bounds a stolen token's life. Revocation is the issuer's: only expiry ends a token already issued.
- **The answer.** A refusal is `401` with `WWW-Authenticate: Bearer resource_metadata="<the site's metadata URL>"` and `error="invalid_token"`; no credentials on a `bearer` route is `login_required` (no `login_url`) with the same challenge, never a redirect. Keys that cannot be had are a 503, never a 401. A denial by policy is a 403. How each proxy carries the challenge, and the metadata documents: [the challenge and the resource metadata](site-settings.md#the-challenge-and-the-resource-metadata).
- **Audit.** A refused bearer is one audit record of the action `session.bearer`. An accepted one is not recorded at session, because the issuer audits the token where it mints it; the request is the metric `allow/bearer`. A site can opt an issuer in with `bearer.audit: accepted`: one record for each accepted bearer, never with the token ([0040](decisions/0040-bearer-callers-beside-browsers.md#decision-of-2026-12-08-the-accepted-bearer-is-audited-where-it-is-minted)).
- **The upstream sees one contract.** The identity header and the policy input have the same shape as for a browser. The one difference is the claim `client_id` of the identity header, which only a bearer caller has, so an app can tell an agent from the person's browser (section 7, [0058](decisions/0058-agents-and-software-as-callers.md)).
- **Which client.** A route may list `bearer.clients`: a good token of another client, of no client, or of two different ones (`client_id` and `azp`) is a 403 `client_not_allowed`. The list narrows what a route takes; it does not authenticate software ([0058](decisions/0058-agents-and-software-as-callers.md)).
- **Not offered on API Gateway.** The authorizer cannot set a response header, and API Gateway skips it when there is no cookie, so `session authorizer` refuses a site file with a `bearer` or `both` route. A site that needs bearer callers uses Envoy or nginx.

## 6. Sign-in

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant S as Session service
    participant V as Session store
    participant I as Issuer

    B->>S: GET /_session/login?return_to=/app
    S->>S: make state, nonce, PKCE verifier
    S->>V: save sign-in transaction by state
    S->>I: POST PAR with client_assertion private_key_jwt, challenge, nonce, state
    I-->>S: request_uri
    S-->>B: 302 to issuer authorize with client_id and request_uri, Set-Cookie sign-in binding
    B->>I: GET authorize, person signs in
    I-->>B: 302 to /_session/callback with code, state, iss
    B->>S: GET /_session/callback with binding cookie
    S->>V: load and delete transaction by state
    S->>S: check binding cookie, state, iss
    S->>I: POST token with code, verifier, client_assertion
    I-->>S: ID token, access token, refresh token
    S->>S: validate ID token: signature, iss, aud, azp, exp, nonce
    S->>V: create session under a new id
    S-->>B: 302 to return_to, Set-Cookie __Host-site
```

Notes:

- The sign-in transaction is short-lived (a few minutes) and used once.
- A short-lived binding cookie ties the transaction to the browser that started it.
- The callback checks the `iss` parameter (RFC 9207) against the issuer the sign-in was started at.
- On a site of several issuers ([0034](decisions/0034-several-issuers-per-site.md)) the transaction records the issuer chosen, and PAR, the code's redemption and the ID token's checks are that issuer's, with the site's client there. A callback whose `iss` names another issuer is refused: the mix-up defence. Where an issuer sends no `iss`, the state binds the response to the issuer chosen.
- `return_to` is stored in the transaction, never taken from the callback URL.
- PAR keeps the request parameters off the browser's URL bar. `private_key_jwt` means the service holds no shared secret.

## 7. Per-API tokens (RFC 8693)

A route can name an API audience. The check exchanges the session's token for a token that is valid only for that API, and puts it in the allow answer.

```mermaid
sequenceDiagram
    autonumber
    participant P as Host proxy
    participant S as Session check
    participant V as Session store
    participant I as Issuer

    P->>S: check GET /api/billing/x
    S->>V: load session
    S->>S: route rule says audience billing
    S->>V: get cached token for session and audience
    alt cache hit, not near expiry
        V-->>S: token
    else cache miss
        S->>V: take short lock for session and audience
        S->>S: if session access token is old, refresh it first
        S->>I: POST token, grant_type token-exchange, subject_token, audience, client_assertion
        I-->>S: access token for billing
        S->>V: store encrypted, expiry = token expiry minus skew
        S->>V: release lock
    end
    S-->>P: allow, Authorization Bearer token for billing
```

Rules:

- The request is the one the sluis v2 exchange serves: the session's access token as `subject_token` of type `access_token`, `requested_token_type` `access_token`, the route's `audience`, and the client's `private_key_jwt` assertion. No `scope` and no `resource`, which sluis refuses.
- The cache key is session id, audience and scope (empty in this version). A cached token is an item under the session's store key, sealed, and ends with the token minus a skew of 30 seconds.
- A lock (single flight) stops many parallel requests from exchanging at once: an item under the session's key, put only when absent, which ends on its own after the exchange timeout (2 seconds). The others wait for the holder's token.
- Cache entries are deleted with the session, at logout and at back-channel logout: the items under the session's key, found by prefix.
- If the exchange is refused (an OAuth error answer), the answer is 403 for that route: JSON to a request that is not a navigation, the site's error page (`error_page` in the site file, or a built-in page) to a navigation. The session stays. An issuer that does not answer the exchange is a 503, and so is a 429, which is never a refusal ([0083](decisions/0083-a-temporary-failure-of-a-refresh.md)).
- The access token of the sign-in is refreshed when it ends within the skew, under a lock of its own, one for each session. A site with [`session.refresh_every_route`](site-settings.md#the-sign-in-and-the-session) does this on every route with a session ([0061](decisions/0061-a-site-may-refresh-the-sign-in-on-every-route.md)). If the issuer refuses the refresh with `invalid_grant`, or there is no refresh token, the session ends; an outage is a 503 and the session stays. An issuer that fails for a while (429, a 5xx, no answer) is no 503 as long as the old access token has not ended: the request goes on with it, and no check of that session asks for a refresh again for a short time (exchange calls still go to the issuer), what `Retry-After` says between 1 and 10 seconds, else 2. A check that waits for another check's refresh until its own limit passes the same way ([0083](decisions/0083-a-temporary-failure-of-a-refresh.md)). A server that cannot seal the session answers 503 before it uses the refresh token ([0077](decisions/0077-an-operator-rotates-the-data-keys.md)). A new ID token in the answer is stored only when it says the same as the sign-in's; one that names another person ends the session, and any other failure keeps the old ID token and takes the other tokens ([0055](decisions/0055-the-id-token-of-a-refresh.md)). The `groups` of a new ID token that is stored replace the session's, and one with no such claim means no groups; without a stored one the groups stay, except that the groups of one that differs in `auth_time` alone are taken, though it is not stored. The request that refreshes is already decided on the new groups ([0082](decisions/0082-the-groups-follow-the-id-token-of-a-refresh.md)).
- A route may ask for a signed identity header instead, for apps that cannot handle tokens: `X-Session-Identity`, a JWS of `typ` `session-identity+jwt`, signed through the key port with a key of its own (the purpose `identity-header`). The public keys are at `/_session/jwks`. It lives a minute, and a replica reuses a header for half of that. Its claims, and what an app must check: [apps](apps.md#the-identity-header). `idp` is there on every site ([0035](decisions/0035-the-idp-claim.md)): an app keys a person by `idp` and `sub`, because a subject is unique only within its issuer.
- Forwarding a token itself is not offered, because one token would be valid on every API. Neither the session's sign-in token nor a caller's bearer is passed on, and a setting like Envoy Gateway's `forwardAccessToken` is never offered ([0041](decisions/0041-session-as-the-single-login-component.md)). An app that needs a token gets an exchange route; one that needs the person gets the identity header.
- On a route that takes a bearer ([0040](decisions/0040-bearer-callers-beside-browsers.md)) the identity header's claims come from the verified access token, not from a session: `idp` is the site's id of the issuer that signed it, and `groups` come from the token's `groups` claim. A bearer's header also has `client_id`, the token's `client_id` or else its `azp`, when the token names one ([0058](decisions/0058-agents-and-software-as-callers.md)).
- A bearer on a route of mode `exchange` needs `bearer.delegation: true`: the caller's token is the subject token and session's own workload token (`--actor-token-file`) the actor token of a delegated exchange. The upstream gets the exchanged token or nothing, and the cache is the process's own, never past the caller's token ([0058](decisions/0058-agents-and-software-as-callers.md)). Without the key `bearer.delegation: true` the site file is refused at start.
- The audience of a route of mode `exchange` is one the site's issuer allows ([0026](decisions/0026-exchange-targets-what-the-issuer-allows.md)). With sluis v2 that is a resource client only (an AWS role, Kubernetes, a database, SSH), never a product API: an app behind session gets the person through the identity header, or through an exchange at an issuer that allows it, such as Keycloak. session does not refuse another audience at start; sluis refuses the exchange, and the route answers 403.
- On the API Gateway HTTP API the token travels in `X-Session-Token`, because `Authorization` is reserved there.
- On a site of several issuers the exchange and the refresh go to the session's own issuer, with the site's client and an assertion for that issuer ([0034](decisions/0034-several-issuers-per-site.md)). A route whose audience only one issuer allows answers a session of another issuer with that issuer's refusal, a 403, and the session stays; a site that wants a clean denial instead writes a policy on `principal.issuer` for the route, which runs before the exchange. The route table names no issuer.

The records of the exchange are [0005](decisions/0005-tokens-per-api-and-issuers.md) and, for the choices of the build, [0016](decisions/0016-exchange-client-and-identity-header.md).

## 8. Logout

**The person's own logout** is a POST with CSRF headers ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md), [0031](decisions/0031-logout-across-hosts.md)):

- It deletes the session, revokes its refresh token at the issuer when the issuer has a revocation endpoint (best effort, a failure counted) and clears session's two cookies.
- It sends the browser to the issuer's end-session, also when there was no live session (with `id_token_hint` only when there was): as JSON `{"logout_url"}` for the browser helper's `fetch`, as a `303` otherwise. What each host does at a logout is in 0031.
- On a site of several issuers the end-session and the revocation are the session's own issuer's; without a live session it is the remembered choice's issuer, or, when the site remembers none, the browser goes back to the site ([0034](decisions/0034-several-issuers-per-site.md)).
- Once the session was read, this work does not end with the request: the deletion is tried for up to 2 minutes, then the logout is recorded and the refresh token revoked, each once, also when the answer of the delete is lost or the browser goes away; the request waits at most 4 seconds for the deletion, else it is 503 and the person may try again ([0074](decisions/0074-session-finishes-the-persons-logout-too.md)).
- Requests for one session join that work on one replica only, where the second gets the answer of the first. On another replica, a second request that still reads the session records the logout and revokes the token again, and one that reads after the delete is answered as one without a live session ([0074](decisions/0074-session-finishes-the-persons-logout-too.md)).

For an app with no sign-out of its own, `/_session/signout` is a page to link to ([0054](decisions/0054-a-sign-out-page.md)). It reads no session, cookie or parameter, so it is the same for everybody and a `GET` ends nothing. Its button runs the page's one script, which the CSP allows by its hash, and that script makes the `POST` above with the CSRF header and follows `logout_url`. The page cannot be framed, is not stored, and has the look of the sign-in page. A site with no sign-in has none.

**Logout started at the issuer** arrives by back-channel logout. The issuer posts to any replica. All replicas share the store, so deleting there is enough.

```mermaid
sequenceDiagram
    autonumber
    participant I as Issuer
    participant LB as Load balancer
    participant R2 as Replica 2
    participant V as Session store
    participant R1 as Replica 1
    participant B as Browser

    I->>LB: POST /_session/backchannel-logout, logout_token
    LB->>R2: forward
    R2->>R2: validate JWT: signature, iss, aud, events claim, no nonce
    R2->>V: read jti, strongly consistent: claimed means a replay, 400, nothing ended
    R2->>V: write tombstone for sid or sub (never moved back)
    R2->>V: query the sessions by their index entry for sid (or sub), strongly consistent
    R2->>V: delete them and their exchanged tokens (by sub: only those whose sign-in began up to min(now, iat+1m))
    R2->>V: set jti if absent (a lost race: 400 replay)
    R2-->>I: 200
    B->>R1: next request through host proxy
    R1->>V: load session
    V-->>R1: not found
    R1-->>B: redirect to sign-in or 401
```

Design consequences ([0010](decisions/0010-logout-pointer-items.md), [0031](decisions/0031-logout-across-hosts.md)):

- Replicas keep no session state. The next check on any replica sees the deletion at once. For this reason the first version has no local session cache.
- There is no secondary index. Each session item carries two index entries of atoom's store, `sid` and `sub`, keyed hashes of the issuer and the value, written in the session's own put; every put of the session resends them, the idle refresh included. The logout finds the sessions with a linearizable `Query` by entry, so it cannot miss a session committed before it (to confirm on the real DynamoDB service).
- One race is left: a logout that arrives before the sign-in has finished. The callback closes it with one tombstone read at session creation, never on each check. If a tombstone newer than the start of the sign-in exists, the callback ends the session it just made.
- Tombstones are written by every back-channel logout, by `sid`, or by subject when the token has no `sid`. They live as long as the maximum session lifetime.
- The `jti` of a logout token is stored until the token expires, so a replay is refused. It is read before the sessions are ended, so a replay ends nothing, and claimed after they have ended, so an issuer's retry after a failed try still ends them; a retry ends no newer session, because a logout by subject reaches only the sessions whose sign-in began up to its `iat` plus one minute ([0053](decisions/0053-a-back-channel-logout-is-safe-to-retry.md)).
- The work on a verified logout token goes on for up to 2 minutes, with more than one try, also after the issuer has stopped waiting; the issuer has its answer within 4 seconds. The cut of the logout is fixed when it arrives, so a later try by subject ends no newer session ([0072](decisions/0072-session-finishes-the-issuers-logout-itself.md)).
- On a site of several issuers there is still one back-channel path. A token is verified by the issuer its `iss` names, among the site's only, and its `sid` or subject ends only that issuer's sessions: the index entries, tombstones and `jti` are keyed by issuer ([0034](decisions/0034-several-issuers-per-site.md)).

## 9. Built on atoom: ports, blocks, policy, audit

`session` is built on [atoom](https://atoom.id) and has no port interfaces of its own ([0006](decisions/0006-built-on-atoom.md)). The check core is a block, built inside this repository ([0009](decisions/0009-session-core-block.md)).

| Need | From atoom | First implementation |
| --- | --- | --- |
| Sessions and their index entries, tombstones, locks, the token cache | `store` port | The drivers [below](#where-the-drivers-run), or any other that passes the store kit: Valkey when atoom builds it |
| The keys: signing, wrapping the data keys | `key` port, with `key/route` in front of the drivers | Root key: `key/awskms`, or a driver over a socket (the key service or the OpenBao driver; the software driver for development). Wrapping key: `key/awskms`, `key/software` (a key file) or a driver over a socket |
| Sealing of records, keyed hashes of store keys, signatures by purpose | `seal` block (`blocks/seal`) | Over the key port's keys and session's own store |
| The client assertion, the identity header, the JWKS | `token` block (`blocks/token`) | Over the seal block |
| Site file and policy bundle | `source` port | `source/file` in Go over `--config-dir`, or `source/appconfig` in Go over `--source-appconfig APP/ENV/PROFILE`, exactly one ([0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md)) |
| Who may reach a route | `cedar-go` in-process, through atoom's `policy` library (`ParseBundle`, `Compile`, `Decide`) and session's own loader | The plain [policy document](#policy) |
| Security-audit events | The emitter of `truvity/audit` (`github.com/truvity/audit/emitter`) over atoom's `transport` port | To the audit writer, through exactly one [audit transport](#audit) |

Every port, and the `seal` and `token` blocks, is called through its generated ConnectRPC client, with the driver mounted on an in-memory transport or reached over a UNIX socket (below). Every atoom module has the one version that [go.mod](../go.mod) names. Cedar is the one exception: a library by design ([0007](decisions/0007-policy.md)). The deadline and the correlation id travel with every call.

### Where the drivers run

A driver runs in the session process, on an in-memory transport, or as a process of its own that session reaches over a UNIX socket with the same generated client ([0044](decisions/0044-store-and-keys-over-a-socket.md)). Which one is a start-up switch of each port; the shape of an installation is the combination.

| Shape | Store | Keys | Status |
| --- | --- | --- | --- |
| Cluster or Lambda, drivers in the process | `--dynamodb-table` (`store/dynamodb`), or `--postgres-dsn-file` or `--postgres-dsn-env` (`store/postgres`) | `software` or `awskms` | Built. The Lambda functions are this shape only; PostgreSQL has not run in a Lambda function |
| Host or cluster, drivers as processes of their own | `--store-socket` (atoom's thin main of a store driver: rqlite or PostgreSQL) | `--key-socket` (atoom's `key/software` or `key/yubikeypiv` thin main), per slot `--key SLOT=socket` | Built, and tested in CI (`just test-socket-drivers`) |
| Small arm64 board, a hardware token, rqlite, systemd | `--store-socket` on atoom's rqlite thin main | `--key-socket` on the card driver | A test shape, not run on a board. The test in CI has the software key driver in place of the token |
| A developer's local run | `--memory-store-loses-everything` (`store/memory`) | `software`, with the lab root (`--root-key lab`) or the root on a KMS emulator on the loopback | Built; `session serve` only |

The key driver holds the purposes its host declared and scopes nothing by caller, so session's purposes are declared to it by name: `session purposes [--installation NAME] --site NAME ...` writes the file the driver's `--purposes` takes (with `--slot PURPOSE=HH` for the card's PIV slots). session is one client of the driver beside any other, whose purposes have other names. The wrapping key's purpose is `wrapping-<installation>`, so two installations on one driver have a key each; without `--installation` it is the one site's name.

### Session store

Sessions can live in any atoom store driver that passes the kit. A driver declares its durability, strict or lossy, and `session` accepts either, because a lost session only means a new sign-in.

| Need | How |
| --- | --- |
| Expiry | A TTL attribute, plus an explicit expiry check on read, because TTL deletion is lazy |
| Idle refresh | A conditional update, at most once a minute for each session |
| Exchange lock | A conditional write with a short expiry, one item for each session and audience, under the session's key |
| Back-channel logout | Index entries per `sid` and per subject on the session item, found with a linearizable `Query` by entry ([section 8](#8-logout)). A tombstone read once at creation. No secondary index |
| Token cache | Items under the session's key (`<session key>/e/<hash>`), sealed, deleted with it: one `Query` by prefix at a logout, on sites with exchange routes |
| Timeouts | Every store call has a timeout shorter than the proxy's timeout for the check, so a slow store is a down store and the check answers 503 |

Rules:

- The check reads the session item for each request, and nothing else: one strongly consistent read, which is 1 read unit on DynamoDB for an item under 4 KB. Reading tombstones on each request was tested and rejected: it costs 3 read units instead of 1. A route of mode `exchange` reads the cached token as well.
- Exactly one store is chosen. The memory store keeps nothing and is for a developer's local run: `session serve` refuses it on each mark of a real installation, and every other command refuses it ([the development page](how-to/development.md#before-you-start) lists the marks, [0064](decisions/0064-postgresql-and-a-memory-store-in-the-process.md) says why). The lab root (`--root-key lab`) is accepted only with this store ([0065](decisions/0065-the-lab-root-on-a-developers-local-run.md)).
- The connection string of PostgreSQL comes from a file or the environment, never a flag value, and no log line or error holds a part of it. One schema for each installation (`--postgres-schema`).
- The Helm chart takes the store and key driver settings and a cloud identity. It does not run a store.

### Keys and sealing

The key port holds the keys of the `private_key_jwt` assertions, of the signed identity header and the wrapping key of the `seal` block. The key file is the simple start and works with Keycloak. AWS KMS keeps the key from ever leaving it. The JWKS of the service is published at `/_session/jwks`. The procedures for operators, the flags, the KMS rights and the figures of the rings are in [key-rotation.md](key-rotation.md).

**The token block** makes both JWS, over the seal block, and checks each signature before it answers ([0022](decisions/0022-atoom-token-block.md)). The type is `JWT` for the client assertion and `session-identity+jwt` for the identity header. `/_session/jwks` holds every published key of each ring of the two purposes, with `Cache-Control: max-age=300`.

**Each signing purpose is a wrapped ring** of the token block ([0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md), which supersedes the two slots of [0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md)). The purpose has class `working` (ES256, the kid the thumbprint).

- The ring holds one signing pair for each day, a generation, made ahead of time by `session mint`. It is kept in the ring's item as a blob wrapped under the installation's root key, under an encryption context of five fields (`domain` `token`, `installation` as the operator's `--root-installation` gives it, `scope` the site, `purpose`, `generation`).
- `session serve` signs through the seal block's `SignWrapped`, which opens the pair in memory with one `Decrypt`. A second seal block, whose client only the token server holds, admits `sign_wrapped`, `revoke_wrapped`, `check_wrapped` and `mac` of the purpose `ring-entry` and nothing else, and the data seal block refuses the wrapped pairs to every caller. Its own data key's wraps are kept under `<site>/seal-wrapped/`.
- A key moves one way through the states `pre_published` (published, does not sign), `active`, `retiring` (published, does not sign) and `dropped`, or is `revoked` at once by an operator (`session ring revoke`); a revoked pair is replaced by the next `session mint`. Which entries of a ring are accepted is `--entries` ([0068](decisions/0068-atoom-0.38.0-and-the-stages-of-the-move.md)).
- A generation needs no rotation by hand: the next one signs from its start. [The figures](key-rotation.md#the-figures) are constants in the code, held by a test to the JWKS's `max-age`, the tokens' lifetimes and 60 seconds of skew.
- The node is the installation, `session/<site>`, shared by the replicas. Each ring is an item of session's store under `token-ring-wrapped/`, read linearizably at every signature: a ring that cannot be read fails the signature closed.
- `session serve` runs `Reconcile` every 60 seconds (up to 10 seconds of jitter); the Lambda authorizer runs none. `/_session/jwks` is served from an in-process copy at most 10 seconds old.
- Each change of a ring is one audit record of the action `session.signing-key` (a pair made by `session mint` is not audited: the minter holds no pseudonym key).

**One exception:** a site whose issuer holds the client assertion's key inline (sluis v1) is named by `--anchor-client-assertion` and keeps one key of the key port, `client-assertion-a`, that never rotates. `serve`, `mint` and `authorizer` [harden the process](key-rotation.md#hardening) before they read anything.

**Which driver holds each remaining key** is a start-up setting ([0019](decisions/0019-signing-keys-on-aws-kms.md), [the flags](key-rotation.md#the-flags)). The deployment makes the root and the wrapping key ([what it provides](key-rotation.md#what-the-deployment-provides)); session never makes one. A missing, disabled or wrong key fails the start; for a key store that is temporarily not available, `serve` waits up to 2 minutes ([0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)). The kid of a wrapped pair is its thumbprint, and a signature is made in memory: no KMS call for each token.

**The seal block** holds the data keys, one for each purpose of the installation `session/<installation>`, under a seal scope for each site, never for each person ([0021](decisions/0021-atoom-policy-loader-and-seal-block.md)).

- It seals the session record, the sign-in record and the cached tokens (AES-256-GCM, bound to the store key as the address) and makes the keyed hashes of the store keys (HMAC-SHA384). `session` decides which fields it seals. Fields that index entries or conditions use stay readable.
- Each data key is wrapped for the key purpose `wrapping-<installation>` (ECDH-P384, on the key file or on KMS as an `ECC_NIST_P384` `KEY_AGREEMENT` key, with `kms:DeriveSharedSecret`). The wraps live in session's store under `seal/`, in the form `--wraps` says ([0068](decisions/0068-atoom-0.38.0-and-the-stages-of-the-move.md)). Every replica of an installation uses the same wrapping key.
- An instance opens a data key once and keeps it 15 minutes, so the key port, and KMS, is asked once a key in 15 minutes, not for each request.
- `session` declares its purposes to the block and hands it its rules. The core may seal, open and hash under them. The token block may sign and read the public key under the anchor key of an anchor site. The token server, through the second seal block (installation `--root-installation`), may `sign_wrapped`, `revoke_wrapped` and `check_wrapped` for the two signing purposes of its own site and `mac` of `ring-entry` in its rings' own scopes, and nothing else.

An operator makes new data keys for the sealing purposes with `session data-keys rotate`, a process of its own with the rules to rotate them and nothing else ([0077](decisions/0077-an-operator-rotates-the-data-keys.md), [the procedure](key-rotation.md#rotating-the-data-keys)). The keys of the keyed hashes stay, because the hashes are the names under which the store finds a session.

#### Data keys under the root

[0073](decisions/0073-data-keys-under-the-root-and-a-key-service.md) gives an installation two modes, `--data-keys wrapped` (the default, described above) and `under-root`, to have one key fewer to make, pay for and grant. An anchored site keeps its signing key in both. A change of mode moves no data: the store is emptied first. The rights of each process on AWS KMS and at a key driver, the marker that keeps the two modes apart, and the switch: [where the data keys lie](key-rotation.md#where-the-data-keys-lie).

`under-root` needs atoom 0.41.0 or later. Each data key is one blob under the data root `data-root-<installation>`, as `rootkey/` items under `<site>/seal/` and `<site>/seal-wrapped/`. Both seal blocks use the installation of `--root-installation`; the context's domain is `seal`. The data root is chosen with the root (`--root-key`): one key on AWS KMS, a second key or scope of the same driver where a key has a name of its own. Each new generation of a data key is two calls to the root (`GenerateDataKey`, then `Decrypt`), and each instance then opens it with one `Decrypt` in 15 minutes.

At a key service the processes need these operations. `serve`, `authorizer` and `ring`: `open` on the pairs, `seal` and `open` on the data keys. `data-keys rotate`: `seal` and `open` on the data keys. `mint`: `seal` on the pairs. `site erase`: on the data keys, `seal` and `open`, which the key driver checks at its start.

**A key service** serves the root, pairs and data keys alike, through atoom's `atoom-key-service` beside session on `--key-socket`. The pairs and the data keys each have their own scope there, so the server can have no `seal` on the pairs'. This shape is labelled "not production ready" until an installation has proven it.

### Policy

For a request on a route, the check decides: is a session needed, which API audience's token does the route need, and may this person reach it. The route table of the site file holds the structure (session needed, audience). Cedar decides who may reach a route, in-process on every request, with no extra read and no call to sluis. Without a policy in the site file, the answer comes from the route table alone.

The policy is a plain document of the `source` port, and nothing is signed ([0051](decisions/0051-no-configuration-is-signed.md), which supersedes the signed bundle of [0007](decisions/0007-policy.md) and [0021](decisions/0021-atoom-policy-loader-and-seal-block.md)). Its form, the entities, what a decision reads and how the document is loaded: [Policy](policy.md).

### Audit

`session` emits security-audit events for sign-ins, logouts, refresh failures, token exchanges and denials. A check never waits on them. A sign-in completes only after its event is accepted by the transport; while the transport is down, a sign-in fails closed with 503 ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)). When the transport is down, checks keep being answered, and dropped events are counted and raise an alert. Allowed requests are counted as metrics. Usage and billing records are never emitted ([0008](decisions/0008-audit.md)).

**The record.** The emitter of `truvity/audit` runs in session's process behind `core.Auditor` ([0023](decisions/0023-audit-emitter.md)). Each event is an OCSF 1.9.0 record of session's action table (`session.sign-in`, `session.logout`, `session.back-channel-logout`, `session.denied`, `session.token-exchange`, `session.refresh`, `session.bearer`, `session.signing-key` and `session.site-erase`; a failure is the action's outcome), checked against the schema of its action before it leaves. The person is a pseudonym, `p1.<YYYYMM>.<value>`, a keyed hash that the seal block makes under the key of the month (the purpose `pseudonym`, label `session-pseudonym-v1`). The site, the issuer, the route and the audience are in the product object `unmapped.session`, and a policy denial carries the bundle's name and digest. A sign-in waits until the transport says its record is durable, 10 seconds at most; every other event is best effort, bounded by a second, and a lost one is counted and reported by the next record. A caller that goes away ends neither.

**The transport** is exactly one start-up switch: session refuses to start with none and with more than one, whatever `--audit-scope` says ([0024](decisions/0024-audit-transport-is-an-explicit-switch.md), [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md)).

| Switch | What it is |
| --- | --- |
| `--audit-socket` | The emit socket of a transport driver (atoom's `transport-spool`, whose consumer is the writer) |
| `--audit-nats URL` | atoom's Go `transport/nats` in the process, to the stream and subject the deployment made (`--audit-nats-stream`, `--audit-nats-subject`), with credentials the host gives (`--audit-nats-creds` or `--audit-nats-token-file`, and `--audit-nats-tls-ca`) |
| `--audit-sqs QUEUE_URL` | atoom's Go `transport/sqs` in the process, on a FIFO queue: the switch of a Lambda function |
| `--audit-stdout` | For local development: each record as one JSON line to stdout |

atoom knows no deployment: the connection, the stream and the queue are the host's. `--audit-scope` is a label, the scope of the log (`local` when unset); nothing in session decides by its value, and no key driver is told it ([0027](decisions/0027-atoom-0.7.0-and-the-audit-scope-flag.md)).

A transport names the emitter of each message, and the writer refuses a record whose actor is another. The name is `session@<scope>`, the record's `actor.user.uid`: the drivers in the process set it, and a socket driver must be given it ([0081](decisions/0081-the-emitter-name-is-the-records-actor.md), [what the writer must be told](install.md#what-the-audit-writer-must-be-told)).

**The connection of `--audit-nats` ends regularly**, and session connects again by itself. A record waits for the connection, so a reconnect within its time (1 second for a best-effort record, 10 for a sign-in's) loses nothing. In a longer outage a best-effort record is counted as lost after 1 second, and a sign-in is refused with 503 after 10 seconds; neither record is kept to be sent later: [how the connection behaves](how-to/alerts/sessionauditdropped.md#how-the-connection-to-nats-behaves).

**The catalogue.** The writer of an environment takes a record only when it has the catalogue of session's project; without it, it quarantines every record of the project ([0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md)). `session catalogue [--release V]` makes its payload from the action table in code. The catalogue for `0.0.0` is committed as `deploy/audit/audit-catalogue.json`, and CI fails while it is not what the table makes. The writer judges a record by its action and its schema, not by comparing its release with the catalogue's (audit record 0043, since writer 0.31.0). Publishing the catalogue is the deployment's work, before an image whose catalogue has other actions or schemas emits, and nothing signs it ([0051](decisions/0051-no-configuration-is-signed.md)): [the steps](install.md#kubernetes-with-the-chart).

### Telemetry

Metrics are on `/metrics`, and the log is on stderr. With the address of a collector, `serve` and `mint` also send the metrics and a filtered copy of the log over OTLP; traces need a switch of their own, and nothing leaves the process without an address ([0071](decisions/0071-opentelemetry.md)). The core counts in atomics and names a span through a function of two words, so it links no telemetry library, and no value of a request gets into a label or a span. No metric tells the time of a single signature. A collector that is away changes nothing for a check. The settings, the metrics and what is never sent: [telemetry.md](telemetry.md).

## 10. Site configuration

One YAML file per site. The schema is part of the repository (`internal/site`), and `session check` validates it. The issuers, the lifetimes, the policy, the routes, the caller modes and the other keys are on a page of their own: **[Settings of a site](site-settings.md)**.

Which store and key drivers run, and where the security-audit records go, is a start-up setting, not part of the site file.

### Several sites in one installation

One `session serve` may serve several sites as tenants ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md)). The host the proxy routed on picks the site, and each site keeps its own keys, store prefix, seal scope and policy. The flags and the behaviour: [how one installation serves several sites](sites.md#how-one-installation-serves-several-sites).

## 11. Repository contents

What belongs in the repository is decided in [0003](decisions/0003-repository-contents.md). The [README](../README.md#layout) lists the packages, the charts and the examples. Also in the repository: the Lambda packaging (`lambda/`: the Web Adapter layer pin, the configuration layer, the function definitions) and the units and configuration for one machine (`deploy/one-machine/`).

The atoom pin is the release in `go.mod`, one version for every atoom module. An upgrade is a deliberate bump. While atoom's contracts are `v1alpha1`, a breaking change raises atoom's minor version, and `session` follows it on purpose.

Not in the repository:

- the per-API door for API callers that need the sluis door (the resource-proxy sidecar). A route of caller mode `bearer` is `session`'s own ([0040](decisions/0040-bearer-callers-beside-browsers.md));
- Keycloak realm configuration;
- Envoy routing and cluster configuration, which belong to the repositories of whoever deploys a site.

## 12. Issuers and the sluis v1 check

| Issuer | Role |
| --- | --- |
| Keycloak | Has PAR and `private_key_jwt`. The conformance suite runs against it |
| sluis v1 | Works for the sign-in. CI checks what session asks of it, [with no person signing in](explanation/how-it-is-tested.md#sluis-version-1). It has no PAR, so the site file says `par: unavailable`, and it holds the client's public key inline. No route of mode `exchange` ([0033](decisions/0033-sluis-v1-as-an-issuer.md)) |
| sluis v2 | Not tested. `session` needs PAR and `private_key_jwt` from it. Its exchange serves the audiences of resource clients only ([0026](decisions/0026-exchange-targets-what-the-issuer-allows.md)) |

Does the token exchange of sluis v1 accept `session`'s sign-in token? No. v1 accepts a sign-in access token only from a `public` client that declares `sign_in_exchange`, and `session` is a confidential `private_key_jwt` client. A public-client workaround is rejected ([0005](decisions/0005-tokens-per-api-and-issuers.md)). An app behind a site on v1 gets the person by the identity header. What `session` needs from the exchange of v2 is question 3 of section 17.

## 13. Threat model (summary)

| Threat | Answer |
| --- | --- |
| Token theft from the browser | The access and refresh tokens never leave the server for the browser. The ID token passes through it once, at sign-out, as `id_token_hint`. The cookie is `HttpOnly` and `__Host-` |
| Stolen store contents | Session records are sealed and bound to their address. The store key is a keyed hash of the id |
| Copying a sealed record to another session | The address is authenticated data, so it does not open |
| Compromise of a data key or the key that wraps it | Keys are per purpose and installation, wrapped by the key port (AWS KMS where the key must not leave), and rotated. A session is short-lived by its maximum lifetime |
| CSRF | `SameSite=Lax`, a custom header, `Origin` and `Sec-Fetch-Site` checks (S5) |
| Session fixation | New id at sign-in |
| Open redirect | `return_to` must be a relative path, kept server-side |
| Login CSRF and code injection | State plus binding cookie, PKCE, `iss` check |
| Mix-up between the issuers of one site | The transaction records the issuer chosen; the callback refuses an `iss` of another issuer, redeems the code at the chosen issuer only, with an assertion for it, and takes only its ID token. A back-channel logout token ends only its own issuer's sessions ([0034](decisions/0034-several-issuers-per-site.md)) |
| Header spoofing | The host strips browser headers, the allow answer sets them (S8). The examples ship this |
| Path confusion between proxy and check | Both use the normalised path. Reproduced in the first spike on nginx with `$request_uri`. The conformance suite sends dot-segment, encoded-dot and merged-slash paths to every host, and the examples ship Envoy `normalize_path`, `merge_slashes` and `path_with_escaped_slashes_action`, and nginx `$uri$is_args$args` (read in the protected location, not the subrequest's) with dot segments and encoded dots, slashes and backslashes refused, because nginx passes the site the raw URI ([0018](decisions/0018-nginx-adapter.md)) |
| Replay of logout tokens | `jti` stored until the token expires |
| Store outage | Fail closed, with a timeout on every call |
| Lossy store loses sessions | Accepted: the person signs in again |
| A tampered or stale policy document | session cannot tell: nothing is signed ([0051](decisions/0051-no-configuration-is-signed.md)), and what makes the document trustworthy is the review of its repository, the identity that may write its source and the identity that reads it. A document that does not parse or validate is refused. A failed reload keeps the last good set, and a cold start without a valid set refuses to run. Each decision is audited with the digest of its set |
| Audit loss | Security-audit events may be dropped when the transport is down. Drops are counted and raise an alert. A check is never blocked by audit |
| Token blast radius | One token per API audience. No token valid everywhere. A bearer is accepted only for the `bearer.audience` (or one of the `bearer.audiences`) of its route |
| A bearer on a `browser` route | Never used: the header is read for nothing and stripped (S8). The route answers as before, with no `WWW-Authenticate` |
| CSRF on a `both` route | A presented bearer never uses the cookie, so there is no ambient credential to ride. A request with a cookie and no bearer takes the browser path with S5 unchanged |
| A browser tricked into sending a bearer | `session` emits no `Access-Control-*` header on any route, and a preflight carries no credential, so on a route that needs one it is a 401 and the browser blocks the call. A site that wants cross-origin calls sets CORS at the proxy for named origins |
| An ID token, or a token for another API, as an access token | A route's `bearer.audience` is an exchange client or an exact resource URL, and the site file is refused when it equals a sign-in client's id; a token with a `nonce` or an `at_hash` is refused; `typ`, `aud`, `iss`, `exp` and `iat` are all checked |
| A stolen bearer | Works until it expires, at most `max_ttl` after it was issued (15 minutes at most). No replay store and no introspection; dropping the client or the group at the issuer stops new tokens |
| A program that uses a listed client id | `bearer.clients` does not authenticate software: a public client's id can be used by any program that completes a sign-in with it. Who may call is the issuer's grant and the site's policy ([0058](decisions/0058-agents-and-software-as-callers.md)) |
| Issuer keys unreachable for a bearer | Fail closed: a 503, never an allow and never a 401. Keys are cached within the issuer's `Cache-Control`, and a refetch has a floor, so unknown `kid` values cannot make `session` hammer the issuer |
| The token in a log | The header and the token are never logged, nor put in a metric label, a trace or an audit record, which carries the subject's pseudonym, the client and the `jti` |
| A site reading another site's records | Every key a site writes starts with its `<site>/` and its seal scope is its own; the host is matched exactly, and a host no site has is a 404 ([several sites](sites.md#how-one-installation-serves-several-sites), [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md)) |
| A migration from Envoy Gateway's OIDC filter carrying its token cookies over | Refused (level 2): the generator never reads or writes them, never offers `forwardAccessToken`, and lists in its output what it could not carry over ([0041](decisions/0041-session-as-the-single-login-component.md), [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) |
| A forged or replayed identity header | The host strips the browser's (S8). The header is signed by a key of its own, has its own `typ`, and lives a minute; an app checks `typ`, `iss`, `aud` and `exp` against `/_session/jwks` |
| A cached token outliving a logout | Cached tokens live under the session's key and are deleted with it; a check reads the session before the cache |
| Cross-site embedding | `SameSite=Lax` and no `Domain`. Sites are separate hosts |

## 14. Testing

The conformance suite (`conformance/`, `just test-conformance`, [0020](decisions/0020-conformance-suite.md)) drives a real headless browser through the real flows, behind Envoy and nginx, against a test Keycloak. What it covers, what it does not, and the other tests: **[How session is tested](explanation/how-it-is-tested.md)**.

## 15. Decisions

[Decision records](decisions/README.md) lists every record with its subject. This document cites them where it states their rules.

## 16. Status and next steps

This section describes `master`. The [changelog](../CHANGELOG.md) says which release brought a part, and the [releases page](https://github.com/truvity/session/releases) has the files.

### Built

| Part | More |
| --- | --- |
| Browser sessions: the sign-in, the refresh, the sign-out page, the logout, and the issuer's back-channel logout | [0004](decisions/0004-browser-session-contract.md), [0031](decisions/0031-logout-across-hosts.md), [0053](decisions/0053-a-back-channel-logout-is-safe-to-retry.md), [0054](decisions/0054-a-sign-out-page.md), [0055](decisions/0055-the-id-token-of-a-refresh.md), [0082](decisions/0082-the-groups-follow-the-id-token-of-a-refresh.md) |
| Several issuers for one site, and issuers that only vouch for tokens | [0034](decisions/0034-several-issuers-per-site.md), [0041](decisions/0041-session-as-the-single-login-component.md) |
| What the app gets: a token for its own API, a signed identity header, or an unsigned email header | [Apps](apps.md), [0016](decisions/0016-exchange-client-and-identity-header.md), [0057](decisions/0057-an-unsigned-email-header.md) |
| Callers with no browser: robots, command-line tools, AI agents. Behind Envoy and nginx | [Agents](agents.md), [0040](decisions/0040-bearer-callers-beside-browsers.md), [0058](decisions/0058-agents-and-software-as-callers.md) |
| The adapters for Envoy (gRPC and HTTP), nginx and API Gateway | [0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md), [0018](decisions/0018-nginx-adapter.md), [0030](decisions/0030-lambda-handlers-step-5-choices.md) |
| The route policy in Cedar | [Policy](policy.md), [0007](decisions/0007-policy.md), [0051](decisions/0051-no-configuration-is-signed.md) |
| Several sites in one installation, and the erasure of one | [Sites](sites.md), [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md) |
| Signing keys made each day and wrapped under one root key | [Key rotation](key-rotation.md), [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md) |
| The store and the keys in the process or over a UNIX socket | [0044](decisions/0044-store-and-keys-over-a-socket.md), [0064](decisions/0064-postgresql-and-a-memory-store-in-the-process.md) |
| Security-audit events and their catalogue | [0023](decisions/0023-audit-emitter.md), [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md), [0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md) |
| The generator from an Envoy Gateway policy | [Migrating](migrating-from-envoy-gateway-oidc.md), [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md) |
| The image, the Helm chart, the files for one machine and the Lambda packaging | [Install](install.md), [one machine](one-machine.md), [Lambda](lambda.md), [0067](decisions/0067-goreleaser-ko-and-a-chart.md) |
| The conformance suite, the OpenID Foundation's relying-party tests, and a complete test stack on one machine | [0020](decisions/0020-conformance-suite.md), [0056](decisions/0056-the-openid-foundation-relying-party-tests.md), [0059](decisions/0059-signin-tool-and-test-stack.md) |

### Not built, or not proven

| Part | State | More |
| --- | --- | --- |
| AWS Lambda | Runs in AWS's emulator. Not run on real AWS Lambda | [Lambda](lambda.md) |
| A small board with the key on a hardware token | Tested in CI with a software key driver. Not run on a board | Section 3 |
| sluis v2 as the issuer | Not tested | Section 12 |
| The root at a key service over the network, with an example and a test | Example and test built; not production ready | Section 9, [0073](decisions/0073-data-keys-under-the-root-and-a-key-service.md) |
| The in-path mode, `session` as a reverse proxy | Described, not built | [0002](decisions/0002-own-go-service-and-external-authorisation.md) |
| A browser helper in TypeScript for the 401, whoami and the sign-out | Decided, not built | [0003](decisions/0003-repository-contents.md) |
| A route policy that tells a bearer caller from a browser | Not built. A decision is not told which of the two asks | [Policy](policy.md#what-a-decision-reads) |
| A site for test hosts whose names change | Designed, not built | [0041](decisions/0041-session-as-the-single-login-component.md) |
| Some fields of an Envoy Gateway policy, and a test of the generated files through Envoy Gateway | Not built | [Migrating](migrating-from-envoy-gateway-oidc.md#not-done) |

What `session` asked of atoom is in [0041](decisions/0041-session-as-the-single-login-component.md). The main ones: choosing a driver by name at the start ([atoom #96](https://github.com/truvity/atoom/issues/96)), a load test of the DynamoDB layout ([#144](https://github.com/truvity/atoom/issues/144)), a shared verifier of access tokens ([#162](https://github.com/truvity/atoom/issues/162)), and the PIN of a hardware token with nobody present ([#164](https://github.com/truvity/atoom/issues/164)). Each issue says where it stands.

## 17. Open questions

Questions 1 to 3 are open: they need a real AWS account, or work elsewhere. Questions 4 to 7 are decided, and keep their numbers because records name them.

1. Items from the AWS documentation that were not run in a real account: the HTTP API status for `isAuthorized: false`, the HTTP API default cache TTL, and integration parameter mapping with `$context.authorizer.*` (including the non-reserved token header).
2. Real DynamoDB latency from the target region for the one strongly consistent read of each check, to confirm or reverse "no local cache". The first spike measured DynamoDB Local only.
3. Whether the token exchange of sluis v2 takes `session`'s sign-in token. `session` needs it to accept the access token of a live sign-in of a confidential `private_key_jwt` client, presented by that client, for a resource client's audience, and to refuse an ID token and a token that the exchange itself issued. When [0026](decisions/0026-exchange-targets-what-the-issuer-allows.md) was written, it took only the tokens of public clients.
4. Decided: authorizer events do not go through the Lambda Web Adapter; the authorizer is a native Go handler ([0014](decisions/0014-authorizer-native-go-handler.md)).
5. Decided: a sign-in fails closed while the audit transport is down ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)).
6. Decided and built: signing keys rotate each day ([0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md), which replaced the two slots of [0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md)).
7. Decided and built: several sites as tenants of one installation ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md)).
