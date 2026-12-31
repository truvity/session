# Design of truvity/session

`session` is a single login component, for browsers and for bearer callers ([0041](decisions/0041-session-as-the-single-login-component.md)). What is built and what is not is in [section 16](#16-status-and-next-steps).

The decisions are in [docs/decisions](decisions/README.md), one record for each subject. This document puts them together and shows how the parts work. Where it states a rule, the record has the reasons and the roads not taken.

## 1. Purpose

`session` is the single login component of an installation: the one service that keeps a person's sign-in (the issuer signs the person in), the one that accepts a caller's access token, and the one that tells the upstream who the caller is ([0041](decisions/0041-session-as-the-single-login-component.md)). It is a relying-party component, not an issuer.

- **Browsers.** After an issuer has signed a person in, `session` keeps the website's browser session on the server ([0001](decisions/0001-purpose-scope-and-name.md)). The session cookie is opaque and carries only a session id. The access and refresh tokens never reach the browser. At sign-out the ID token goes to the issuer through the browser, as `id_token_hint`.
- **Bearer callers.** A route may take an access token of the site's issuer in `Authorization: Bearer`, from robots, command-line tools and MCP clients that have no browser ([0040](decisions/0040-bearer-callers-beside-browsers.md)). Such a caller has no session: its token is judged on every request. An issuer may be verify-only (`login: false`): it vouches for bearer tokens and nobody signs in at it (section 10).
- **The proxy asks.** The proxy in front of the site asks `session` before each request: may this pass, and with which headers?
- **Built on atoom.** What atoom can own, atoom owns, and what it lacks is asked of atoom (section 16). atoom knows no product ([0006](decisions/0006-built-on-atoom.md)).
- **Every shape in the table of section 3.** The same service runs with its drivers in the process or as processes of their own over a UNIX socket ([0044](decisions/0044-store-and-keys-over-a-socket.md)). Section 3 lists the shapes and the state of each.
- **Several sites per installation.** One `session serve` serves several sites, each behind its own host with its own issuers, keys and policy ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md), section 10).
- **A level-1 drop-in for Envoy Gateway's OIDC filter.** `session from-securitypolicy` turns an `oidc` (and `jwt`) policy into a site file, an external-authorisation policy and the routes: the same configuration, and the same behaviour that a person sees (sign in, come back, stay signed in, sign out), with the tokens never in cookies ([0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)). Level 2, which would carry the filter's token cookies, `cookieDomain`, the forwarded sign-in token and client secrets over, is refused.

The issuer is the one the site file names, such as Keycloak or sluis (section 12).

What it replaces: the OIDC filter of Envoy Gateway, which keeps tokens in browser cookies.

What it does not replace: any part of the sluis issuer core. `session` is a client of the issuer, not a second issuer, and it holds no API caller's session.

## 2. Goals and non-goals

| Goals | Non-goals |
| --- | --- |
| Server-side browser session for a website, and the access token of a caller that has no browser on a route that asks for it ([0040](decisions/0040-bearer-callers-beside-browsers.md)) | Being an identity provider, or holding an API caller's session |
| One check core for every proxy, one login component for every site of an installation | Authenticating a caller by anything but an issuer's access token, and the per-API door of sluis for callers it serves ([0040](decisions/0040-bearer-callers-beside-browsers.md)) |
| Per-API tokens, never one token valid everywhere | A policy language of its own. Cedar decides who may reach a route ([0007](decisions/0007-policy.md)); what a person may do inside an API is that API's decision |
| Works behind Envoy Gateway, nginx and AWS API Gateway (bearer routes on Envoy and nginx only), on every shape in the table of section 3 | Reading request bodies |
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
| atoom ports and blocks | `store`, `key`, `source`, `transport`, and the `seal` block, called through ConnectRPC clients, with the drivers in the process or as processes of their own over a UNIX socket (section 9). Cedar is a library |
| In-path mode | The same service as a reverse proxy, for sites where one more hop is fine (described, not built) |
| Site dispatcher | Several sites in one installation: finds the site by the host the proxy routed on, and gives each its own core, keys, store prefix and policy (section 10) |
| Generator | `session from-securitypolicy`: from an Envoy Gateway `oidc` and `jwt` policy to a site file, an external-authorisation policy and the routes (level 1, [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) |

Libraries: `coreos/go-oidc`, `golang.org/x/oauth2`, `go-jose`, `cedar-go`. We write the glue, not the cryptography.

### Installation shapes

A shape is the consumer's wiring of atoom's drivers, not an atoom feature: atoom documents drivers and packages, and a shape is what `session` wires from them ([0041](decisions/0041-session-as-the-single-login-component.md)).

| Shape | State | What is missing |
| --- | --- | --- |
| Cluster, drivers linked in the process | Built: DynamoDB (`--dynamodb-table`) or PostgreSQL (`--postgres-dsn-file`, `--postgres-dsn-env`; [0064](decisions/0064-postgresql-and-a-memory-store-in-the-process.md)), KMS or software keys, a file or AppConfig source, NATS or SQS audit. [Installing it](install.md) | Other sources, such as SSM |
| Cluster or host, drivers as processes of their own over a UNIX socket | Built for the store (`--store-socket`) and the keys (`--key-socket`, `--key SLOT=socket`), and tested in CI (`just test-socket-drivers`). The audit spool is a socket too ([0044](decisions/0044-store-and-keys-over-a-socket.md)) | The source is not on a socket: `--config-dir` or `--source-appconfig` |
| One Linux machine, systemd | Built: units for the service and the minting job, with PostgreSQL on the same machine. CI runs its commands in containers (`just test-one-machine`) and its units under systemd (`just test-one-machine-systemd`). [Installing it](one-machine.md) | A root key for real use that is not on AWS KMS |
| Lambda, drivers in the process | Packaged, and tested in AWS's runtime interface emulator (`just test-lambda`). [Installing it](lambda.md) | A run on real AWS Lambda. It serves one site ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md)) and no bearer routes: the authorizer refuses them |
| Small arm64 board, the key on a hardware token (a PIV card), a replicated store (rqlite), systemd. The records call it the core node | A test shape. Its switches are built, and tested in CI with a software key driver in place of the token (below). Not run on a board | A way to give the token its PIN with nobody present ([atoom #164](https://github.com/truvity/atoom/issues/164)), and the plan of which keys live on the token ([0045](decisions/0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md), proposed) |
| A driver on another host, over TLS | Not wired in `session` | A client over TLS |
| A developer's local run | Built: the memory store (`--memory-store-loses-everything`, [0064](decisions/0064-postgresql-and-a-memory-store-in-the-process.md)), a file source, audit on stdout, the root on a KMS emulator on the loopback or atoom's lab root ([0065](decisions/0065-the-lab-root-on-a-developers-local-run.md)) | Nothing. It is not for real use |

Notes on the small board with a hardware token:

- **What CI tests** (`just test-socket-drivers`): an rqlite cluster of three voters, atoom's rqlite store driver and software key driver over sockets, and the conformance suite against them. It measures the resident memory and the latency of a check, and kills the rqlite leader under load.
- **The token has one exclusive holder**, the key driver. `session` is one client of that driver, beside any other, and does not open the token itself.
- **Real use needs more:** tokens provisioned for PIV, a person to unlock each token after a cold start, TLS and authentication on rqlite, memory limits on the units, and a proxy in front.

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

Hosts:

| Host | How it asks | Notes |
| --- | --- | --- |
| Envoy Gateway | `SecurityPolicy` with external authorisation. gRPC mode is preferred, HTTP mode is documented | Header removal (`headers_to_remove` in gRPC, `x-envoy-auth-headers-to-remove` in HTTP), `allowed_headers` with `x-requested-with`, path normalisation, per-route disable ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)) |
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
| S5 | State-changing requests need CSRF protection: the header `X-Requested-With: XMLHttpRequest` plus `Origin` and `Sec-Fetch-Site` checks. Headers only ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)). A route may set `csrf: same-origin` to drop the header and keep the origin checks ([0049](decisions/0049-csrf-by-origin-alone-on-a-route-whose-upstream-has-its-own-forms.md), section 10). Browser path only: a request with a bearer has no cookie, so there is nothing to ride and no CSRF check (section 5.4) |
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
| claims | The person's claims cached at sign-in, which the policy decision reads (section 9) |

The record is sealed by atoom's `seal` block and bound to its address (session id and purpose) as authenticated data. A record copied under another id does not open. The data keys are per purpose and installation and are wrapped by the key port, so they can be rotated.

A new id is issued at sign-in, so a session id set before sign-in is never reused (no fixation).

Idle time is refreshed at most once a minute, to keep writes down. The default lifetimes are 30 minutes idle and 8 hours maximum. Each site sets its own.

### 5.2 Paths

`session` owns one prefix on every site, `/_session/` by default.

| Path | Method | Purpose |
| --- | --- | --- |
| `/_session/login` | GET | Start sign-in. `return_to` must be a relative path of the same site. `issuer=<id>` names the issuer; a site of several issuers without it (and without a remembered choice) sends the browser to `/_session/signin` ([0034](decisions/0034-several-issuers-per-site.md)) |
| `/_session/signin` | GET | The sign-in page of a site of several issuers: one link for each, "Sign in with \<label\>", no script. `issuer=<id>` skips it. A site of one issuer has no page: it goes to the login at once |
| `/_session/callback` | GET | Receive the code from the issuer |
| `/_session/signout` | GET | The sign-out page: one button, which makes the `POST` to `/_session/logout`. Opening it ends nothing ([0054](decisions/0054-a-sign-out-page.md)) |
| `/_session/logout` | POST | End the session. Needs CSRF headers. Answers `200 {"logout_url"}` to a request that accepts JSON, else `303` to the issuer's end-session ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)) |
| `/_session/backchannel-logout` | POST | Called by the issuer |
| `/_session/whoami` | GET | JSON: the issuer's id (`idp`, [0035](decisions/0035-the-idp-claim.md)), subject, name, email, groups, session expiry |
| `/_session/jwks` | GET | Public keys of the service, for apps that verify the signed identity header |

### 5.3 Unauthenticated requests

A route says what to do without a session: `redirect` or `401`. The default is `redirect` for a top-level navigation (`GET`, `Sec-Fetch-Mode: navigate`, `Accept` includes `text/html`) and `401` for everything else. The 401 body is JSON with `error: login_required` and a `login_url`. On a route that takes a bearer the 401 also carries a `WWW-Authenticate` challenge (section 5.4).

### 5.4 Bearer callers

A route's caller mode (`callers`, section 10) says who may call it: `browser` (the default), `bearer` or `both`. The browser path above is unchanged, and a site file without the setting behaves as before ([0040](decisions/0040-bearer-callers-beside-browsers.md)).

- **A bearer is presented** when `Authorization` has the scheme `Bearer` and a token. On a `bearer` or `both` route a presented bearer is judged alone: the cookie is not read, there is no CSRF check, and a bad token is a 401, never a fall back to the cookie. A request with no bearer on a `both` route takes the browser path with every rule above.
- **What is checked.** The signature against the issuer's keys (asymmetric algorithms only), `iss` one of the site's issuers (a verify-only issuer too), `aud` containing the route's `bearer.audience` exactly (or one of its `bearer.audiences`, [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)), the JWS `typ` the issuer's entry names, `exp` and `iat` with `exp - iat` at most the route's `max_ttl` (15 minutes at most), `sub` present; a token with a `nonce` or an `at_hash` is an ID token and is refused. Over 8 KiB is refused before any parsing.
- **No session, no replay record.** The cap on `exp - iat` bounds a stolen token's life. Revocation is the issuer's: only expiry ends a token already issued.
- **The answer.** A refusal is `401` with `WWW-Authenticate: Bearer resource_metadata="<the site's metadata URL>"` and `error="invalid_token"`; no credentials on a `bearer` route is `login_required` (no `login_url`) with the same challenge, never a redirect. Keys that cannot be had are a 503, never a 401. A denial by policy is a 403. A refused bearer is one audit record of the action `session.bearer`; an accepted one is not recorded at session: the issuer audits the token once, where it mints it, and the request is the metric `allow/bearer`. An issuer whose mints are not in the installation's audit can be opted in, per issuer in the site file (`bearer.audit: accepted`: one record of the action `session.bearer`, status success, for each accepted bearer of that issuer, with the subject, the issuer, the route, the `client` and the `jti`, and never the token) ([0040](decisions/0040-bearer-callers-beside-browsers.md#decision-of-2026-12-08-the-accepted-bearer-is-audited-where-it-is-minted)).
- **The upstream sees one contract.** The identity header and the policy input have the same shape as for a browser. The one difference is the claim `client_id` of the identity header, which only a bearer caller has, so an app can tell an agent from the person's browser (section 7, [0058](decisions/0058-agents-and-software-as-callers.md)).
- **Which client.** A route may list `bearer.clients`: a good token of another client, of no client, or of two different ones (`client_id` and `azp`) is a 403 `client_not_allowed`. The list narrows what a route takes; it does not authenticate software ([0058](decisions/0058-agents-and-software-as-callers.md)).
- **A resource with a path.** For an audience such as `https://<host>/mcp` the metadata is at `/.well-known/oauth-protected-resource/mcp`, its `resource` is that URL, and the route's challenge names it (section 10).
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
- A site may have several issuers ([0034](decisions/0034-several-issuers-per-site.md)). The person picks one on `/_session/signin` (or the browser comes with `?issuer=<id>`, or the site remembers the choice in a cookie when `signin.remember_choice` is set); the transaction records the issuer, and PAR, the code's redemption and the ID token's checks are that issuer's, with the site's client there. A callback whose `iss` names another issuer is refused: the mix-up defence. Where an issuer sends no `iss`, the state binds the response to the issuer chosen.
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
- If the exchange is refused (an OAuth error answer), the answer is 403 for that route: JSON to a request that is not a navigation, the site's error page (`error_page` in the site file, or a built-in page) to a navigation. The session stays. An issuer that does not answer is a 503.
- The access token of the sign-in is refreshed when it ends within the skew, under a lock of its own, one for each session ([0061](decisions/0061-a-site-may-refresh-the-sign-in-on-every-route.md)). A site with `session.refresh_every_route` does this on every route with a session. If the issuer refuses the refresh with `invalid_grant`, or there is no refresh token, the session ends; an outage is a 503 and the session stays. A server that cannot seal the session answers 503 before it uses the refresh token ([0077](decisions/0077-an-operator-rotates-the-data-keys.md)). A new ID token in the answer is stored only when it says the same as the sign-in's; one that names another person ends the session, and any other failure keeps the old ID token and takes the other tokens ([0055](decisions/0055-the-id-token-of-a-refresh.md)).
- A route may ask for a signed identity header instead, with user and groups, for apps that cannot handle tokens: `X-Session-Identity`, a JWS of `typ` `session-identity+jwt` with `iss` the site's origin, `aud` the route's audience (or the origin), `idp` (the site's id of the session's issuer, on every site, [0035](decisions/0035-the-idp-claim.md)), `sub`, `name`, `email` and `groups`. An app keys a person by `idp` and `sub`: a subject is unique only within its issuer. The service signs it through the key port with a key of its own (the purpose `identity-header`) and publishes the public keys at `/_session/jwks`. It lives a minute, and a replica reuses a header for half of that.
- Forwarding a token itself is not offered, because one token would be valid on every API. Neither the session's sign-in token nor a caller's bearer is passed on, and a setting like Envoy Gateway's `forwardAccessToken` is never offered ([0041](decisions/0041-session-as-the-single-login-component.md)). An app that needs a token gets an exchange route; one that needs the person gets the identity header.
- On a route that takes a bearer ([0040](decisions/0040-bearer-callers-beside-browsers.md)) the identity header's claims come from the verified access token, not from a session: `idp` is the site's id of the issuer that signed it, and `groups` come from the token's `groups` claim. A bearer's header also has `client_id`, the token's `client_id` or else its `azp`, when the token names one ([0058](decisions/0058-agents-and-software-as-callers.md)). A bearer on a route of mode `exchange` needs `bearer.delegation: true`: the caller's token is the subject token and session's own workload token (`--actor-token-file`) the actor token of a delegated exchange, the upstream gets the exchanged token or nothing, and the cache is the process's own, never past the caller's token ([0058](decisions/0058-agents-and-software-as-callers.md)). Without the key the site file is refused at start.
- The audience of a route of mode `exchange` is one the site's issuer allows ([0026](decisions/0026-exchange-targets-what-the-issuer-allows.md)). With sluis v2 as the issuer, that is a resource client only (an AWS role, Kubernetes, a database, SSH), never a product API: sluis's exchange issues tokens for resource clients only. A product API behind session gets the person through the identity header, or through an exchange at an issuer that allows it, such as Keycloak. session does not refuse such an audience at start, because the site file does not say which kind of client it is; sluis refuses the exchange, and the route answers 403.
- On the API Gateway HTTP API the token travels in `X-Session-Token`, because `Authorization` is reserved there.
- On a site of several issuers the exchange and the refresh go to the session's own issuer, with the site's client and an assertion for that issuer ([0034](decisions/0034-several-issuers-per-site.md)). A route whose audience only one issuer allows answers a session of another issuer with that issuer's refusal, a 403, and the session stays; a site that wants a clean denial instead writes a policy on `principal.issuer` for the route, which runs before the exchange. The route table names no issuer.

The records are [0005](decisions/0005-tokens-per-api-and-issuers.md), for the choices of the build [0016](decisions/0016-exchange-client-and-identity-header.md), for what each issuer allows as an audience [0026](decisions/0026-exchange-targets-what-the-issuer-allows.md), and for a site of several issuers [0034](decisions/0034-several-issuers-per-site.md).

## 8. Logout

The person's own logout is simple: a POST with CSRF headers deletes the session, revokes its refresh token at the issuer when the issuer has a revocation endpoint (best effort, a failure counted), clears session's two cookies and sends the browser to the issuer's end-session, also when there was no live session (with `id_token_hint` only when there was): as JSON `{"logout_url"}` for the browser helper's `fetch`, as a `303` otherwise ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md), [0031](decisions/0031-logout-across-hosts.md)). What each host does at a logout is in 0031. On a site of several issuers the end-session and the revocation are the session's own issuer's; without a live session it is the remembered choice's issuer, or, when the site remembers none, the browser goes back to the site ([0034](decisions/0034-several-issuers-per-site.md)). Once the session was read, this work does not end with the request: the deletion is tried for up to 2 minutes, then the logout is recorded and the refresh token revoked, each once, also when the answer of the delete is lost or the browser goes away; the request waits at most 4 seconds for the deletion, else it is 503 and the person may try again ([0074](decisions/0074-session-finishes-the-persons-logout-too.md)).

For an app with no sign-out of its own, `/_session/signout` is a page to link to ([0054](decisions/0054-a-sign-out-page.md)). It reads no session, cookie or parameter, so it is the same for everybody and a `GET` ends nothing. Its button runs the page's one script, which the CSP allows by its hash, and that script makes the `POST` above with the CSRF header and follows `logout_url`. The page cannot be framed, is not stored, and has the look of the sign-in page. A site with no sign-in has none.

Logout started at the issuer arrives by back-channel logout. The issuer posts to any replica. All replicas share the store, so deleting there is enough.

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

`session` is built on [atoom](https://github.com/truvity/atoom) and has no port interfaces of its own ([0006](decisions/0006-built-on-atoom.md)). The check core is a block, built inside this repository ([0009](decisions/0009-session-core-block.md)).

| Need | From atoom | First implementation |
| --- | --- | --- |
| Sessions and their index entries, tombstones, locks, the token cache | `store` port | `store/dynamodb` or `store/postgres` in the process, or atoom's rqlite or PostgreSQL store over a socket (`--store-socket`); `store/memory` for a developer's local run. Any driver that passes the store kit: Valkey when atoom builds it |
| The keys: signing, wrapping the data keys | `key` port, with `key/route` in front of the drivers | `key/awskms`, `key/software` (a key file), or a key driver over a socket (`--key-socket`: `key/software` or the card driver `key/yubikeypiv`) |
| Sealing of records, keyed hashes of store keys, signatures by purpose | `seal` block (`blocks/seal`) | Over the key port's keys and session's own store |
| The client assertion, the identity header, the JWKS | `token` block (`blocks/token`) | Over the seal block |
| Site file and policy bundle | `source` port | `source/file` in Go over `--config-dir`, or `source/appconfig` in Go over `--source-appconfig APP/ENV/PROFILE`, exactly one ([0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md)) |
| Who may reach a route | `cedar-go` in-process, through atoom's `policy` library (`ParseBundle`, `Compile`, `Decide`) and session's own loader, over a plain policy document ([0051](decisions/0051-no-configuration-is-signed.md)) | The plain policy document |
| Security-audit events | The emitter of `truvity/audit` (`github.com/truvity/audit/emitter`) over atoom's `transport` port | To the audit writer, through exactly one of: the emit socket of a transport driver (`transport-spool`, `--audit-socket`); atoom's Go `transport/nats` in the process (`--audit-nats` with its stream, subject and credentials); atoom's Go `transport/sqs` in the process, on a FIFO queue (`--audit-sqs`, the switch of a Lambda function); or a driver of JSON lines on stdout for local development (`--audit-stdout`) ([0024](decisions/0024-audit-transport-is-an-explicit-switch.md), [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md)) |

Every port, and the `seal` and `token` blocks, is called through its generated ConnectRPC client, with the driver mounted on an in-memory transport or reached over a UNIX socket (below). Every atoom module has the one version that [go.mod](../go.mod) names. Cedar is the one exception: a library by design ([0007](decisions/0007-policy.md)). The deadline and the correlation id travel with every call.

### Where the drivers run

A driver runs in the session process, on an in-memory transport, or as a process of its own that session reaches over a UNIX socket with the same generated client ([0044](decisions/0044-store-and-keys-over-a-socket.md)). Which one is a start-up switch of each port; the shape of an installation is the combination.

| Shape | Store | Keys | Status |
| --- | --- | --- | --- |
| Cluster or Lambda, drivers in the process | `--dynamodb-table` (`store/dynamodb`), or `--postgres-dsn-file` or `--postgres-dsn-env` (`store/postgres`) | `software` or `awskms` | Built. The Lambda functions are this shape only; PostgreSQL has not run in a Lambda function |
| Host or cluster, drivers as processes of their own | `--store-socket` (atoom's thin main of a store driver) | `--key-socket` (atoom's `key/software` or `key/yubikeypiv` thin main), per slot `--key SLOT=socket` | Built, and tested in CI (`just test-socket-drivers`) |
| Small arm64 board, a hardware token, rqlite, systemd | `--store-socket` on atoom's rqlite thin main | `--key-socket` on the card driver | A test shape, not run on a board. The test in CI has the software key driver in place of the token |
| A developer's local run | `--memory-store-loses-everything` (`store/memory`) | `software`, with the lab root (`--root-key lab`) or the root on a KMS emulator on the loopback | Built; `session serve` only |

The key driver holds the purposes its host declared and scopes nothing by caller, so session's purposes are declared to it by name: `session purposes [--installation NAME] --site NAME ...` writes the file the driver's `--purposes` takes (with `--slot PURPOSE=HH` for the card's PIV slots). session is one client of the driver beside any other, whose purposes have other names. The wrapping key's purpose is `wrapping-<installation>` ([0044](decisions/0044-store-and-keys-over-a-socket.md)), so two installations on one driver have a key each; without `--installation` it is the one site's name.

### Session store

Sessions can live in any atoom store driver that passes the kit. A driver declares its durability, strict or lossy, and `session` accepts either, because a lost session only means a new sign-in.

| Need | How |
| --- | --- |
| Expiry | A TTL attribute, plus an explicit expiry check on read, because TTL deletion is lazy |
| Idle refresh | A conditional update, at most once a minute for each session |
| Exchange lock | A conditional write with a short expiry, one item for each session and audience, under the session's key |
| Back-channel logout | Index entries per `sid` and per subject on the session item, resent by every put of it, found with a linearizable `Query` by entry ([0031](decisions/0031-logout-across-hosts.md)). A tombstone read once at creation. No secondary index |
| Token cache | Items under the session's key (`<session key>/e/<hash>`), sealed, deleted with it: one `Query` by prefix at a logout, on sites with exchange routes |
| Timeouts | Every store call has a timeout shorter than the proxy's timeout for the check, so a slow store is a down store and the check answers 503 |

Rules:

- The check reads the session item for each request, and nothing else: one strongly consistent read, which is 1 read unit on DynamoDB for an item under 4 KB. Reading tombstones on each request was tested and rejected: it costs 3 read units instead of 1. A route of mode `exchange` reads the cached token as well.
- Exactly one store is chosen. The memory store keeps nothing and is for a developer's local run: there is no production mode, so `session serve` refuses it on each mark of a real installation (a Lambda function, a Kubernetes pod or an ECS task, `--source-appconfig`, an audit writer, a root that is neither atoom's lab root nor on a KMS emulator on the loopback, a listener beyond the loopback), and every other command refuses it ([0064](decisions/0064-postgresql-and-a-memory-store-in-the-process.md)). The lab root (`--root-key lab`) is accepted only with this store ([0065](decisions/0065-the-lab-root-on-a-developers-local-run.md)).
- The connection string of PostgreSQL comes from a file or the environment, never a flag value, and no log line or error holds a part of it. One schema for each installation (`--postgres-schema`).
- The Helm chart takes the store and key driver settings and a cloud identity. It does not run a store.

### Keys and sealing

The key port holds the keys of the `private_key_jwt` assertions, of the signed identity header and the wrapping key of the `seal` block. The key file is the simple start and works with Keycloak. AWS KMS keeps the key from ever leaving it. The JWKS of the service is published at `/_session/jwks`.

atoom's `token` block makes both JWS ([0022](decisions/0022-atoom-token-block.md)). It runs in session's process over the seal block session already runs, and the seal block signs through the key port: one key client, `key/route`, sends each purpose's calls to the driver that holds it. session gives the block its claims as JSON and keeps its rules: the claims, the lifetimes, the identity header's 30-second reuse. The header is `{"alg":"ES256","kid":"<key_id>","typ":"<type>"}`, of the type `JWT` for the client assertion and `session-identity+jwt` for the identity header. `/_session/jwks` is the block's key set of the two purposes, every published key of each ring, the client assertion's first, served with `Cache-Control: max-age=300`. The block reads each public key at its start and for each key set, and checks each signature under it before it answers.

Each signing purpose is a **wrapped ring** of the token block ([0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md), which supersedes the two slots of [0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md)): the purpose has class `working` (ES256, the kid the thumbprint), and the ring holds one signing pair for each day, a generation, made ahead of time (`MintAhead` 23 hours) by `session mint` and kept in the ring's item as a blob wrapped under the installation's root key, under an encryption context of five fields (`domain` `token`, `installation` as the operator's `--root-installation` gives it, `scope` the site, `purpose`, `generation`). `session serve` signs through the seal block's `SignWrapped`, which opens the pair in memory with one `Decrypt`; a second seal block, whose client only the token server holds, admits `sign_wrapped`, `revoke_wrapped`, `check_wrapped` and `mac` of the purpose `ring-entry` and nothing else, and the data seal block refuses the wrapped pairs to every caller. Its own data key's wraps are kept under `<site>/seal-wrapped/`. Which entries of a ring are accepted is `--entries` ([0068](decisions/0068-atoom-0.38.0-and-the-stages-of-the-move.md)). A key moves one way through the states `pre_published` (published, does not sign), `active`, `retiring` (published, does not sign) and `dropped`, or is `revoked` at once by an operator (`session ring revoke`); a revoked pair is replaced by the next `session mint`. A generation needs no rotation by hand: the next one signs from its start and the old one leaves `/_session/jwks` after `Retain`. The figures are constants in the code (the client assertion: `TokenLifetime` 2 minutes, `CacheMaxAge` 6, `Lead` 10, `Retain` 10; the identity header: 2, 11, 15, 10), held by a test to the JWKS's `max-age`, the tokens' lifetimes and 60 seconds of skew. The node is the installation, `session/<site>`, shared by the replicas, and each ring is an item of session's store under `token-ring-wrapped/`, read linearizably at every signature: a ring that cannot be read fails the signature closed. `session serve` runs `Reconcile` every 60 seconds (up to 10 seconds of jitter); the Lambda authorizer runs none. `/_session/jwks` is served from an in-process copy at most 10 seconds old. Each change of a ring is one audit record of the action `session.signing-key` (a pair made by `session mint` is not audited: the minter holds no pseudonym key). One exception: a site whose issuer holds the client assertion's key inline (sluis v1) is named by `--anchor-client-assertion` and keeps one key of the key port, `client-assertion-a`, that never rotates. `serve`, `mint` and `authorizer` harden the process before they read anything. The procedure for operators is [key-rotation.md](key-rotation.md).

Which driver holds each remaining key is a start-up setting ([0019](decisions/0019-signing-keys-on-aws-kms.md), [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)): `--key wrapping=awskms` or `--key SITE/client-assertion-a=awskms:<key ID, ARN or alias>` (the anchor key of a site named by `--anchor-client-assertion`), repeatable, and a key not named stays on the key file; the root is `--root-key awskms|awskms:KEY|socket` with `--root-installation`. The slots `client-assertion-b`, `identity-header-a` and `-b` and `--key SLOT=none` are retired and refused, with a message that says so. `--signing-slot` is not a flag any more, and is refused as an unknown flag. On KMS, a key is found by the alias `alias/<prefix>/<site>/<slot>` (the prefix `session` by default, `--kms-alias-prefix`; section 10), `alias/<prefix>/<installation>/root` for the root, or by the key the deployment names. The deployment makes the root (symmetric, with the key policy that gives `mint` `GenerateDataKeyPairWithoutPlaintext` and `serve` `Decrypt`, each under the five-field context) and the wrapping key; session never makes one. A missing, disabled or wrong key fails the start; for a key store that is temporarily not available, `serve` waits up to 2 minutes ([0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)). The kid of a wrapped pair is its thumbprint, and a signature is made in memory: no KMS call for each token.

atoom's `seal` block holds the data keys, one for each purpose of the installation `session/<installation>`, under a seal scope for each site (section 10), never for each person ([0021](decisions/0021-atoom-policy-loader-and-seal-block.md)). It seals the session record, the sign-in record and the cached tokens (AES-256-GCM, bound to the store key as the address) and makes the keyed hashes of the store keys (HMAC-SHA384). Each data key is wrapped for the key purpose `wrapping-<installation>` (ECDH-P384, on the key file or on KMS as an `ECC_NIST_P384` `KEY_AGREEMENT` key, with `kms:DeriveSharedSecret`), and the wraps live in session's store under `seal/`, in the form `--wraps` says ([0068](decisions/0068-atoom-0.38.0-and-the-stages-of-the-move.md)). An instance opens a data key once and keeps it 15 minutes, so the key port, and KMS, is asked once a key, not for each request. Every replica of an installation uses the same wrapping key. `session` decides which fields it seals. Fields that index entries or conditions use stay readable. `session` declares its purposes to the block and hands it its rules: the core may seal, open and hash under them, the token block may sign and read the public key under the anchor key of an anchor site, and the token server, through the second seal block (installation `--root-installation`), may `sign_wrapped`, `revoke_wrapped` and `check_wrapped` for the two signing purposes of its own site and `mac` of `ring-entry` in its rings' own scopes, and nothing else.

An operator makes new data keys for the sealing purposes with `session data-keys rotate`, a process of its own with the rules to rotate them and nothing else ([0077](decisions/0077-an-operator-rotates-the-data-keys.md), [key-rotation.md](key-rotation.md#rotating-the-data-keys)). The keys of the keyed hashes stay, because the hashes are the names under which the store finds a session.

#### Data keys under the root

[0073](decisions/0073-data-keys-under-the-root-and-a-key-service.md) gives an installation two modes, to have one key fewer to make, pay for and grant. The rest of this section describes the first one, the default. The second needs atoom 0.41.0 or later.

| Mode | Data keys | Keys of the installation |
| --- | --- | --- |
| `wrapped`, the default | Wrapped for `wrapping-<installation>`, as above | The root and the wrapping key |
| `under-root` | One blob each under the data root `data-root-<installation>`, as `rootkey/` items under `<site>/seal/` and `<site>/seal-wrapped/`. Both seal blocks use the installation of `--root-installation`; the context's domain is `seal` | The root. The data root is chosen with it (`--root-key`): one key on AWS KMS, a second key or scope of the same driver where a key has a name of its own |

The flag is `--data-keys`. An anchored site keeps its signing key in both modes. A change of mode moves no data: the store is emptied first.

**The marker.** An `under-root` `serve` or `authorizer` writes the item `<site>/data-keys`, which names the mode and the installation of `--root-installation`; `mint` and `ring` only read it. A `wrapped` process does not serve a site that has it. An `under-root` process does not start when it names another installation, and `serve` and `authorizer` do not start over a store that holds wraps. The record names what this guard does not catch.

**Calls and rights under the root.** The root of the pairs is `root-<installation>`, the data root `data-root-<installation>`.

| Process | Declares: root of the pairs, data root | AWS KMS, on the root | At a key service |
| --- | --- | --- | --- |
| `serve`, `authorizer`, `ring` | `decrypt`; `data_key` and `decrypt` | `DescribeKey`; `Decrypt` (domains `token`, `seal`); `GenerateDataKey` (domain `seal`) | pairs: `open`. Data keys: `seal`, `open` |
| `data-keys rotate` | the same: it runs with the role of `serve` | `Decrypt` and `GenerateDataKey` (domain `seal`) | data keys: `seal`, `open` |
| `mint` | `encrypt`; none | `DescribeKey`; `GenerateDataKeyPairWithoutPlaintext` (domain `token`) | pairs: `seal` |
| `site erase` | none; `data_key` and `decrypt` | no call to the root | data keys: what the key driver checks at its start, `seal`, `open` |

No process needs `kms:Encrypt`. Each new generation of a data key is two calls to the root (`GenerateDataKey`, then `Decrypt`), and each instance then opens it with one `Decrypt` in 15 minutes.

**A key service** serves the root, pairs and data keys alike, through atoom's `atoom-key-service` beside session on `--key-socket`. The pairs and the data keys each have their own scope there, so the server can have no `seal` on the pairs'. This shape is labelled "not production ready" until an installation has proven it.

### Policy

For a request on a route, the check decides: is a session needed, which API audience's token does the route need, and may this person reach it. The route table of the site file holds the structure (session needed, audience). Cedar decides who may reach a route. The decision runs in-process on every request. Its entities come from the session item the check already read and from the route. There is no extra read and no call to sluis. Without a bundle in the site file, the answer comes from the route table alone.

The policy is a plain document of the `source` port: a JSON object of a Cedar schema and the policies by id, named by the site file's `policy.document`. Nothing is signed: trust comes from who may write the source and from the identity of the process that reads it ([0051](decisions/0051-no-configuration-is-signed.md), which supersedes the signed bundle of [0007](decisions/0007-policy.md) and [0021](decisions/0021-atoom-policy-loader-and-seal-block.md)). session's loader reads the document, and atoom's `policy` library parses and compiles it (strict schema validation) and decides. The loading rules (strict schema validation, atomic swap, last good set kept, cold start refused without a valid set, refresh on the source's watch, no I/O in a decision) stand; there is no signature to verify and no `seq`. Each decision carries the digest of its set, the SHA-384 of the document's bytes in hex. A request that does not fit the bundle's schema is a denial, audited as a misfit. The entities and their schema are in [policy.md](policy.md).

### Audit

`session` emits security-audit events for sign-ins, logouts, refresh failures, token exchanges and denials. A check never waits on them. A sign-in completes only after its event is accepted by the transport; while the transport is down, a sign-in fails closed with 503 ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)). When the transport is down, checks keep being answered, and dropped events are counted and raise an alert. Allowed requests are counted as metrics. Usage and billing records are never emitted ([0008](decisions/0008-audit.md)).

**The connection of `--audit-nats` ends regularly**: a NATS server closes it when the token that opened it expires. session waits at most 0.2 seconds before the first attempt to connect again (longer when the connection had lasted under 10 seconds), and then at growing and random distances of at most 4 seconds. The time away is that wait and the time to connect. session reads the credentials' file at each attempt, and never gives up, also when the server refuses the credentials. A record that was on its way when the connection ended is sent again with the same message id: a stream keeps one of the two when the second comes within its duplicate window, and after that the writer drops the second by its id. So a reconnect that fits in the second of a best-effort record loses nothing.

When the connection is away for longer, a best-effort record is counted as lost after its second, and a sign-in is refused with 503 after its 10 seconds. **Both records may still arrive**, because session keeps in memory what it has published until the connection is back or the process ends. So the count of lost records is an upper limit, and the log can hold a successful sign-in that the person was refused. That memory is at most 8 MB; beyond it a record fails at once and is gone. Before the first connection of a process nothing is published: a record waits for the connection, a best-effort one for its second, and so does the answer to its check. What is on the way to a server that died without closing the connection is noticed only by the pings of the connection, after minutes.

The emitter of `truvity/audit` runs in session's process behind `core.Auditor` ([0023](decisions/0023-audit-emitter.md)). Each event is an OCSF 1.9.0 record of session's action table (`session.sign-in`, `session.logout`, `session.back-channel-logout`, `session.denied`, `session.token-exchange`, `session.refresh`, and the actions `session.bearer`, `session.signing-key` and `session.site-erase` below; a failure is the action's outcome, and each name is the product's name and a word, joined by a dot, as audit's catalogue names an action), checked against the schema of its action before it leaves. The person is a pseudonym, `p1.<YYYYMM>.<value>`, a keyed hash that the seal block makes under the key of the month (the purpose `pseudonym`, label `session-pseudonym-v1`); the site, the issuer, the route and the audience are in the product object `unmapped.session`, and a policy denial carries the bundle's name and digest. A sign-in waits until the transport says its record is durable, 10 seconds at most; every other event is best effort, bounded by a second, and a lost one is counted and reported by the next record. A caller that goes away ends neither. `--audit-socket` names the emit socket of a transport driver (atoom's `transport-spool`, whose consumer is the writer); `--audit-nats URL` mounts atoom's Go `transport/nats` in the process, publishing to the stream and subject the deployment made (`--audit-nats-stream`, `--audit-nats-subject`) over a connection whose credentials the host gives (`--audit-nats-creds` or `--audit-nats-token-file`, and `--audit-nats-tls-ca`); `--audit-sqs QUEUE_URL` mounts atoom's Go `transport/sqs` in the process on a FIFO queue, the switch of a Lambda function; `--audit-stdout`, for local development, mounts a driver in the process that writes each record as one JSON line to stdout. session refuses to start with none of them and with more than one, whatever `--audit-scope` says ([0024](decisions/0024-audit-transport-is-an-explicit-switch.md), [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md)). atoom knows no deployment: the connection, the stream and the queue are the host's. `--audit-scope` is a label, the scope of the log (`local` when unset); nothing in session decides by its value, and no key driver is told it ([0027](decisions/0027-atoom-0.7.0-and-the-audit-scope-flag.md)).

The writer of an environment takes a record only when it has the catalogue of session's project: a plain document, one item `default`, with the release it covers, the schema policy's version, the names of its actions and their schemas (`defs.schema.json` and one `<action>.schema.json` for each action; no action table, and no meters, since session has none) ([0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md)). Without it, the writer quarantines every record of the project. `session catalogue [--release V]` makes its payload from the table in code. The release defaults to the binary's version, and the command refuses one that is not a semantic version and schemas that fail audit's schema policy. The catalogue for `0.0.0` is committed as `deploy/audit/audit-catalogue.json`, and it covers every build before the first tag (`0.0.0-dev`, `0.0.0-master.<commit>`). `just catalogue` writes it, and CI fails while it is not what the table makes. Publishing it is the deployment's work, and nothing signs it ([0051](decisions/0051-no-configuration-is-signed.md)): the deployment puts the payload as it is in the writer's source as the document `audit-catalogue` (the file driver names it `audit-catalogue.jws`, whatever it holds), by the same delivery path as any configuration, before the release's image emits. For a tag `X.Y.Z` the payload is `session catalogue --release X.Y.Z` from that image.

### Telemetry

Metrics are on `/metrics`, and the log is on stderr. With the address of a collector, `serve` and `mint` also send the metrics and a filtered copy of the log over OTLP; traces need a switch of their own, and nothing leaves the process without an address ([0071](decisions/0071-opentelemetry.md)). The core counts in atomics and names a span through a function of two words, so it links no telemetry library, and no value of a request gets into a label or a span. No metric tells the time of a single signature. A collector that is away changes nothing for a check. The settings, the metrics and what is never sent: [telemetry.md](telemetry.md).

## 10. Site configuration

One file per site. The schema is part of the repository, and `session check` validates it (the generator turns it into proxy config). The example shows the shape `internal/site` reads; [examples/site.yaml](../examples/site.yaml) is the full example.

```yaml
site: tools
host: tools.example.com
issuers:
  - id: corp
    label: Example Corp
    issuer: https://issuer.example.com/realms/corp-staff
    client:
      id: session-tools
      auth: private_key_jwt
    scopes: [openid, profile, email]
  - id: partner
    label: Example Partner
    issuer: https://issuer.example.com/realms/partner-staff
    client: { id: session-tools, auth: private_key_jwt }
    scopes: [openid, profile, email]
  - id: robots                 # verify-only: no sign-in, no client, only its access tokens on routes that take a bearer
    login: false
    issuer: https://issuer.example.com/realms/robots
signin:
  remember_choice: 720h
session:
  idle: 30m
  max: 8h
policy:
  document: policy-bundle
routes:
  - match: { prefix: /assets/ }
    mode: public
  - match: { prefix: /api/billing/ }
    mode: exchange
    audience: https://billing.example.com
  - match: { prefix: /api/ }
    mode: identity-header
  - match: { prefix: / }
    mode: session
```

| Section | Content |
| --- | --- |
| `issuers` | One issuer or more ([0034](decisions/0034-several-issuers-per-site.md)). Each has an `id` (1 to 32 lower-case letters, digits and `-`, unique: `?issuer=<id>`), a `label` (the sign-in page's "Sign in with \<label\>"), the issuer identifier `issuer` (an `https` URL, unique; its discovery is read at start and must offer PAR, unless the client's `par` is `unavailable`), its `client` (`id`, and `auth: private_key_jwt`; the key is the key port's purpose `client-assertion`, one key for every issuer, held by a start-up key driver; `par`: `required`, the default, or `unavailable` for an issuer with no PAR endpoint such as sluis v1, which sends the authorization request on the browser's URL and is refused at start when the issuer's discovery offers PAR, [0033](decisions/0033-sluis-v1-as-an-issuer.md)) and its `scopes` (with `openid`). Optional, from decision 0043: `resources`, up to 8 `https` URLs sent as `resource=` (RFC 8707) on the authorization request and on the redeeming of the code, and `endpoints` (`authorization`, `token`, `end_session`), which replace the endpoints of the discovery document, still read at start. With one issuer there is no sign-in page. The top-level `issuer`, `client` and `scopes` of before are refused. An issuer may say `login: false` and is then verify-only (see below) |
| `signin` | `remember_choice`: a duration, off when unset. When set on a site of several issuers, the issuer a person signed in with is kept in the cookie `__Host-<site>-issuer` for that long, and a login that names no issuer goes to it without the page. `post_logout_redirect` (decision 0043): where the issuer sends the browser after its end-session, a path of the site, an `https` URL, or `none` for no `post_logout_redirect_uri`; unset is the site's root |
| `session` | The idle and the maximum lifetime. `refresh_every_route: true` refreshes the sign-in token when it ends on every route with a session, not only on an exchange route, so a person the issuer no longer accepts loses access then; off by default ([0061](decisions/0061-a-site-may-refresh-the-sign-in-on-every-route.md)). Also `persistent_cookie` (off by default, [0062](decisions/0062-a-site-may-give-the-session-cookie-an-end-date.md)) |
| `policy` | `document`: the name of the plain Cedar bundle document of the source port, a JSON object of a schema and the policies, with no signature and no key ([0051](decisions/0051-no-configuration-is-signed.md)). `bundle` and `verify_key`, the keys of the signed bundle, are refused. Without a policy, the route table decides alone |
| `routes` | The route table |

| Route mode | Allow answer carries |
| --- | --- |
| `public` | Nothing. No session needed |
| `session` | Only that the session is valid, plus the cookie-stripped `Cookie` header |
| `exchange` | `Authorization: Bearer` with the token for the audience (`X-Session-Token` on the API Gateway HTTP API) |
| `identity-header` | A signed identity header, `X-Session-Identity`. The route's optional `audience` is its `aud` |

| Caller mode (`callers`) | Who is let in | The cookie | `Authorization` |
| --- | --- | --- | --- |
| `browser` (the default) | A person with a session | Read | Ignored and stripped |
| `bearer` | A caller with an access token of one of the site's issuers | Never read | Read, verified, stripped |
| `both` | Either | Read only when no bearer is presented | Read, verified, stripped |

A route that takes a bearer ([0040](decisions/0040-bearer-callers-beside-browsers.md)) also names `bearer.audience`, which the token's `aud` must contain exactly (a declared exchange client of the issuer, or the exact `https` resource URL; the site file is refused when it equals the `client.id` of any of the site's issuers), and instead of `bearer.audience` may name `bearer.audiences`, a list of at most 8 of which the token's `aud` must contain one (decision 0043), and may name `bearer.max_ttl`, the cap on `exp - iat`: at most `15m`, which is the default. An issuer's entry may name `bearer.typ`, the `typ` of its access tokens: `at+jwt` (RFC 9068, the default) or `JWT` (sluis v1), and `bearer.audit: accepted`, which writes an audit record for each accepted bearer of that issuer (unset, the default, writes none; any other value is refused when the file is loaded). The token's signature is checked against the issuer's key set, its `iss` must be one of the site's issuers, and an ID token (a `nonce` or an `at_hash`) is refused. A presented bearer is judged alone: a bad one is a 401 with `WWW-Authenticate: Bearer resource_metadata="<the site's /.well-known/oauth-protected-resource>"` and `error="invalid_token"`, never a redirect and never a fall back to the cookie. A route of mode `public` takes no caller mode other than `browser`, one of mode `exchange` takes a bearer only with `bearer.delegation: true`, `bearer.issuers` may narrow the route to some of the site's issuers ([0058](decisions/0058-agents-and-software-as-callers.md)), and `session authorizer` (API Gateway) refuses a site file with a `bearer` or `both` route.

**Verify-only issuers** (`login: false`, [0040](decisions/0040-bearer-callers-beside-browsers.md) as amended by [0041](decisions/0041-session-as-the-single-login-component.md)). An issuer that only vouches for bearer tokens, such as the issuer of a fleet of robots whose people sign in elsewhere. Its entry has an `id`, an `issuer` and the `bearer` settings (`bearer.typ` applies as for any issuer), and no `client`, `scopes`, `label`, `resources` or `endpoints`: the site file is refused when it has one of them with `login: false` (the site's `signin` settings are still allowed). The `issuer` is an `https` URL, unique as any issuer, and its discovery document is read at start for its `jwks_uri`, which is all that is read of it: no PAR, no ID token verifier, no client assertion. The site has no client at it, so it is not on the sign-in page, `?issuer=<id>` and a remembered choice never name it, it never signs a session in, and a session record that names it (the issuer was a login issuer before the file changed) is no session. A token's `iss` may name it on a route that takes a bearer, its id is the `idp` of the identity header, and the protected resource metadata lists it in `authorization_servers` with the others. A site file with **no issuer that can log people in** is refused at start when a route that is not `public` has `callers` `browser` (also by default) or `both`, because nobody could sign in; such a site has routes for `bearer` callers and public routes only, its sign-in paths answer 404, and it makes no client assertion: the token block has no ring for `client-assertion`, `/_session/jwks` holds the identity header's keys alone, `session ring show` lists no such ring. The one key slot of a site is the anchor key, `client-assertion-a`, of a site named by `--anchor-client-assertion`; naming a verify-only site there is refused. `session purposes --site-file` declares the same to a key driver. The client assertion's key is one for the site, never one for each issuer, so a verify-only issuer beside a login issuer changes no key.

The host adapters carry that challenge: the Envoy gRPC adapter puts the decision's `Headers` on the denied response; the Envoy HTTP adapter sets them on the check's answer, and the proxy's `allowed_client_headers` names `www-authenticate`; the nginx adapter carries the value in the marker `X-Session-WWW-Authenticate` of the check's 401, and `@session_answer` sets `WWW-Authenticate` from it. The proxy sends `authorization` to the check (Envoy's `allowed_headers`, Envoy Gateway's `headersToExtAuth`; nginx sends every header). session serves the protected resource metadata of RFC 9728 at `/.well-known/oauth-protected-resource` on its sign-in listener, only for a site with a route that takes a bearer: the site's origin as `resource`, the identifiers of the site's issuers as `authorization_servers`, and `["header"]` as `bearer_methods_supported`. A bearer audience that is an `https` URL of the site's host with a path has one more document, at that path after the well-known one, with the audience as `resource` ([0058](decisions/0058-agents-and-software-as-callers.md)); a route may name `bearer.scopes`, advertised as `scopes_supported` and as the challenge's `scope` and never checked, and `bearer.clients`, at most 64 exact client ids. The proxy routes the well-known path and every path under it to session without a check, as it routes `/_session/`. session emits no `Access-Control-*` header, on that document or anywhere; a site that wants browser pages to read it sets CORS at the proxy for named origins.

A route that redirects an unauthenticated navigation (the default) or every unauthenticated request (`unauthenticated: redirect`) may name `deny_redirect.headers`, up to 16 header matchers (`name` and one of `exact`, `prefix`, `suffix`, `regex`; RE2, the whole value) of which any that matches makes the answer the 401 with the login address instead (decision 0043; Envoy Gateway's `oidc.denyRedirect`). The proxy must send the headers they read to the check. [Migrating from Envoy Gateway's OIDC filter](migrating-from-envoy-gateway-oidc.md) says how `session from-securitypolicy` writes these from an Envoy Gateway policy.

A route may name `csrf`, its CSRF rule on the cookie path ([0049](decisions/0049-csrf-by-origin-alone-on-a-route-whose-upstream-has-its-own-forms.md)): `header` (the default, also when the key is left out) is S5 as it is, and `same-origin` keeps the `Origin` and `Sec-Fetch-Site` checks of S5 and drops the `X-Requested-With` header, so that a plain HTML form of the site's own pages can post to an upstream that serves its own forms and protects them itself (a hidden token, a cookie, a state parameter). On such a route a state-changing request passes when `Sec-Fetch-Site`, if present, is `same-origin`, and `Origin`, if present, is exactly `https://<host>` (a sibling host, `null` and a plain `http` origin are refused); with no `Origin`, `Sec-Fetch-Site: same-origin` is needed; a request with neither header is refused. The refusal is the same 403 `csrf`. Nothing else changes: safe methods, navigations, the bearer path and `/_session/logout` (which keeps the header rule) are as before. What the route gives up is the header's defence against a form injected into an upstream page of the site itself, so a site sets it only on a route whose upstream has CSRF measures of its own. It is accepted on routes of mode `session`, `exchange` and `identity-header`, and refused at load on a `public` route and on one whose `callers` is `bearer`; any value but `header` and `same-origin` is refused.

Routes are matched in order. The first match wins; a path that matches no route is a 404 `no_route`. A route of mode `exchange` must name its `audience`; the modes `public` and `session` take none. `error_page` names a document of the source port: the HTML page a navigation gets when an exchange is refused ([0016](decisions/0016-exchange-client-and-identity-header.md)). The site file is read through the `source` port as the document `site` (the file `site.jws`), the policy bundle as `policy-bundle` (`policy-bundle.jws`). The check matches on the normalised path, and the host proxy must route on the same normalised path (see the threat model). On Lambda the site file and the policy bundle are the configuration layer ([0012](decisions/0012-lambda.md)). Which store and key drivers run, and where the security-audit records go (`--audit-socket`, `--audit-nats`, `--audit-sqs` or `--audit-stdout`, [0024](decisions/0024-audit-transport-is-an-explicit-switch.md)), is a start-up setting, not part of the site file.

`email_header` ([0057](decisions/0057-an-unsigned-email-header.md)) names a plain request header, such as `x-auth-request-email`, that carries the signed-in person's email to an app that cannot verify the identity header. It is off by default. **The header is not signed, so the app must be reachable only through the proxy.** A person with no email gets no header. A caller's own header is removed on every allow answer of every site, public routes included. The proxy has to pass it: in Envoy's HTTP mode the name is in `allowed_upstream_headers`, or a caller's own value reaches the app; nginx sets it in every protected location.

### Several sites in one installation

One installation, one `session serve`, may serve several sites as tenants (decision record [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md), adopted by 0041; the operators' procedures are in [sites.md](sites.md)). `--site NAME` names a site, repeatable: its site file is the document `site-NAME` (the file `site-NAME.jws` under `--config-dir`, or the AppConfig profile `site-NAME` with `--source-appconfig APP/ENV`), and `--installation NAME` names the installation (required with two or more sites; with one it is the site's name). Without `--site` the installation is the one site of the document `site`, answering whatever host arrives, exactly as before.

- **Host routing.** The host the proxy routed on (`:authority` in Envoy's gRPC mode, `Host` in its HTTP mode, `$http_host` in nginx) is lower-cased and a port 443 is dropped, then compared exactly with each site file's `host`: no wildcard, no suffix, no other port. A host no site has is a 404 on every path: `{"error":"no_site"}` from the check, a plain 404 from the sign-in paths. A site that is named and not served answers 503 `site_unavailable` on its host, never an allow.
- **Each site alone.** A site file that does not parse or is a signed document, a policy document that cannot be had or is not valid, a key that cannot be bound or a ring that cannot start leave that site unserved and the others serving. Two sites naming one host, or one name, are both unserved. The start fails only when no site can be served. `session check --site FILE`, repeated, validates the files of an installation together, so that the duplicates are found before a start.
- **Keys.** The key port's purposes are `<purpose>-<site>-<slot>` (`client-assertion-docs-a`); a dot is refused by the port and by KMS, so the site joins with a dash. The wrapping key's purpose is `wrapping-<installation>`. On KMS the alias is `alias/<prefix>/<site>/<slot>`, the wrapping key's `alias/<prefix>/<installation>/wrapping` and the root's `alias/<prefix>/<installation>/root`; `--kms-alias-prefix` defaults to `session`. Of the slots only `client-assertion-a` of an anchor site remains (record 0052). `--key [SITE/]SLOT=DRIVER[:KEY]` takes a site, and one without `SITE/` is for that slot of every site; a `:KEY` needs `SITE/` when there are several sites, because a key is one site's.
- **Sealing and the store.** The seal block is one for each site, with the seal scope `<site>` over the installation `session/<installation>`, its wraps under `<site>/seal/`; the token block's node is `session/<site>` and its rings are under `<site>/token-ring-wrapped/`. Every key session writes starts with `<site>/` (`<site>/s/<mac>` for a session), so a site's records, sign-in transactions, pointers, cached tokens and rings cannot be read, found or ended by another site; the table and the store driver are shared and need no new right.
- **Per site.** A site has its own issuers and client ids, its own policy document, its own routes and lifetimes, its own `/_session/jwks` (its keys only), its own cookie name, and its own protected resource metadata at its own host (404 on a site with no bearer route). Each site has its own audit pipeline and its metrics carry `site="..."`.
- **The site file is plain YAML.** Nothing session loads is signed ([0051](decisions/0051-no-configuration-is-signed.md)); the trust in a site file comes from who may write its source and from the identity of the process that reads it. A site file that is a signed document leaves that site unserved with the message `site files are plain YAML; signed site files were removed`, and the others serving. `--site-publisher`, the opt-in signed site file of 0039, is removed ([docs/sites.md](sites.md#the-site-file-is-plain-yaml)).
- **Offboarding.** `session site erase --erase-site NAME` deletes the wraps of the site's seal scope and then every item under `<site>/`; it is a dry run until `--confirm NAME`, it refuses while the installation still serves the site, and it audits the action `session.site-erase` ([docs/sites.md](sites.md#offboarding-a-site)).
- **Limits.** `--site-max-inflight N` caps the checks in flight of each site; one over it gets 503 `site_busy` for its own requests only. `session ring show` prints the rings of every site, or of the `--ring-site` one; `session ring revoke` needs it when the installation has several. `session data-keys rotate` takes every site, or the `--rotate-site` one.
- **Proxies.** Envoy needs nothing new (one virtual host, `domains: ["*"]`, and the check carries the host). nginx uses `$http_host`, which keeps the port, in the locations that reach session, and sets it on the error-page location too. The conformance suite's `TestSites` runs one installation with two hosts through all three hosts: the 404 of a host no site has, each site's sign-in at its own issuer, its own key set, the metadata of the one site with a bearer route, and that route's bearer.

The migration of an installation of one site is in the changelog: the store layout and the seal scope change, so live sessions end once.

## 11. Repository contents

What belongs in the repository is decided in [0003](decisions/0003-repository-contents.md).

| In the repository | Path |
| --- | --- |
| The check service, image and Helm chart: 2 replicas, Service, NetworkPolicy, store and key driver settings, cloud identity | `cmd/session`, `charts/session` |
| The session core, the block | `core/` |
| Lambda packaging: the Web Adapter layer pin, the configuration layer, the function definitions | `lambda/` |
| Example host configs: Envoy, Envoy Gateway and nginx; an example site file; a complete stack on one machine | `examples/` |
| The site file schema, the `session check` validator, and the generator from an Envoy Gateway `oidc` and `jwt` policy to a site file, an external-authorisation policy and the routes (`session from-securitypolicy`, [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) | `internal/site`, `cmd/session`, `internal/egcompat` |
| Conformance suite: headless browser, run in CI through Envoy and nginx against a test Keycloak | `conformance/` |
| The route policy, and the policy document of the examples | `internal/policy`, `examples/policy-bundle.json` |
| The units and the configuration for one machine | `deploy/one-machine/` |
| The audit catalogue: the payload of session's `AuditCatalogue` for the release 0.0.0, made by `session catalogue` ([0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md)) | `deploy/audit/audit-catalogue.json` |
| The guides, this document and the decision records | `docs/` |

The atoom pin is the release in `go.mod`, one version for every atoom module. An upgrade is a deliberate bump. While atoom's contracts are `v1alpha1`, a breaking change raises atoom's minor version, and `session` follows it on purpose.

Not in the repository:

- the per-API door for API callers that need the sluis door (the resource-proxy sidecar). A route of caller mode `bearer` is `session`'s own ([0040](decisions/0040-bearer-callers-beside-browsers.md));
- Keycloak realm configuration;
- Envoy routing and cluster configuration, which belong to the repositories of whoever deploys a site.

## 12. Issuers and the sluis v1 check

| Issuer | Role |
| --- | --- |
| Keycloak | Has PAR and `private_key_jwt`. The conformance suite runs against it |
| sluis v1 | Works for the sign-in, and is tested in CI (`just test-sluis-v1`). It has no PAR, so the site file says `par: unavailable`, and it holds the client's public key inline. No route of mode `exchange` ([0033](decisions/0033-sluis-v1-as-an-issuer.md)) |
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
| A site reading another site's records | Every key a site writes starts with its `<site>/` and its seal scope is its own; the host is matched exactly, and a host no site has is a 404 (section 10, [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md)) |
| A migration from Envoy Gateway's OIDC filter carrying its token cookies over | Refused (level 2): the generator never reads or writes them, never offers `forwardAccessToken`, and lists in its output what it could not carry over ([0041](decisions/0041-session-as-the-single-login-component.md), [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) |
| A forged or replayed identity header | The host strips the browser's (S8). The header is signed by a key of its own, has its own `typ`, and lives a minute; an app checks `typ`, `iss`, `aud` and `exp` against `/_session/jwks` |
| A cached token outliving a logout | Cached tokens live under the session's key and are deleted with it; a check reads the session before the cache |
| Cross-site embedding | `SameSite=Lax` and no `Domain`. Sites are separate hosts |

## 14. Testing

The conformance suite (`conformance/`, `just test-conformance`, [0020](decisions/0020-conformance-suite.md)) drives a real headless browser (Chromium's headless shell, through chromedp) through the real flows, with each host in turn: Envoy over gRPC, Envoy over HTTP and nginx, each running its example configuration as it is, against a test Keycloak. The steps are the same on every host: a public route and the JSON 401 without a session; the sign-in redirect, Keycloak's form and the callback, with the S1 cookie read from the browser; a protected route with header stripping (S8); the sign-in prefix without a check; CSRF with and without the header (S5); the exchange and identity-header routes, verified against the realm and `/_session/jwks`; a refused exchange; a rotation of both signing keys between two sign-ins, with the client declared at Keycloak by the site's JWKS URL and the header signed before the rotation still verifying after it ([0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md)); a store outage (503); the dot-segment, encoded-dot, encoded-slash and merged-slash paths; the logout and Keycloak's end-session (S6); back-channel logout; and a refresh refused after a logout the issuer did not send. A second stand has two issuers, two realms of the test Keycloak, and runs through Envoy over gRPC: the sign-in page, `?issuer=`, a sign-in through each, a mix-up refused, a policy by issuer, the exchange at the session's issuer, and logout and back-channel logout through the right issuer ([0034](decisions/0034-several-issuers-per-site.md)). Further stands run one installation of two sites through all three hosts (`TestSites`, [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md)), a bearer caller through Envoy and nginx, and a verify-only issuer (`TestBearer`, `TestBearerVerifyOnlyIssuer`, [0040](decisions/0040-bearer-callers-beside-browsers.md)); `just test-socket-drivers` runs the suite again with the store and the keys as processes of their own ([0044](decisions/0044-store-and-keys-over-a-socket.md)). Where the hosts differ by design (a 503 without its body in Envoy's HTTP mode, nginx's 400 on a bad path and its single `Set-Cookie`), the suite asserts each host's answer. The browser is on TLS, because the cookie is `Secure` and the CSRF rule wants an `https` origin; the bad paths are sent outside the browser, which would normalise them.

A second run, `just test-oidf` (`conformance/oidf`, [0056](decisions/0056-the-openid-foundation-relying-party-tests.md)), takes the relying-party test plans of the OpenID Foundation conformance suite, whose server plays the issuer with good and hostile answers: the ID token's checks, the refresh, both logouts and, over PAR, the authorization response's `iss` and `state`. It is not a certification, and the record says which modules do not run.

Not in the suite: the API Gateway authorizer (`just test-lambda` runs it in AWS's emulator), sluis (`just test-sluis-v1` runs the sign-in against v1), back-channel logout across two replicas, session expiry in the browser, and policy decisions, which session's own tests check through atoom's loader (atoom's decision test set holds `cedar-go` to `cedar-policy`). The suite also covers two findings of an earlier reference stand ([0013](decisions/0013-reference-stand.md)): a redirect only on a navigation, and `id_token_hint` at logout.

## 15. Decisions

The main records by topic. [Decision records](decisions/README.md) lists every one.

| Topic | Record |
| --- | --- |
| Purpose, scope, name | [0001](decisions/0001-purpose-scope-and-name.md) |
| Our own Go service, external authorisation | [0002](decisions/0002-own-go-service-and-external-authorisation.md) |
| Repository contents | [0003](decisions/0003-repository-contents.md) |
| The browser session contract, defaults, paths, lifetimes | [0004](decisions/0004-browser-session-contract.md) |
| Per-API tokens, identity header, refresh, issuers, the sluis v1 check | [0005](decisions/0005-tokens-per-api-and-issuers.md) |
| atoom ports, drivers, stores, sealing | [0006](decisions/0006-built-on-atoom.md) |
| Policy: Cedar as a library, the shared bundle | [0007](decisions/0007-policy.md) |
| Audit: security class only, never usage | [0008](decisions/0008-audit.md) |
| The session core as a block | [0009](decisions/0009-session-core-block.md) |
| Logout: the tombstones (the pointer items superseded by 0031) | [0010](decisions/0010-logout-pointer-items.md) |
| Host adapter rules, API Gateway handlers and caching | [0011](decisions/0011-host-adapter-rules.md) |
| Lambda: the Web Adapter, layers | [0012](decisions/0012-lambda.md) |
| The authorizer is a native Go handler | [0014](decisions/0014-authorizer-native-go-handler.md) |
| What was taken from an earlier reference stand | [0013](decisions/0013-reference-stand.md) |
| Envoy HTTP mode, the CSRF header | [0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md) |
| The exchange client and the identity header | [0016](decisions/0016-exchange-client-and-identity-header.md) |
| The nginx adapter | [0018](decisions/0018-nginx-adapter.md) |
| Signing keys on AWS KMS | [0019](decisions/0019-signing-keys-on-aws-kms.md) |
| The conformance suite | [0020](decisions/0020-conformance-suite.md) |
| atoom 0.5.0: the policy loader and the seal block | [0021](decisions/0021-atoom-policy-loader-and-seal-block.md) |
| atoom 0.6.0: the token block | [0022](decisions/0022-atoom-token-block.md) |
| The emitter of truvity/audit | [0023](decisions/0023-audit-emitter.md) |
| The audit transport is an explicit switch, not a value of `--environment` | [0024](decisions/0024-audit-transport-is-an-explicit-switch.md) |
| The scope of the first version | [0025](decisions/0025-first-version-for-the-first-sites.md) |
| The mode `exchange` targets what the issuer allows: with sluis v2, resource clients only | [0026](decisions/0026-exchange-targets-what-the-issuer-allows.md) |
| atoom 0.7.0 and `--audit-scope`: the key drivers are told no installation | [0027](decisions/0027-atoom-0.7.0-and-the-audit-scope-flag.md) |
| The image | [0028](decisions/0028-the-image.md) |
| The remote runner: the conformance scenarios against a deployed site, and the echo test backend | [0029](decisions/0029-the-remote-runner.md) |
| The Lambda handlers | [0030](decisions/0030-lambda-handlers-step-5-choices.md) |
| Logout across hosts: end-session, back-channel logout, the lookup, cookies and audit | [0031](decisions/0031-logout-across-hosts.md) |
| atoom 0.8.0: the audit transports NATS and SQS, and the AppConfig source | [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md) |
| A sign-out page: a button that makes the logout, for an app with no sign-out of its own | [0054](decisions/0054-a-sign-out-page.md) |
| The ID token of a refresh, and one that names another person | [0055](decisions/0055-the-id-token-of-a-refresh.md) |
| The OpenID Foundation's relying-party test plans | [0056](decisions/0056-the-openid-foundation-relying-party-tests.md) |
| atoom 0.9.0, audit 0.21.0, and session's AuditCatalogue | [0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md) |
| atoom 0.12.0, and sluis 1.88.3 for the sluis v1 test | [0037](decisions/0037-atoom-0.12.0.md) |
| Several sites as tenants of one installation | [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md) |
| Bearer callers beside browsers | [0040](decisions/0040-bearer-callers-beside-browsers.md) |
| session as the single login component: the shapes, the asks of atoom, the level-1 drop-in, the ledger of the records | [0041](decisions/0041-session-as-the-single-login-component.md) |
| atoom 0.15.0 | [0042](decisions/0042-atoom-0.15.0.md) |
| The level-1 drop-in for Envoy Gateway's OIDC filter: `session from-securitypolicy` and the keys of the small settings | [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md) |
| The store and the keys over a socket: the switches, and how CI tests them | [0044](decisions/0044-store-and-keys-over-a-socket.md) |
| Keys on a card: working keys made in software and sealed to every node's card | [0045](decisions/0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) |
| CSRF by origin alone on a route whose upstream has its own forms: the route setting `csrf: same-origin` | [0049](decisions/0049-csrf-by-origin-alone-on-a-route-whose-upstream-has-its-own-forms.md) |
| No configuration is signed: a plain policy document, a plain site file, a plain audit catalogue | [0051](decisions/0051-no-configuration-is-signed.md) |
| Several issuers per site: the sign-in page, a flow per issuer, the session's own issuer for everything after | [0034](decisions/0034-several-issuers-per-site.md) |
| The issuer's id as the claim `idp` of the identity header and of whoami | [0035](decisions/0035-the-idp-claim.md) |
| Signing-key rotation on the token block's ring: the first design, with two slots per purpose | [0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md) |
| Signing keys made each day and wrapped under one root key, in place of the two slots | [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md) |
| atoom 0.38.0, the flags and the stages in which an installation with data moves | [0068](decisions/0068-atoom-0.38.0-and-the-stages-of-the-move.md) |
| A start waits for a key store that is temporarily not available | [0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md) |
| OpenTelemetry in every build: what is sent, when, and what never | [0071](decisions/0071-opentelemetry.md) |
| A back-channel logout that is finished although the store is slow or the issuer no longer waits | [0072](decisions/0072-session-finishes-the-issuers-logout-itself.md) |
| Data keys under the root, and the root at a key service | [0073](decisions/0073-data-keys-under-the-root-and-a-key-service.md) |
| A person's own logout that is finished although the answer of the delete is lost or the browser goes away | [0074](decisions/0074-session-finishes-the-persons-logout-too.md) |
| New data keys by an operator, and what a server says when one is gone | [0077](decisions/0077-an-operator-rotates-the-data-keys.md) |
| A policy document that is due on a Lambda authorizer that was frozen | [0078](decisions/0078-the-authorizer-reads-a-due-policy-before-it-decides.md) |

## 16. Status and next steps

This section describes `master`. The [changelog](../CHANGELOG.md) says which release brought a part, and the [releases page](https://github.com/truvity/session/releases) has the files.

### Built

| Part | More |
| --- | --- |
| Browser sessions: the sign-in, the refresh, the sign-out page, the logout, and the issuer's back-channel logout | [0004](decisions/0004-browser-session-contract.md), [0031](decisions/0031-logout-across-hosts.md), [0053](decisions/0053-a-back-channel-logout-is-safe-to-retry.md), [0054](decisions/0054-a-sign-out-page.md), [0055](decisions/0055-the-id-token-of-a-refresh.md) |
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
