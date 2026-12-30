# Design of truvity/session

Status: built in part, nothing in production yet. The direction was agreed on 2026-12-08 in [record 0041](decisions/0041-session-as-the-single-login-component.md): `session` is the single login component, for browsers and for bearer callers. The state of each part is in section 16. `spike/` holds throwaway prototype code from the first spike ([findings](archive/spike-2026-11-18.md)).

The decisions are in [docs/decisions](decisions/README.md), one record for each subject. This document puts them together and shows how the parts work. Where it states a rule, the record has the reasons and the roads not taken.

## 1. Purpose

`session` is the single login component of an installation: the one service that signs a person in, the one that accepts a caller's access token, and the one that tells the upstream who the caller is ([0041](decisions/0041-session-as-the-single-login-component.md), the owner's decisions of 2026-12-08). It is a relying-party component, not an issuer.

- **Browsers.** After an issuer has signed a person in, `session` keeps the website's browser session on the server ([0001](decisions/0001-purpose-scope-and-name.md)). The browser holds one opaque cookie, which carries only a session id. Tokens never reach the browser.
- **Bearer callers.** A route may take an access token of the site's issuer in `Authorization: Bearer`, from robots, command-line tools and MCP clients that have no browser ([0040](decisions/0040-bearer-callers-beside-browsers.md)). Such a caller has no session: its token is judged on every request. An issuer may be verify-only (`login: false`): it vouches for bearer tokens and nobody signs in at it (section 10).
- **The proxy asks.** The proxy in front of the site asks `session` before each request: may this pass, and with which headers?
- **Built on atoom.** What atoom can own, atoom owns, and what it lacks is asked of atoom (the asks and their issue numbers are in section 16). atoom knows no product ([0006](decisions/0006-built-on-atoom.md)).
- **Every installation shape atoom plans.** The same service runs with its drivers in the process or as processes of their own over a UNIX socket ([0044](decisions/0044-store-and-keys-over-a-socket.md)); the tier-0 core nodes, where the key is on a card and the store is rqlite, are a test shape on the second (section 3).
- **Several sites per installation.** One `session serve` serves several sites, each behind its own host with its own issuers, keys and policy ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md), section 10).
- **A level-1 drop-in for Envoy Gateway's OIDC filter.** `session from-securitypolicy` turns an `oidc` (and `jwt`) policy into a site file, an external-authorisation policy and the routes: the same configuration, and the same behaviour that a person sees (sign in, come back, stay signed in, sign out), with the tokens never in cookies ([0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)). Level 2, which would carry the filter's token cookies, `cookieDomain`, the forwarded sign-in token and client secrets over, is refused.
- **Nothing designed earlier is dropped.** The ledger of 0041 says what each earlier record becomes.

The issuer is sluis. Keycloak is used to build and test first.

What it replaces: the OIDC filter of Envoy Gateway, which keeps tokens in browser cookies.

What it does not replace: any part of the sluis issuer core. `session` is a client of the issuer, not a second issuer, and it holds no API caller's session.

## 2. Goals and non-goals

| Goals | Non-goals |
| --- | --- |
| Server-side browser session for a website, and the access token of a caller that has no browser on a route that asks for it ([0040](decisions/0040-bearer-callers-beside-browsers.md)) | Being an identity provider, or holding an API caller's session |
| One check core for every proxy, one login component for every site of an installation | Authenticating a caller by anything but an issuer's access token, and the per-API door of sluis for callers it serves ([0040](decisions/0040-bearer-callers-beside-browsers.md)) |
| Per-API tokens, never one token valid everywhere | A policy language of its own. Cedar decides who may reach a route ([0007](decisions/0007-policy.md)); what a person may do inside an API is that API's decision |
| Works behind Envoy Gateway, nginx and AWS API Gateway (bearer routes on Envoy and nginx only), on every installation shape atoom plans | Reading request bodies |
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

A shape is the consumer's wiring of atoom's drivers, not an atoom feature: atoom documents drivers and packages, and a shape is what `session` wires from them ([0041](decisions/0041-session-as-the-single-login-component.md)). Where each stands on 2026-12-08:

| Shape | State | What `session` still needs | What atoom still needs |
| --- | --- | --- | --- |
| Cluster, drivers linked in the process | Built: DynamoDB (`--dynamodb-table`) or PostgreSQL (`--postgres-dsn-file`, `--postgres-dsn-env`; [0064](decisions/0064-postgresql-and-a-memory-store-in-the-process.md)), KMS or software keys, file or AppConfig source, NATS or SQS audit | A selection layer for other sources (SSM) | Driver registry (#96) |
| Cluster or host, drivers as processes of their own over a UNIX socket | Built for the store (`--store-socket`) and the keys (`--key-socket`, `--key SLOT=socket`), and proved off the nodes in CI (`just test-socket-drivers`); the audit spool is a socket as before ([0044](decisions/0044-store-and-keys-over-a-socket.md), which amends [0006](decisions/0006-built-on-atoom.md) by reference) | The source is not on a socket: `--config-dir` or `--source-appconfig` | #96 |
| Lambda, drivers in the process | Code and unit tests; not run in a real account | A real-account run; one site; no bearer routes (the authorizer refuses them) | The token ring's rules on every call, for a function with no timer (no atoom issue yet) |
| Lambda extension | Not needed: `session` is Go and links its drivers | Nothing | A real-Lambda test of atoom's zips |
| **Tier-0 core node (test shape):** small arm64 board, key on a YubiKey, rqlite store, systemd | The two switches are built and proved off the nodes, with a software key driver in place of the card; not run on a node. The image already builds for arm64. An infrastructure check of 2026-12-08 found no hard blocker: the nodes already run a test installation of the sluis installation, with a three-voter rqlite cluster and atoom's card key driver | The run on a node; the audit spool sidecar; an unattended PIN; a slot plan for the card (two slots of each signing purpose for each site, and `wrapping-<installation>`, declared by `session purposes`); [record 0045](decisions/0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) proposes one key on the card instead, and the signing keys in software | #164, for how a Go host holds the PIN for unattended signing |
| Network listener (a driver in another pod, TLS and a workload token) | Not wired in `session`; not needed unless a shared key or seal host is chosen. atoom's `socket` has had a TLS listener since 0.13.0 | A client over TLS | #96 |
| Local or developer run | Built: the memory store (`--memory-store-loses-everything`, [0064](decisions/0064-postgresql-and-a-memory-store-in-the-process.md)), a file source, stdout audit, the root on a KMS emulator on the loopback or atoom's lab root ([0065](decisions/0065-the-lab-root-on-a-developers-local-run.md)) | A software root for real use (where the root may live is open) | Test fakes (#163) |
| systemd package of `session` | None; the image only ([0028](decisions/0028-the-image.md)) | A package or unit | Nothing |

Notes on the core-node shape:

- **It is a test shape.** Production on the nodes is a separate decision of the owner, and needs real PIV provisioning of the cards, a person to unlock each card after a cold start, TLS and authentication on rqlite, memory limits on the units, an eMMC wear reading and an ingress.
- **The first step is off the nodes, in CI,** with no card, no PIN and no change to a node (built, `just test-socket-drivers`): a three-voter rqlite cluster, atoom's store-rqlite and key-software thin mains over sockets, then the conformance suite against them, with the resident memory, the p50 and p99 latency of a check and the behaviour when the rqlite leader is killed.
- **The card has one exclusive holder.** The key driver of the sluis installation holds it today; `session` is a second client of that driver, with its own slots, and does not open the card itself.
- **Lambda stays one site** per installation ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md) D8).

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
- The check fails closed. If the store is down, the answer is 503, never allow. The check bounds every store call with its own timeout (1.5 s in the first spike), and the proxy's timeout for the check is longer, so the check's 503 is the one the client sees. On nginx the example turns the check's markers, and a check that cannot be reached, into the same 503 ([0018](decisions/0018-nginx-adapter.md)).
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
| S4 | Page without session: redirect to sign-in. API call: JSON 401. The API Gateway authorizer cannot redirect, so it returns the error `Unauthorized` (401, never a deny policy) and the browser helper starts sign-in. nginx makes the redirect and the 401 from the markers of the check's 401, with the check's own body. Browser path only: a request with a bearer has no redirect (section 5.4) |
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
- **The answer.** A refusal is `401` with `WWW-Authenticate: Bearer resource_metadata="<the site's metadata URL>"` and `error="invalid_token"`; no credentials on a `bearer` route is `login_required` (no `login_url`) with the same challenge, never a redirect. Keys that cannot be had are a 503, never a 401. A denial by policy is a 403. A refused bearer is one audit record of the action `session.bearer`; an accepted one is not recorded at session, by the decision of 2026-12-08: the issuer audits the token once, where it mints it, and the request is the metric `allow/bearer`. An issuer whose mints are not in the installation's audit can be opted in, per issuer in the site file (`bearer.audit: accepted`: one record of the action `session.bearer`, status success, for each accepted bearer of that issuer, with the subject, the issuer, the route, the `client` and the `jti`, and never the token) ([0040](decisions/0040-bearer-callers-beside-browsers.md#decision-of-2026-12-08-the-accepted-bearer-is-audited-where-it-is-minted)).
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
- The access token of the sign-in is refreshed when it ends within the skew, under a lock of its own, one for each session ([0061](decisions/0061-a-site-may-refresh-the-sign-in-on-every-route.md)). A site with `session.refresh_every_route` does this on every route with a session. If the issuer refuses the refresh with `invalid_grant`, or there is no refresh token, the session ends; an outage is a 503 and the session stays. A new ID token in the answer is stored only when it says the same as the sign-in's; one that names another person ends the session, and any other failure keeps the old ID token and takes the other tokens ([0055](decisions/0055-the-id-token-of-a-refresh.md)).
- A route may ask for a signed identity header instead, with user and groups, for apps that cannot handle tokens: `X-Session-Identity`, a JWS of `typ` `session-identity+jwt` with `iss` the site's origin, `aud` the route's audience (or the origin), `idp` (the site's id of the session's issuer, on every site, [0035](decisions/0035-the-idp-claim.md)), `sub`, `name`, `email` and `groups`. An app keys a person by `idp` and `sub`: a subject is unique only within its issuer. The service signs it through the key port with a key of its own (the purpose `identity-header`) and publishes the public keys at `/_session/jwks`. It lives a minute, and a replica reuses a header for half of that.
- Forwarding a token itself is not offered, because one token would be valid on every API. Neither the session's sign-in token nor a caller's bearer is passed on, and a setting like Envoy Gateway's `forwardAccessToken` is never offered ([0041](decisions/0041-session-as-the-single-login-component.md)). An app that needs a token gets an exchange route; one that needs the person gets the identity header.
- On a route that takes a bearer ([0040](decisions/0040-bearer-callers-beside-browsers.md)) the identity header's claims come from the verified access token, not from a session: `idp` is the site's id of the issuer that signed it, and `groups` come from the token's `groups` claim. A bearer's header also has `client_id`, the token's `client_id` or else its `azp`, when the token names one ([0058](decisions/0058-agents-and-software-as-callers.md)). A bearer on a route of mode `exchange` needs `bearer.delegation: true`: the caller's token is the subject token and session's own workload token (`--actor-token-file`) the actor token of a delegated exchange, the upstream gets the exchanged token or nothing, and the cache is the process's own, never past the caller's token ([0058](decisions/0058-agents-and-software-as-callers.md)). Without the key the site file is refused at start.
- The audience of a route of mode `exchange` is one the site's issuer allows ([0026](decisions/0026-exchange-targets-what-the-issuer-allows.md)). With sluis v2 as the issuer, that is a resource client only (an AWS role, Kubernetes, a database, SSH, a vendor minter, KV), never a product API: sluis's exchange issues tokens for resource clients only, and a product API takes the group identity provider's tokens. A product API behind session gets the person through the identity header, or through an exchange at an issuer that allows it, such as Keycloak. session does not refuse such an audience at start, because the site file does not say which kind of client it is; sluis refuses the exchange, and the route answers 403.
- On the API Gateway HTTP API the token travels in `X-Session-Token`, because `Authorization` is reserved there.
- On a site of several issuers the exchange and the refresh go to the session's own issuer, with the site's client and an assertion for that issuer ([0034](decisions/0034-several-issuers-per-site.md)). A route whose audience only one issuer allows answers a session of another issuer with that issuer's refusal, a 403, and the session stays; a site that wants a clean denial instead writes a policy on `principal.issuer` for the route, which runs before the exchange. The route table names no issuer.

The records are [0005](decisions/0005-tokens-per-api-and-issuers.md), for the choices of the build [0016](decisions/0016-exchange-client-and-identity-header.md), for what each issuer allows as an audience [0026](decisions/0026-exchange-targets-what-the-issuer-allows.md), and for a site of several issuers [0034](decisions/0034-several-issuers-per-site.md).

## 8. Logout

The person's own logout is simple: a POST with CSRF headers deletes the session, revokes its refresh token at the issuer when the issuer has a revocation endpoint (best effort, a failure counted), clears session's two cookies and sends the browser to the issuer's end-session, also when there was no live session (with `id_token_hint` only when there was): as JSON `{"logout_url"}` for the browser helper's `fetch`, as a `303` otherwise ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md), [0031](decisions/0031-logout-across-hosts.md)). What each host does at a logout is in 0031. On a site of several issuers the end-session and the revocation are the session's own issuer's; without a live session it is the remembered choice's issuer, or, when the site remembers none, the browser goes back to the site ([0034](decisions/0034-several-issuers-per-site.md)).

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

Every port, and the `seal` and `token` blocks, is called through its generated ConnectRPC client, with the driver mounted on an in-memory transport or reached over a UNIX socket (below). atoom is pinned at 0.38.0, one version for every atoom module; its token block's wrapped rings are in use (below, [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)). The records of earlier pins: [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md), [0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md), [0037](decisions/0037-atoom-0.12.0.md), [0042](decisions/0042-atoom-0.15.0.md). Cedar is the one exception: a library by design ([0007](decisions/0007-policy.md)). The deadline and the correlation id travel with every call.

### Where the drivers run

A driver runs in the session process, on an in-memory transport, or as a process of its own that session reaches over a UNIX socket with the same generated client ([0044](decisions/0044-store-and-keys-over-a-socket.md)). Which one is a start-up switch of each port; the shape of an installation is the combination.

| Shape | Store | Keys | Status |
| --- | --- | --- | --- |
| Cluster or Lambda, drivers in the process | `--dynamodb-table` (`store/dynamodb`), or `--postgres-dsn-file` or `--postgres-dsn-env` (`store/postgres`) | `software` or `awskms` | Built. The Lambda functions are this shape only; PostgreSQL has not run in a Lambda function |
| Host or cluster, drivers as processes of their own | `--store-socket` (atoom's thin main of a store driver) | `--key-socket` (atoom's `key/software` or `key/yubikeypiv` thin main), per slot `--key SLOT=socket` | Built; proved off the nodes in CI (`just test-socket-drivers`) |
| Tier-0 core node: small arm64 board, a card, rqlite, systemd | `--store-socket` on atoom's rqlite thin main | `--key-socket` on the card driver | A test shape, not run on a node yet. The off-node proof stands the software key driver in for the card |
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

Which driver holds each remaining key is a start-up setting ([0019](decisions/0019-signing-keys-on-aws-kms.md), [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)): `--key wrapping=awskms` or `--key SITE/client-assertion-a=awskms:<key ID, ARN or alias>` (the anchor key of a site named by `--anchor-client-assertion`), repeatable, and a key not named stays on the key file; the root is `--root-key awskms|awskms:KEY|socket` with `--root-installation`. The slots `client-assertion-b`, `identity-header-a` and `-b`, `--key SLOT=none` and `--signing-slot` are retired and refused, with a message that says so. On KMS, a key is found by the alias `alias/<prefix>/<site>/<slot>` (the prefix `session` by default, `--kms-alias-prefix`; section 10), `alias/<prefix>/<installation>/root` for the root, or by the key the deployment names. The deployment makes the root (symmetric, with the key policy that gives `mint` `GenerateDataKeyPairWithoutPlaintext` and `serve` `Decrypt`, each under the five-field context) and the wrapping key; session never makes one. A missing, disabled or wrong key fails the start; for a key store that is temporarily not available, `serve` waits up to 2 minutes ([0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)). The kid of a wrapped pair is its thumbprint, and a signature is made in memory: no KMS call for each token.

atoom's `seal` block holds the data keys, one for each purpose of the installation `session/<installation>`, under a seal scope for each site (section 10), never for each person ([0021](decisions/0021-atoom-policy-loader-and-seal-block.md)). It seals the session record, the sign-in record and the cached tokens (AES-256-GCM, bound to the store key as the address) and makes the keyed hashes of the store keys (HMAC-SHA384). Each data key is wrapped for the key purpose `wrapping-<installation>` (ECDH-P384, on the key file or on KMS as an `ECC_NIST_P384` `KEY_AGREEMENT` key, with `kms:DeriveSharedSecret`), and the wraps live in session's store under `seal/`, in the form `--wraps` says ([0068](decisions/0068-atoom-0.38.0-and-the-stages-of-the-move.md)). An instance opens a data key once and keeps it 15 minutes, so the key port, and KMS, is asked once a key, not for each request. Every replica of an installation uses the same wrapping key. `session` decides which fields it seals. Fields that index entries or conditions use stay readable. `session` declares its purposes to the block and hands it its rules: the core may seal, open and hash under them, the token block may sign and read the public key under the anchor key of an anchor site, and the token server, through the second seal block (installation `--root-installation`), may `sign_wrapped`, `revoke_wrapped` and `check_wrapped` for the two signing purposes of its own site and `mac` of `ring-entry` in its rings' own scopes, and nothing else.

### Policy

For a request on a route, the check decides: is a session needed, which API audience's token does the route need, and may this person reach it. The route table of the site file holds the structure (session needed, audience). Cedar decides who may reach a route. The decision runs in-process on every request. Its entities come from the session item the check already read and from the route. There is no extra read and no call to sluis. Without a bundle in the site file, the answer comes from the route table alone.

The policy is a plain document of the `source` port: a JSON object of a Cedar schema and the policies by id, named by the site file's `policy.document`. Nothing is signed: trust comes from who may write the source and from the identity of the process that reads it ([0051](decisions/0051-no-configuration-is-signed.md), which supersedes the signed bundle of [0007](decisions/0007-policy.md) and [0021](decisions/0021-atoom-policy-loader-and-seal-block.md)). session's loader reads the document, and atoom's `policy` library parses and compiles it (strict schema validation) and decides. The loading rules (strict schema validation, atomic swap, last good set kept, cold start refused without a valid set, refresh on the source's watch, no I/O in a decision) stand; there is no signature to verify and no `seq`. Each decision carries the digest of its set, the SHA-384 of the document's bytes in hex. A request that does not fit the bundle's schema is a denial, audited as a misfit. The entities and their schema are in [policy.md](policy.md).

### Audit

`session` emits security-audit events for sign-ins, logouts, refresh failures, token exchanges and denials. A check never waits on them. A sign-in completes only after its event is accepted by the transport; while the transport is down, a sign-in fails closed with 503 in the first version ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)). When the transport is down, checks keep being answered, and dropped events are counted and raise an alert. Allowed requests are counted as metrics. Usage and billing records are never emitted ([0008](decisions/0008-audit.md)).

The emitter of `truvity/audit` runs in session's process behind `core.Auditor` ([0023](decisions/0023-audit-emitter.md)). Each event is an OCSF 1.9.0 record of session's action table (`session.sign-in`, `session.logout`, `session.back-channel-logout`, `session.denied`, `session.token-exchange`, `session.refresh`, and the actions `session.bearer`, `session.signing-key` and `session.site-erase` below; a failure is the action's outcome, and each name is the product's name and a word, joined by a dot, as audit's catalogue names an action), checked against the schema of its action before it leaves. The person is a pseudonym, `p1.<YYYYMM>.<value>`, a keyed hash that the seal block makes under the key of the month (the purpose `pseudonym`, label `session-pseudonym-v1`); the site, the issuer, the route and the audience are in the product object `unmapped.session`, and a policy denial carries the bundle's name and digest. A sign-in waits until the transport says its record is durable; every other event is best effort, bounded by a second, and a lost one is counted and reported by the next record. `--audit-socket` names the emit socket of a transport driver (atoom's `transport-spool`, whose consumer is the writer); `--audit-nats URL` mounts atoom's Go `transport/nats` in the process, publishing to the stream and subject the deployment made (`--audit-nats-stream`, `--audit-nats-subject`) over a connection whose credentials the host gives (`--audit-nats-creds` or `--audit-nats-token-file`, and `--audit-nats-tls-ca`); `--audit-sqs QUEUE_URL` mounts atoom's Go `transport/sqs` in the process on a FIFO queue, the switch of a Lambda function; `--audit-stdout`, for local development, mounts a driver in the process that writes each record as one JSON line to stdout. session refuses to start with none of them and with more than one, whatever `--audit-scope` says ([0024](decisions/0024-audit-transport-is-an-explicit-switch.md), [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md)). atoom knows no deployment: the connection, the stream and the queue are the host's. `--audit-scope` is a label, the scope of the log (`local` when unset); nothing in session decides by its value, and no key driver is told it ([0027](decisions/0027-atoom-0.7.0-and-the-audit-scope-flag.md)).

The writer of an environment takes a record only when it has the catalogue of session's project: a plain document, one item `default`, with the release it covers, the schema policy's version, the names of its actions and their schemas (`defs.schema.json` and one `<action>.schema.json` for each action; no action table, and no meters, since session has none) ([0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md)). Without it, the writer quarantines every record of the project. `session catalogue [--release V]` makes its payload from the table in code. The release defaults to the binary's version, and the command refuses one that is not a semantic version and schemas that fail audit's schema policy. The catalogue for `0.0.0` is committed as `deploy/audit/audit-catalogue.json`, and it covers every build before the first tag (`0.0.0-dev`, `0.0.0-master.<commit>`). `just catalogue` writes it, and CI fails while it is not what the table makes. Publishing it is the deployment's work, and nothing signs it ([0051](decisions/0051-no-configuration-is-signed.md)): the deployment puts the payload as it is in the writer's source as the document `audit-catalogue` (the file driver names it `audit-catalogue.jws`, whatever it holds), by the same delivery path as any configuration, before the release's image emits. For a tag `X.Y.Z` the payload is `session catalogue --release X.Y.Z` from that image.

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

**Verify-only issuers** (`login: false`, [0040](decisions/0040-bearer-callers-beside-browsers.md) as amended by [0041](decisions/0041-session-as-the-single-login-component.md)). An issuer that only vouches for bearer tokens, such as the issuer of a fleet of robots whose people sign in elsewhere. Its entry has an `id`, an `issuer` and the `bearer` settings (`bearer.typ` applies as for any issuer), and no `client`, `scopes`, `label`, `resources` or `endpoints`: the site file is refused when it has one of them with `login: false` (the site's `signin` settings are still allowed). The `issuer` is an `https` URL, unique as any issuer, and its discovery document is read at start for its `jwks_uri`, which is all that is read of it: no PAR, no ID token verifier, no client assertion. The site has no client at it, so it is not on the sign-in page, `?issuer=<id>` and a remembered choice never name it, it never signs a session in, and a session record that names it (the issuer was a login issuer before the file changed) is no session. A token's `iss` may name it on a route that takes a bearer, its id is the `idp` of the identity header, and the protected resource metadata lists it in `authorization_servers` with the others. A site file with **no issuer that can log people in** is refused at start when a route that is not `public` has `callers` `browser` (also by default) or `both`, because nobody could sign in; such a site has routes for `bearer` callers and public routes only, its sign-in paths answer 404, and it makes no client assertion: the token block has no ring for `client-assertion`, `/_session/jwks` holds the identity header's keys alone, `session ring show` lists no such ring, and `--signing-slot SITE/client-assertion=...` naming such a site is refused at start; a `--signing-slot client-assertion=...` without `SITE/` is for every site that has the ring, so it skips such a site, with one info line. A site declares only the key slots of the purposes it uses (`signin.KeySlotsFor`): a verify-only site declares the identity header's two and no client-assertion slot, so it needs no client-assertion key, and an installation of such sites needs no `--key client-assertion-a|b` (one that is passed and that no site uses is ignored, with one info line; `--key SITE/client-assertion-a=...` naming such a site is refused). `session purposes --site-file` declares the same to a key driver. The client assertion's key is one for the site, never one for each issuer, so a verify-only issuer beside a login issuer changes no key.

The host adapters carry that challenge: the Envoy gRPC adapter puts the decision's `Headers` on the denied response; the Envoy HTTP adapter sets them on the check's answer, and the proxy's `allowed_client_headers` names `www-authenticate`; the nginx adapter carries the value in the marker `X-Session-WWW-Authenticate` of the check's 401, and `@session_answer` sets `WWW-Authenticate` from it. The proxy sends `authorization` to the check (Envoy's `allowed_headers`, Envoy Gateway's `headersToExtAuth`; nginx sends every header). session serves the protected resource metadata of RFC 9728 at `/.well-known/oauth-protected-resource` on its sign-in listener, only for a site with a route that takes a bearer: the site's origin as `resource`, the identifiers of the site's issuers as `authorization_servers`, and `["header"]` as `bearer_methods_supported`. A bearer audience that is an `https` URL of the site's host with a path has one more document, at that path after the well-known one, with the audience as `resource` ([0058](decisions/0058-agents-and-software-as-callers.md)); a route may name `bearer.scopes`, advertised as `scopes_supported` and as the challenge's `scope` and never checked, and `bearer.clients`, at most 64 exact client ids. The proxy routes the well-known path and every path under it to session without a check, as it routes `/_session/`. session emits no `Access-Control-*` header, on that document or anywhere; a site that wants browser pages to read it sets CORS at the proxy for named origins.

A route that redirects an unauthenticated navigation (the default) or every unauthenticated request (`unauthenticated: redirect`) may name `deny_redirect.headers`, up to 16 header matchers (`name` and one of `exact`, `prefix`, `suffix`, `regex`; RE2, the whole value) of which any that matches makes the answer the 401 with the login address instead (decision 0043; Envoy Gateway's `oidc.denyRedirect`). The proxy must send the headers they read to the check. [Migrating from Envoy Gateway's OIDC filter](migrating-from-envoy-gateway-oidc.md) says how `session from-securitypolicy` writes these from an Envoy Gateway policy.

A route may name `csrf`, its CSRF rule on the cookie path ([0049](decisions/0049-csrf-by-origin-alone-on-a-route-whose-upstream-has-its-own-forms.md)): `header` (the default, also when the key is left out) is S5 as it is, and `same-origin` keeps the `Origin` and `Sec-Fetch-Site` checks of S5 and drops the `X-Requested-With` header, so that a plain HTML form of the site's own pages can post to an upstream that serves its own forms and protects them itself (a hidden token, a cookie, a state parameter). On such a route a state-changing request passes when `Sec-Fetch-Site`, if present, is `same-origin`, and `Origin`, if present, is exactly `https://<host>` (a sibling host, `null` and a plain `http` origin are refused); with no `Origin`, `Sec-Fetch-Site: same-origin` is needed; a request with neither header is refused. The refusal is the same 403 `csrf`. Nothing else changes: safe methods, navigations, the bearer path and `/_session/logout` (which keeps the header rule) are as before. What the route gives up is the header's defence against a form injected into an upstream page of the site itself, so a site sets it only on a route whose upstream has CSRF measures of its own. It is accepted on routes of mode `session`, `exchange` and `identity-header`, and refused at load on a `public` route and on one whose `callers` is `bearer`; any value but `header` and `same-origin` is refused.

Routes are matched in order. The first match wins; a path that matches no route is a 404 `no_route`. A route of mode `exchange` must name its `audience`; the modes `public` and `session` take none. `error_page` names a document of the source port: the HTML page a navigation gets when an exchange is refused ([0016](decisions/0016-exchange-client-and-identity-header.md)). The site file is read through the `source` port as the document `site` (the file `site.jws`), the policy bundle as `policy-bundle` (`policy-bundle.jws`). The check matches on the normalised path, and the host proxy must route on the same normalised path (see the threat model). On Lambda the site file and the policy bundle are the configuration layer ([0012](decisions/0012-lambda.md)). Which store and key drivers run, and where the security-audit records go (`--audit-socket` or `--audit-stdout`, [0024](decisions/0024-audit-transport-is-an-explicit-switch.md)), is a start-up setting, not part of the site file.

`email_header` ([0057](decisions/0057-an-unsigned-email-header.md)) names a plain request header, such as `x-auth-request-email`, that carries the signed-in person's email to an app that cannot verify the identity header. It is off by default. **The header is not signed, so the app must be reachable only through the proxy.** A person with no email gets no header. A caller's own header is removed on every allow answer of every site, public routes included. The proxy has to pass it: in Envoy's HTTP mode the name is in `allowed_upstream_headers`, or a caller's own value reaches the app; nginx sets it in every protected location.

### Several sites in one installation

One installation, one `session serve`, may serve several sites as tenants (decision record [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md), adopted by 0041; the operators' procedures are in [sites.md](sites.md)). `--site NAME` names a site, repeatable: its site file is the document `site-NAME` (the file `site-NAME.jws` under `--config-dir`, or the AppConfig profile `site-NAME` with `--source-appconfig APP/ENV`), and `--installation NAME` names the installation (required with two or more sites; with one it is the site's name). Without `--site` the installation is the one site of the document `site`, answering whatever host arrives, exactly as before.

- **Host routing.** The host the proxy routed on (`:authority` in Envoy's gRPC mode, `Host` in its HTTP mode, `$http_host` in nginx) is lower-cased and a port 443 is dropped, then compared exactly with each site file's `host`: no wildcard, no suffix, no other port. A host no site has is a 404 on every path: `{"error":"no_site"}` from the check, a plain 404 from the sign-in paths. A site that is named and not served answers 503 `site_unavailable` on its host, never an allow.
- **Each site alone.** A site file that does not parse or is a signed document, a policy document that cannot be had or is not valid, a key that cannot be bound or a ring that cannot start leave that site unserved and the others serving. Two sites naming one host, or one name, are both unserved. The start fails only when no site can be served. `session check --site FILE`, repeated, validates the files of an installation together, so that the duplicates are found before a start.
- **Keys.** The key port's purposes are `<purpose>-<site>-<slot>` (`client-assertion-docs-a`); a dot is refused by the port and by KMS, so the site joins with a dash. The wrapping key's purpose is `wrapping-<installation>`. On KMS the alias is `alias/<prefix>/<site>/<slot>`, the wrapping key's `alias/<prefix>/<installation>/wrapping` and the root's `alias/<prefix>/<installation>/root`; `--kms-alias-prefix` defaults to `session`. Of the slots only `client-assertion-a` of an anchor site remains (record 0052). `--key [SITE/]SLOT=DRIVER[:KEY]` takes a site, and one without `SITE/` is for that slot of every site; a `:KEY` needs `SITE/` when there are several sites, because a key is one site's.
- **Sealing and the store.** The seal block is one for each site, with the seal scope `<site>` over the installation `session/<installation>`, its wraps under `<site>/seal/`; the token block's node is `session/<site>` and its rings are under `<site>/token-ring-wrapped/`. Every key session writes starts with `<site>/` (`<site>/s/<mac>` for a session), so a site's records, sign-in transactions, pointers, cached tokens and rings cannot be read, found or ended by another site; the table and the store driver are shared and need no new right.
- **Per site.** A site has its own issuers and client ids, its own policy document, its own routes and lifetimes, its own `/_session/jwks` (its keys only), its own cookie name, and its own protected resource metadata at its own host (404 on a site with no bearer route). Each site has its own audit pipeline and its metrics carry `site="..."`.
- **The site file is plain YAML.** Nothing session loads is signed ([0051](decisions/0051-no-configuration-is-signed.md)); the trust in a site file comes from who may write its source and from the identity of the process that reads it. A site file that is a signed document leaves that site unserved with the message `site files are plain YAML; signed site files were removed`, and the others serving. `--site-publisher`, the opt-in signed site file of 0039 (T3 B), is removed ([docs/sites.md](sites.md#the-site-file-is-plain-yaml)).
- **Offboarding.** `session site erase --erase-site NAME` deletes the wraps of the site's seal scope and then every item under `<site>/`; it is a dry run until `--confirm NAME`, it refuses while the installation still serves the site, and it audits the action `session.site-erase` ([docs/sites.md](sites.md#offboarding-a-site)).
- **Limits.** `--site-max-inflight N` caps the checks in flight of each site; one over it gets 503 `site_busy` for its own requests only. `session ring show` prints the rings of every site, or of the `--ring-site` one; `session ring revoke` needs it when the installation has several.
- **Proxies.** Envoy needs nothing new (one virtual host, `domains: ["*"]`, and the check carries the host). nginx uses `$http_host`, which keeps the port, in the locations that reach session, and sets it on the error-page location too. The conformance suite's `TestSites` runs one installation with two hosts through all three hosts: the 404 of a host no site has, each site's sign-in at its own issuer, its own key set, the metadata of the one site with a bearer route, and that route's bearer.

The migration of an installation of one site is in the changelog: the store layout and the seal scope change, so live sessions end once.

## 11. Repository contents

Paths are planned ([0003](decisions/0003-repository-contents.md)).

| In the repository | Path |
| --- | --- |
| The check service, image and Helm chart: 2 replicas, Service, NetworkPolicy, store and key driver settings, cloud identity | `cmd/session`, `charts/session` |
| The session core, the block | `core/` |
| Lambda packaging: the Web Adapter layer pin, the configuration layer, the function definitions | `lambda/` |
| Example host configs: Envoy `SecurityPolicy`, nginx, API Gateway | `examples/` |
| The site file schema, the `session check` validator, and the generator from an Envoy Gateway `oidc` and `jwt` policy to a site file, an external-authorisation policy and the routes (`session from-securitypolicy`, [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) | `schema/` (planned), `cmd/session`, `internal/egcompat` |
| Browser helper in TypeScript: `apiFetch` (401 gives a re-login hint), `whoami`, `signOut` as POST with CSRF | `web/` |
| Conformance suite: headless browser, run in CI through every host against a test Keycloak (a test sluis at step 6) | `conformance/` |
| The route policy cases and the policy bundle of the examples | `policy/` |
| The audit catalogue: the payload of session's `AuditCatalogue` for the release 0.0.0, made by `session catalogue` ([0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md)) | `deploy/audit/audit-catalogue.json` |
| Docs: site file reference, "put a site behind it" guide, threat model | `docs/` |

The atoom pin is the release in `go.mod`: 0.38.0, one version for every atoom module. An upgrade is a deliberate bump. While atoom's contracts are `v1alpha1`, a breaking change raises atoom's minor version, and `session` follows it on purpose.

Not in the repository:

- the per-API door for API callers that need the sluis door (the resource-proxy sidecar). A route of caller mode `bearer` is `session`'s own ([0040](decisions/0040-bearer-callers-beside-browsers.md));
- Keycloak realm configuration;
- Envoy routing and cluster configuration, which belong to the repositories of whoever deploys a site.

## 12. Issuers and the sluis v1 check

| Issuer | Role |
| --- | --- |
| sluis v2 | The target, once its FAPI work lands (PAR, `private_key_jwt`). Its exchange serves resource-client audiences only ([0026](decisions/0026-exchange-targets-what-the-issuer-allows.md)) |
| Keycloak | Has PAR and `private_key_jwt` now. Used to build and test first |

Does the token exchange of sluis v1 accept the proxy's sign-in token? No. v1 accepts a sign-in access token only from a `public` client that declares `sign_in_exchange`, and `session` is a confidential `private_key_jwt` client. v1 also has no PAR and no `private_key_jwt`. Sites on v1 wait for v2, and a public-client workaround is rejected ([0005](decisions/0005-tokens-per-api-and-issuers.md)). What `session` needs from v2: its token exchange accepts the access token of a confidential `private_key_jwt` client's live sign-in as subject token, presented by the same client, for a resource client's audience, and refuses an ID token and a token the exchange itself issued. sluis plans it as its requirement REQ-EXCH-032; with v2, a route of mode `exchange` names a resource client only ([0026](decisions/0026-exchange-targets-what-the-issuer-allows.md)).

## 13. Threat model (summary)

The full model goes into `docs/threat-model.md` with the first code.

| Threat | Answer |
| --- | --- |
| Token theft from the browser | Tokens never leave the server. The cookie is `HttpOnly` and `__Host-` |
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

Not yet in the suite: the API Gateway authorizer (step 5, in a real account), a test sluis (step 6), back-channel logout across two replicas, session expiry in the browser, and policy decisions, which session's own tests check through atoom's loader (atoom's decision test set holds `cedar-go` to `cedar-policy`). The suite also carries the Keycloak findings of the group SSO reference stand ([0013](decisions/0013-reference-stand.md)) that are built: a redirect only on a navigation, and `id_token_hint` at logout.

## 15. Decisions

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
| The group SSO reference stand | [0013](decisions/0013-reference-stand.md) |
| Envoy HTTP mode, the CSRF header, the choices of step 2 | [0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md) |
| The exchange client and the identity header, the choices of step 3.1 | [0016](decisions/0016-exchange-client-and-identity-header.md) |
| The nginx adapter, the choices of step 3.2 | [0018](decisions/0018-nginx-adapter.md) |
| Signing keys on AWS KMS, the choices of step 3.3 | [0019](decisions/0019-signing-keys-on-aws-kms.md) |
| The conformance suite, the choices of step 3.4 | [0020](decisions/0020-conformance-suite.md) |
| atoom 0.5.0: the policy loader and the seal block | [0021](decisions/0021-atoom-policy-loader-and-seal-block.md) |
| atoom 0.6.0: the token block | [0022](decisions/0022-atoom-token-block.md) |
| The emitter of truvity/audit, the choices of step 3.7 | [0023](decisions/0023-audit-emitter.md) |
| The audit transport is an explicit switch, not a value of `--environment` | [0024](decisions/0024-audit-transport-is-an-explicit-switch.md) |
| The first version for the first sites (step 4), and what step 5 waits for | [0025](decisions/0025-first-version-for-the-first-sites.md) |
| The mode `exchange` targets what the issuer allows: with sluis v2, resource clients only | [0026](decisions/0026-exchange-targets-what-the-issuer-allows.md) |
| atoom 0.7.0 and `--audit-scope`: the key drivers are told no installation | [0027](decisions/0027-atoom-0.7.0-and-the-audit-scope-flag.md) |
| The image, and what else a deployed first site needs from this repository | [0028](decisions/0028-the-image.md) |
| The remote runner: the conformance scenarios against a deployed site, and the echo test backend | [0029](decisions/0029-the-remote-runner.md) |
| The Lambda handlers, the choices of step 5 before atoom's B9 | [0030](decisions/0030-lambda-handlers-step-5-choices.md) |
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
| The store and the keys over a socket: the switches of the core-node shape and their off-node proof | [0044](decisions/0044-store-and-keys-over-a-socket.md) |
| Keys on a card: working keys made in software and sealed to every node's card | [0045](decisions/0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) |
| CSRF by origin alone on a route whose upstream has its own forms: the route setting `csrf: same-origin` | [0049](decisions/0049-csrf-by-origin-alone-on-a-route-whose-upstream-has-its-own-forms.md) |
| No configuration is signed: a plain policy document, a plain site file, a plain audit catalogue | [0051](decisions/0051-no-configuration-is-signed.md) |
| Several issuers per site: the sign-in page, a flow per issuer, the session's own issuer for everything after | [0034](decisions/0034-several-issuers-per-site.md) |
| The issuer's id as the claim `idp` of the identity header and of whoami | [0035](decisions/0035-the-idp-claim.md) |
| Signing-key rotation on the token block's ring: two slots per purpose, the figures, the switches, the issuer with an inline key | [0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md) |
| atoom 0.38.0, the flags and the stages in which an installation with data moves | [0068](decisions/0068-atoom-0.38.0-and-the-stages-of-the-move.md) |
| A start waits for a key store that is temporarily not available | [0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md) |

## 16. Status and next steps

### Where it stands, 2026-12-24

Read on `master`. The latest release is v0.6.0 (2026-12-24); the [changelog](../CHANGELOG.md) lists what is "Unreleased".

| Part | State | Where |
| --- | --- | --- |
| Browser sessions, the exchange client and the identity header, the Envoy (gRPC and HTTP), nginx and Lambda authorizer adapters, several issuers per site, `idp`, daily signing pairs wrapped under one root key on AWS KMS ([0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md), since v0.5.0, in place of the slot ring of [0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md)), the audit emitter and catalogue, the conformance suite | Built | `master` |
| Record 0039, several sites as tenants of one installation (T1 to T10, adopted by 0041 with T3 B after phase 2): host routing, a core, keys, rings and a seal block per site, the store prefix, the in-flight cap per site, the signed site file (removed by [0051](decisions/0051-no-configuration-is-signed.md)), `session site erase` | Built; the Lambda authorizer stays one site | `master`, [sites.md](sites.md) |
| Record 0040, bearer callers beside browsers: the caller mode, the verifier, the answers, the audit action `session.bearer`, the adapters' `WWW-Authenticate`, the protected resource metadata | Built. Decided on 2026-12-08: an accepted bearer is audited where it is minted, and is a metric here; the per-issuer opt-in `bearer.audit: accepted` is built, off by default. Open in 0040: a bearer on a route of mode `exchange`, a path-suffixed metadata document, the caller kind in the policy input | `master` |
| Verify-only issuers (`login: false`), the amendment of 0040 by 0041 | Built | `master` |
| atoom 0.38.0, one version for every atoom module, and the stages of the move ([0068](decisions/0068-atoom-0.38.0-and-the-stages-of-the-move.md)) | Built, not released | [changelog](../CHANGELOG.md) |
| No configuration is signed ([0051](decisions/0051-no-configuration-is-signed.md)); a back-channel logout that is safe to retry ([0053](decisions/0053-a-back-channel-logout-is-safe-to-retry.md)); a sign-out page ([0054](decisions/0054-a-sign-out-page.md)) | Built, released by v0.5.2 | `master` |
| The checks of the ID token of a sign-in and of a refresh ([0055](decisions/0055-the-id-token-of-a-refresh.md)) | Built, released by v0.5.3 | `master` |
| Record 0043, the level-1 generator `session from-securitypolicy` and the five small settings | Built; the generator writes a verify-only entry (`login: false`) for a `jwt` provider that is no login issuer. Open: an address override for the issuer, a default token lifetime, a key-set URI override and a local key set; a conformance scenario through Envoy Gateway | `master`, [migrating](migrating-from-envoy-gateway-oidc.md) |
| Record 0044, the store and the keys over a socket, `session purposes`, the wrapping purpose `wrapping-<installation>`, the off-node proof of the core-node shape | Built | `master` |
| 0040 M3, a release that carries the above | Done: v0.3.0 (2026-12-15) and later | [changelog](../CHANGELOG.md) |
| 0040 M4, the deployment's change (the proxy header, the metadata route, the site and the exchange client); M5, the first run on the development environment | The deployment's work; this repository does not record its state | 0040, 0041 |
| The deployment's row kind for an installation of several sites (its permission boundary is per project today) | Planned, before several sites reach a deployment | 0041 |
| The demo's entry pages (after several sites) | Planned | 0041 |
| A browser login for an ephemeral test host (P2.8: a host-pattern site, a cookie per host, development only) | Planned | 0041 |
| The core-node run on a node, as a test shape | Planned | 0041, 0044 |
| A run of the Lambda handlers in a real account | Planned | 0041 |
| Production on the core nodes | Not planned: a separate decision of the owner | 0041 |

What `session` asks of atoom (record 0041, A1 to A11), in the order the work needs it. State of the issues read on 2026-12-24:

| Ask | What | Priority | atoom |
| --- | --- | --- | --- |
| A1 | The driver registry: select the store, key and source per shape, and refuse a missing driver at start | High | [#96](https://github.com/truvity/atoom/issues/96), open |
| A2 | A store handler that keeps one tenant to one key prefix, for the `<site>/` prefix of 0039 | High, before 0039 phase 2 | [#161](https://github.com/truvity/atoom/issues/161) closed by [#169](https://github.com/truvity/atoom/pull/169), merged after v0.15.0; `session` writes its own `<site>/` prefix and does not use it |
| A3 | Measure the single-partition layout of `store/dynamodb` under load | High, before the first installation of several sites | [#144](https://github.com/truvity/atoom/issues/144), open |
| A6 | `key/yubikey`: the card service, the PIN release, a thin main, and how a Go host holds the PIN for unattended signing | High for the core-node shape | [#164](https://github.com/truvity/atoom/issues/164), open |
| A4 | A shared remote-key-set verifier for access tokens, from `socket/satoken` | Medium | [#162](https://github.com/truvity/atoom/issues/162), open |
| A5 | A Go in-process `store/memory`, and test fakes of `key/awskms` and `source/appconfig` | Medium | [#163](https://github.com/truvity/atoom/issues/163), open |
| A9 | Declare a key purpose after the driver has started (optional) | Low | [#165](https://github.com/truvity/atoom/issues/165), open |
| A10 | A generic signed-config loader, not tied to Cedar (optional) | Medium; T3 B is built without it | [#166](https://github.com/truvity/atoom/issues/166), open |
| A11 | The README and `docs/plan.md` of atoom are stale | Low | [#167](https://github.com/truvity/atoom/issues/167), closed on 2026-12-20 |
| A7, A8 | The token ring's rules on every call (for Lambda); the ceiling of the seal block's data-key cache | Medium, Low | no open issue found (checked 2026-12-24) |

Built: nothing in production, so nothing sealed under an earlier format has to be read again. The first spike ran the check core, Envoy, nginx and the Lambda handlers on sample events against Keycloak and DynamoDB Local ([findings](archive/spike-2026-11-18.md), [code](../spike/)). session runs on atoom 0.27.1: the `store`, `key` and `source` ports and their drivers, `key/route`, the `seal` and `token` blocks and the Cedar loader `policy` ([0021](decisions/0021-atoom-policy-loader-and-seal-block.md), [0022](decisions/0022-atoom-token-block.md), [0027](decisions/0027-atoom-0.7.0-and-the-audit-scope-flag.md), [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md), [0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md), [0037](decisions/0037-atoom-0.12.0.md), [0042](decisions/0042-atoom-0.15.0.md)), and its security-audit records go through the emitter of `truvity/audit` 0.30.0 over the `transport` port ([0023](decisions/0023-audit-emitter.md)). Its catalogue, the action table with its schemas, is committed as `deploy/audit/audit-catalogue.json` for a deployment to sign and publish ([0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md)).

The fit spike ran the check core on atoom's `store/dynamodb`, `key/software` and `source/file` in-process, and the authorizer events through the Lambda Web Adapter ([findings](spike-2026-11-22.md), [code](../spike/)). The real-AWS checks are a script for the maintainer, not yet run.

Planned, in order:

1. **Fit spike**, about a day (done, not yet in an account: [findings](spike-2026-11-22.md)): the check core on atoom 0.2.0's `store/dynamodb` and `key` drivers mounted in-process; authorizer events through the Lambda Web Adapter; the short check in a real AWS account that the first spike could not make (section 17).
2. **Check core, sign-in handler and Envoy adapters** against Keycloak, about four to five days. The broker rules and the browser library come from the group SSO reference stand where they fit.
3. **nginx adapter, AWS KMS, the exchange client and the conformance suite**, with the stand's scenarios and Keycloak findings, about three to four days. It needed from atoom the `seal` block, the Go `source/file` driver, the Cedar loader with its decision test set and the durability field, and from `truvity/audit` the emitter in Go, all now built. One pull request for each part:
   1. **The exchange client and the identity header** (built, [0016](decisions/0016-exchange-client-and-identity-header.md)): the route modes `exchange` and `identity-header`, tested against Keycloak's standard token exchange and through Envoy. Needs nothing new from atoom.
   2. **The nginx adapter** (built, [0018](decisions/0018-nginx-adapter.md)): `auth_request` with the markers of [0011](decisions/0011-host-adapter-rules.md), the example config `examples/nginx/nginx.conf`, tested through nginx 1.30 as it is.
   3. **AWS KMS** (built, [0019](decisions/0019-signing-keys-on-aws-kms.md)): the `key/awskms` driver as a start-up setting for each of the client assertion and the identity header (`--key PURPOSE=awskms[:KEY]`), tested on an in-process KMS double and against Keycloak. Needs nothing newer from atoom: `key/awskms` 0.3.0. The real-AWS check is part of step 5.
   4. **The conformance suite** (built, [0020](decisions/0020-conformance-suite.md)): `conformance/`, `just test-conformance`, in CI. Chromium's headless shell, driven by chromedp, runs the same scenarios through Envoy over gRPC, Envoy over HTTP and nginx, each with its example as it is, against Keycloak, and asserts each host's documented answer where the hosts differ. API Gateway and the Lambda authorizer cannot run without AWS: their run of the scenarios is part of the real-AWS check of step 5.
   5. **atoom 0.5.0** (built, [0021](decisions/0021-atoom-policy-loader-and-seal-block.md)): every atoom pin at 0.5.0; atoom's policy loader in place of the interim one (a signed bundle, one pinned key, strict schema validation, the SHA-384 digest); atoom's `seal` block in place of the local sealer (the wrapping key on the key port, the wraps in session's store). The sealed format changed; nothing was deployed.
   6. **atoom 0.6.0** (built, [0022](decisions/0022-atoom-token-block.md)): every atoom pin at 0.6.0; atoom's `token` block in place of session's own JWS code for the client assertion, the identity header and `/_session/jwks`, over the seal block, with `key/route` in front of the key drivers. Issuers and apps see the same headers, claims and keys.
   7. **The emitter of `truvity/audit`** (built, [0023](decisions/0023-audit-emitter.md)): `github.com/truvity/audit/emitter` 0.19.0 in place of the stand-in, with every atoom pin still at 0.6.0. session's action table and schemas in code, the pseudonyms made by the seal block under a key for each month, a blocking emit for a sign-in and best effort for the rest; `--audit-socket` to the emit socket of a transport driver, or `--audit-stdout`, a driver of JSON lines on stdout for local development; exactly one of them, whatever the scope's label says ([0024](decisions/0024-audit-transport-is-an-explicit-switch.md)).
   8. **atoom 0.7.0** (built, [0027](decisions/0027-atoom-0.7.0-and-the-audit-scope-flag.md)): every atoom pin at 0.7.0, in which the key drivers know no deployment shapes. session tells no key driver an installation, and `--environment` is renamed `--audit-scope`, the scope of the audit log only (breaking, start-up). A deployment keeps keys out of files with `--key PURPOSE=awskms`. The emitter of `truvity/audit` 0.19.0 runs unchanged on it.
4. **First version** for the first sites ([0025](decisions/0025-first-version-for-the-first-sites.md)): Keycloak as the issuer; staff-facing sites on a development environment, behind Envoy; the signing keys on AWS KMS; audit through the spool sidecar's socket on the cluster (`--audit-socket`); no key rotation at the first sites. Done when the conformance scenarios pass against the deployed site. The version is the release `v0.1.0`, tagged on the owner's approval.
   - **The image** (built, [0028](decisions/0028-the-image.md)): `ghcr.io/truvity/session`, `master-<commit>` from `master` and `X.Y.Z` from a tag.
   - **The remote runner** (built, [0029](decisions/0029-the-remote-runner.md)): `just test-remote HOST=...` runs the scenarios that need no movable clock, no store double and no admin API against the deployed site, signing in through the brokered upstream (mimic on development, by `kc_idp_hint` and `login_hint`), with the site file `conformance/remote/site.yaml` whose short lifetimes let the idle and absolute expiry run in real time. The site routes to the test backend `ghcr.io/truvity/session-echo`. Audit is checked only when a reader of the spool is given. An agent runs it from a workstation first; CI later.
   - **atoom 0.8.0** (built, [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md)): every atoom pin at 0.8.0. The first sites keep `--audit-socket` to the spool sidecar; `--audit-nats`, atoom's Go `transport/nats` in the process with the host's connection and credentials (`--audit-nats-stream`, `--audit-nats-subject`, `--audit-nats-creds`, `--audit-nats-token-file`, `--audit-nats-tls-ca`), is a fourth audit switch for a site whose writer reads a JetStream stream (D65 A), tested against a NATS server with JetStream in CI. Still no key rotation at the first sites: the token block's rotation ring (atoom's B8b) is not adopted, and is the next step before the first site that rotates a signing key.
   - **Several issuers per site** (built, [0034](decisions/0034-several-issuers-per-site.md), D84 A): the site file's `issuers` list (breaking: the top-level `issuer`, `client` and `scopes` are gone), the sign-in page `/_session/signin` with one link for each issuer and `?issuer=<id>` to skip it, the remembered choice as `signin.remember_choice` (off by default), a PAR and PKCE flow per issuer with the callback bound to the issuer chosen (RFC 9207 `iss`, else the state), and the session's issuer for the exchange, the refresh, the end-session and back-channel logout. The first site is an internal tool that the staff of every vendor sign in to, each vendor's staff realm an issuer of its own (D83). Tested with two Keycloak realms in the conformance suite; the remote runner's `ISSUER=` names the issuer by its id.
   - **The claim `idp`** (built, [0035](decisions/0035-the-idp-claim.md), D115 A): the identity header and `/_session/whoami` name the session's issuer by its id in the site file, on every site; apps key a person by `idp` and `sub`.
   - **atoom 0.9.0, audit 0.21.0 and the catalogue** (built, [0036](decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md), D118 A): every atoom pin at 0.9.0, where the transport message is `Message{id, payload}` (atoom's B12; the same bytes on the wire), and the emitter of `truvity/audit` 0.21.0 on it. No flag or record changes. session's `AuditCatalogue` comes from the table in code (`session catalogue`), committed as `deploy/audit/audit-catalogue.json` and checked in CI. Its signing and publishing to the writer of an environment are the deployment's work. The field names follow audit's reference until audit fixes its kind (the owner's answers C1 A, C2 A, C3 A).
   - **atoom 0.12.0** (built, [0037](decisions/0037-atoom-0.12.0.md)): every atoom pin at 0.12.0. atoom 0.10.0 to 0.12.0 add to the modules session links (`key/signer`, the drivers' `Options.Logger`, left nil) and break none of them; the emitter of `truvity/audit` stays at 0.21.0, on atoom 0.12.0 by Go's version selection. No code, flag or record changes. `just test-sluis-v1` runs against sluis 1.88.3.
   - **Several sites in one installation** (built, decision record [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md), adopted by 0041): host routing, a core, keys, rings and a seal block for each site, the store prefix `<site>/`, each site loaded alone, `--site-max-inflight`, `session check` and `session ring` for several sites, the metadata document for each host, the audit for each site, the signed site file (T3 B, `--site-publisher`; removed by [0051](decisions/0051-no-configuration-is-signed.md)), `session site erase`, the operators' page [sites.md](sites.md) with the promotion and offboarding procedures, and the conformance suite's `TestSites`. The Lambda authorizer stays one site (D8).
   - **Bearer callers beside browsers** (built, [0040](decisions/0040-bearer-callers-beside-browsers.md)): the caller mode `callers` of a route, the verifier, the answers with `WWW-Authenticate`, the audit action `session.bearer`, the adapters' headers, the protected resource metadata, and verify-only issuers (`login: false`, 0040 as amended by [0041](decisions/0041-session-as-the-single-login-component.md)). Its next steps are in the table above.
   - **atoom 0.15.0** (built, [0042](decisions/0042-atoom-0.15.0.md)): every atoom pin at 0.15.0. atoom 0.13.0 to 0.15.0 add the state block, the store port's counter, a network listener and `source/ssm`, and move the signed document's verifier to `signed` (re-exported by `policy`); none changes a constructor or a format that session uses. `atoomx.Mount` is atoom's `socket.InProcess`. No flag, record or catalogue changes.
   - **The store and the keys over a socket** (built, [0044](decisions/0044-store-and-keys-over-a-socket.md)): `--store-socket`, `--key-socket`, `--key SLOT=socket`, `session purposes`, and the wrapping key's purpose `wrapping-<installation>`; proved off the nodes in CI by `just test-socket-drivers`. The run on a core node is next.
   - **The level-1 drop-in for Envoy Gateway's OIDC filter** (built, [0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)): `session from-securitypolicy` and the five small settings (`issuers[].resources` and `endpoints`, `signin.post_logout_redirect`, `routes[].deny_redirect.headers`, `bearer.audiences`).
5. **Lambda:** the sign-in handler behind the Web Adapter and the authorizer as a native Go handler ([0014](decisions/0014-authorizer-native-go-handler.md)), HTTP API first, then REST API. The real-AWS check runs the conformance scenarios through API Gateway ([0020](decisions/0020-conformance-suite.md)). It depended on atoom's B9 ([0025](decisions/0025-first-version-for-the-first-sites.md)), released in atoom 0.8.0: a Go `transport/sqs` driver mounted in the process for audit, because Lambda has no spool sidecar, and the Go `source/appconfig` driver for the site file and the policy bundle ([0030](decisions/0030-lambda-handlers-step-5-choices.md)).
   - **The handlers** (built, [0030](decisions/0030-lambda-handlers-step-5-choices.md)): `session authorizer`, the native handler of both API Gateway products in `internal/apigateway`, with the answers, the context keys and the integration's parameter mapping; the sign-in function is `session serve --check-grpc ''` behind the Web Adapter, with no code of its own. Unit-tested in the process on the fit spike's sample events, with audit through the in-process transport driver.
   - **atoom's B9** (built, [0032](decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md)): `--audit-sqs QUEUE_URL`, atoom's Go `transport/sqs` in the process on a FIFO queue (D44 A), and `--source-appconfig APP/ENV/PROFILE`, atoom's Go `source/appconfig` in the process (D71 A), the site file the profile `PROFILE` and every other document the profile of its name. Exactly one of the four audit switches, and exactly one of `--config-dir` and `--source-appconfig`. The packaging under `lambda/` is built and tested in the runtime interface emulator ([lambda.md](lambda.md)). Next: the real-AWS run; session has not been run on real AWS Lambda. There `serve` and `authorizer` start only with `--allow-memory-read-by-same-user` ([0066](decisions/0066-on-lambda-the-one-refused-hardening-step-may-be-accepted.md)).
   - **Then logout across hosts** (built, [0031](decisions/0031-logout-across-hosts.md)): the logout lookup by atoom's index entries in place of pointer items, the issuer's end-session also without a live session, the refresh token revoked at the person's logout (RFC 7009, best effort), both of session's cookies cleared.
   - **The rotation ring** (built, then superseded for the two signing purposes by [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md), which replaces the two slots with daily wrapped pairs made by `session mint`; what follows is the design of [0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md), owner's answers R1 A, R2 B, R3 and R4 as proposed, R5 A, R6 A, R7 A, R8 B): atoom's rotation ring of the token block for `client-assertion` and `identity-header`, one ring each for the site, two key slots each (`--key` names slots: breaking, start-up), `--signing-slot PURPOSE=a|b`, the figures as constants, the node `session/<site>` and the rings in session's store under `token-ring/`; the `Reconcile` loop in `session serve`, `/_session/jwks` from a copy at most 10 seconds old, `session ring show` and `session ring revoke`, and the audit action `session.signing-key`. An issuer that holds the client assertion's key inline (sluis v1) holds both slots' keys, registered by the deployment before a slot becomes current (R5 A). The migration keeps every kid: the existing key becomes slot `a`. Next: the first scheduled rotation on the development environment (R8 B), with the remote run before and after it, then once a year and on need ([key-rotation.md](key-rotation.md)).
6. **sluis v2 as an issuer** once PAR and `private_key_jwt` land there ([0026](decisions/0026-exchange-targets-what-the-issuer-allows.md)). The scope is resource-client audiences: a route of mode `exchange` on a sluis v2 site names an AWS role, Kubernetes, a database, SSH, a vendor minter or KV, and the site's product APIs use the identity header. It waits for sluis's requirement REQ-EXCH-032, the exchange of a confidential `private_key_jwt` sign-in client's live sign-in token for a resource client (question 3 below). Sites on sluis v1 wait for v2.
7. **The session core stays in `session`** ([0041](decisions/0041-session-as-the-single-login-component.md) amends 0009 by reference): an issuer's own sign-in is not a second consumer of browser sessions. It moves into atoom only if a second consumer appears.

## 17. Open questions

Not decided. The first spike could not settle them without a real AWS account, or they depend on work elsewhere.

1. Items from the AWS documentation that were not run in a real account: the HTTP API status for `isAuthorized: false`, the HTTP API default cache TTL, and integration parameter mapping with `$context.authorizer.*` (including the non-reserved token header).
2. Real DynamoDB latency from the target region for the one strongly consistent read of each check, to confirm or reverse "no local cache". The first spike measured DynamoDB Local only.
3. Narrowed: sluis v2's token exchange and session's subject token ([0026](decisions/0026-exchange-targets-what-the-issuer-allows.md), from sluis's records on `main`, read 2026-11-25).
   - Decided, the targets: sluis's exchange issues tokens only for resource clients, whatever the subject token is, and a product API takes the group identity provider's tokens ([sluis 0051](https://github.com/truvity/sluis/blob/main/docs/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what.md), [sluis 0048](https://github.com/truvity/sluis/blob/main/docs/decisions/0048-product-apis-take-the-identity-providers-tokens.md)). With sluis v2 as the issuer, a route of mode `exchange` names a resource client only; product APIs get the identity header, or an exchange at an issuer that allows it, such as Keycloak.
   - Decided, the subject today: refused. Until `private_key_jwt` is supported, sluis's exchange accepts as subject token only a token issued to a public client of the native profile, and lifting that rule needs a marker against exchanging an exchanged token first ([sluis 0022](https://github.com/truvity/sluis/blob/main/docs/decisions/0022-workload-identity-and-host-enrolment.md), requirement REQ-EXCH-020).
   - Open, on the sluis side: the planned row REQ-EXCH-032, which lifts REQ-EXCH-020 for a confidential sign-in client that authenticates by `private_key_jwt` once `private_key_jwt` and that marker are built: the exchange accepts the access token of that client's live sign-in as subject token, presented by the same client, for a resource client's audience, and refuses an ID token and a token the exchange itself issued. When it is built is sluis's to say. Also open there: whether that client signs in by the authorization code with PAR, which sluis serves only to public clients today.
4. Decided: authorizer events do not go through the Lambda Web Adapter; the authorizer is a native Go handler ([0014](decisions/0014-authorizer-native-go-handler.md)).
5. Decided: a sign-in fails closed while the audit transport is down, in the first version ([0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)).
6. Decided and built: a signing key rotates on atoom's rotation ring of the token block ([0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md), owner decision Q11 A and the answers R1 to R8), in place of the restart of [0019](decisions/0019-signing-keys-on-aws-kms.md). Both signing purposes have a ring of two slots; a rotation is a new KMS key in the spare slot and a restart with that slot current, the new key published for `Lead` before it signs and the old key kept in `/_session/jwks` until every token it signed has expired. A key is revoked at once by `session ring revoke`. The first scheduled rotation runs on the development environment before the first site relies on it, then every year and on need (R8 B).
7. Decided and built: several sites as tenants of one installation, one installation per vendor or customer by default, each site with its own seal scope, signing keys, rings and store prefix, on atoom as it is. 0041 adopted T1 to T10 of [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md) as recommended, with T3 B after phase 2.
