# 0040. Bearer callers beside browsers: a route that takes an access token from a caller without a browser

Status: accepted, 2026-12-15 (maintainer decision, 2026-12-15: the decision and its amendments as written; the points under Open stay open. Proposed 2026-12-08 on the owner's direction of that date: session accepts `Authorization: Bearer` beside browser sessions, for parity with Envoy's `oidc` and `jwt` filters on one site). Two points under Open, the bearer on an `exchange` route and the metadata for a resource with a path, are settled by [0058](0058-agents-and-software-as-callers.md)
Date: 2026-12-08

Lets one site serve robots, command-line tools and MCP clients, which have no browser, beside the people who have one. Today session authenticates a browser only. This record adds a second way in for a route: an access token of the site's issuer, in `Authorization: Bearer`. It changes no code. The number 0039 is taken by an open pull request, so this record is 0040.

It keeps the browser path as it is. A route that does not ask for bearer behaves exactly as before.

## Amendment of 2026-12-08: verify-only issuers, the audience list, and what is on `master`

Added after the first version of this record, and nothing above it is changed. This record was written before an issuer could be verify-only. The direction is [0041](0041-session-as-the-single-login-component.md), and the code is on `master`. Where the text below says that an issuer is the site's client, or that a refused bearer and an accepted one are still to be decided, read it with this section.

- **A verify-only issuer.** An entry of the site file's `issuers` may say `login: false`. The issuer is then accepted for bearer verification, and session never signs anyone in through it: it is not on the sign-in page, and a session record that names it is no session. It has an `id`, an `issuer` and `bearer` settings. It has no client at the issuer, so session makes no client assertion for it and no PAR or ID token verifier; its discovery document is read at start for `jwks_uri` alone. The site file is refused when such an entry has a `client`, `scopes` or a `label`, or has `resources` or `endpoints` (`internal/site/site.go`). An entry with no `login` key is a login issuer, as before.
- **The client-assertion slot.** The client-assertion ring belongs to the site and not to an issuer, so a verify-only issuer beside a login issuer changes no key. A site whose issuers are all verify-only has no client-assertion ring. A `--signing-slot client-assertion=...` with no site, which is for every site that has the ring, skips such a site and logs one info line. A `--signing-slot SITE/client-assertion=...` that names such a site is refused at start (`cmd/session/app.go`). The key slots are the installation's and stay declared for every site, so such a site still has client-assertion keys provisioned and unused. *Note of 2026-12-08, later that day: this last sentence no longer holds. A site declares only the purposes it uses, so a site whose issuers are all verify-only declares only its two `identity-header` slots and needs no client-assertion keys, provisioned or not ([0039](0039-several-sites-as-tenants-of-one-installation.md), the note of 2026-12-08 under D6).*
- **The audience list** ([0043](0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)). A route that takes a bearer names `bearer.audience` or, instead of it, `bearer.audiences`, a list of at most 8. Exactly one of the two is set. The token's `aud` must contain the audience, or one of the audiences, exactly, and each is checked as `audience` is (`core/rules.go`, `core/bearer.go`).
- **The audit of a bearer.** A bearer token that fails verification is audited as the action `bearer` with status failure, and its reason is a closed word, as under "Audit" below. An accepted bearer is not recorded, and a request that a verified token's policy denies is audited as `denied`. The accepted bearer is counted as the metric `allow/bearer`. Whether it should also be a record stays open, as under "Open" below (`core/bearer.go`, `internal/audit/audit.go`). Decided on 2026-12-08: it is not a record at session, and the issuer audits the token where it mints it ([the decision of that date](#decision-of-2026-12-08-the-accepted-bearer-is-audited-where-it-is-minted)).
- **A bearer on an `exchange` route.** A route of mode `exchange` that takes `callers` `bearer` or `both` is refused when the site file is loaded, so at start: it is not offered yet (`core/rules.go`).

## Decision of 2026-12-08: the accepted bearer is audited where it is minted

Added after the amendment above, and nothing above it is changed, except that each place that lists the accepted bearer as open now points here. It settles the open point "an accepted bearer: an audit record or a metric". The owner decided it on 2026-12-08: audit at mint, not per request. It changes no code.

- **The decision.** Session does not write a record for an accepted bearer. A token that the site's own issuer mints for a machine caller is audited once, by that issuer, when it issues the token. Session keeps what it does today: a refused bearer is a record of the action `bearer` with status failure and a closed reason, a request that a verified token's policy denies is a record of `denied`, and an accepted bearer is the metric `allow/bearer` and nothing more. The row of `bearer` in the action table allows both outcomes and stays as it is.
- **Why.** One record for each grant, not one for each request. A robot holds one token for up to `max_ttl` and calls with it many times; a record on each call would be a usage record ([0008](0008-audit.md)) that says nothing the grant did not say. The issuer decides who may hold a token for an audience, from the caller's proof and groups, once, at the grant, and its record of the issuance names the caller and the audience. That is the security event. A request that uses the token is the use of a grant that is already on record.
- **What the issuer records** (read on sluis `master`, 2026-12-08). The RFC 8693 token exchange is the one grant that sluis serves a machine caller: it serves no client-credentials grant and no JWT-bearer grant, and it hands back no refresh token for an exchange. The issuer writes one audit record for each exchange it decides, with its outcome. The record names the caller (its subject), the kind of proof it presented (a CI job, a workload or a person) and the audience the token is for, and a refusal adds a closed reason code. It is the issuer's own record. It does not carry the token's `jti`, and session does not read it.
- **Limits.** Two limits of "audit at mint" are known, and neither changes the decision. The durable exchange record that would close the first one is tracked in [sluis issue 2073](https://github.com/truvity/sluis/issues/2073). First, the issuer's exchange record is delivered asynchronously, on a best-effort basis (sluis's catalogue marks it async), so a record lost in delivery leaves that grant without an issuance record; session's metric still counts the use of the token. Second, a person's access token from the issuer's sign-in (the code or the refresh grant), presented as a bearer, falls under this decision only through the sign-in record: the issuer writes no success record for each refresh, so a token refreshed later has no issuance record of its own.
- **A foreign issuer, an opt-in. Not built yet.** A bearer from an issuer whose mints are not in the installation's audit has no issuance record to lean on: it may be an issuer of another installation, or one that audits nothing. For such an issuer the site may ask session for the per-request record, in the issuer's `bearer` settings of the site file (the entry of an `issuers` list, as `bearer.typ` is):

  ```yaml
  issuers:
    - id: partner
      login: false
      issuer: https://idp.example
      bearer:
        typ: at+jwt
        audit: accepted   # proposed; not built yet
  ```

  With `bearer.audit: accepted` session writes a record of the action `bearer` with status success for each accepted bearer of that issuer, with the members the refusal has (the subject, the issuer, the route, the `client` and the `jti`) and never the token. Without it, nothing changes: no record, and the metric. The key name is proposed, and the code is not written: a separate pull request adds the key, the record and its tests. Until it is merged, an accepted bearer is a metric for every issuer.
- **Note of 2026-12-08, later that day: the opt-in is built.** The key `bearer.audit: accepted` of an issuer's entry is in the site file, off by default and refused with any other value when the file is loaded, and the check writes the record described above for each accepted bearer of an issuer that has it (`core/bearer.go`, `internal/site/site.go`; [CHANGELOG](../../CHANGELOG.md), "Unreleased"). The action table and the catalogue do not change: the row of `bearer` already allows both outcomes and has the members. Where this note and the text above differ, the text above is the decision.
- **Before a site turns on bearer,** it says, for each issuer, whose mints the installation's audit holds. An issuer whose mints it holds needs nothing more. An issuer whose mints it does not hold is either opted in, once the key is built, or accepted as unaudited on the site's own decision.

## Context

- **The non-goal.** [0001](0001-purpose-scope-and-name.md) and design section 2 put "authenticating API callers that have no browser" out of scope, and left it to the per-API door of sluis. [0003](0003-repository-contents.md) lists that door as not in the repository.
- **Why now.** A site that runs behind Envoy Gateway today can mix the `oidc` filter (browsers) and the `jwt` filter (callers with a token) on one host. session replaces the `oidc` filter ([0001](0001-purpose-scope-and-name.md)). A site that moves to session must not lose its robots, its command-line tools or its MCP clients, and must not need a second front door for them.
- **What session ignores today.** The browser's `Authorization` is stripped on every host, and the site ignores it ([0004](0004-browser-session-contract.md) S8, [0005](0005-tokens-per-api-and-issuers.md), [0011](0011-host-adapter-rules.md)). The check does not read it.
- **What session already has.** One verifier per issuer, built at start from the issuer's discovery document ([0034](0034-several-issuers-per-site.md)): `internal/signin/signin.go:150` (`idTokens`) and `:151` (`logouts`), made by `oidc.Provider.VerifierContext` of go-oidc from `oidc.NewProvider` at `:131`. The provider keeps the issuer's key set (JWKS) in a remote cache. The check core already has the owned headers (`core/check.go:34`, `OwnedHeaders`), the identity header (`core/identity.go`), the policy input (`core/deps.go:71`, `PolicyInput`) and the audit table (`internal/audit/table.go`).
- **What the verifier does not check.** go-oidc checks the signature, `iss`, `aud` and `exp`. It does not read the JWS header's `typ`, and it does not look at `iat`. A bearer needs both.
- **What sluis v1 puts in the `typ` of its access tokens** (read on sluis `master`, 2026-12-08): `JWT`, not `at+jwt`. Its access tokens are JWTs for every client. The code flow and the RFC 8693 exchange both mint them with the OpenID library's `CreateJWT`, which signs with `typ` `JWT` (`third_party/zitadel-oidc/pkg/op/signer.go`, `SignerFromKey`). sluis's own signer fixes the same type for the access and ID-token purposes (`internal/signer/signer.go`, the `typ` map). Nothing in sluis emits `at+jwt`, so a rule that takes `at+jwt` only would refuse every sluis v1 token. Session's conformance stand does not document the `typ` of Keycloak's access tokens.

## Decision

### The route's caller mode

A route gets a setting that says who may call it. It is separate from the route mode (`public`, `session`, `exchange`, `identity-header`), which says what the upstream gets.

| Caller mode | Who is let in | The cookie | `Authorization` |
| --- | --- | --- | --- |
| `browser` (the default) | A person with a session | Read | Ignored and stripped, as today |
| `bearer` | A caller with an access token | Never read | Read, verified, stripped |
| `both` | Either | Read only when no bearer is presented | Read, verified, stripped |

- **The default is `browser`.** A site file without the setting behaves as today. No deployed site changes.
- **The key.** This record calls the setting the caller mode and proposes the site-file key `callers`. The code pull request fixes the name. A route of mode `public` takes no caller mode, as it takes no audience.
- **A bearer is presented** when `Authorization` has the scheme `Bearer` (any case) and a token. Any other scheme counts as not presented. The header is stripped in every case.
- **The choice is by what the request carries, not by a guess.** On a `both` route a presented bearer takes the bearer path alone: the cookie is not read, and a bad bearer is a 401, never a fall-back to the cookie. A request with no bearer takes the browser path with every rule of [0004](0004-browser-session-contract.md), CSRF included.

### What a bearer is

A bearer is an access token of the site's issuer, verified against the issuer's keys (JWKS). The route declares what it takes:

```yaml
issuers:
  - id: corp
    # ... as in 0034
    bearer:
      typ: JWT                   # the typ of this issuer's access tokens: at+jwt (default, RFC 9068) or JWT

routes:
  - match: /api/
    mode: identity-header
    callers: both                # browser (default), bearer or both
    bearer:
      audience: https://api.example.com/   # a declared exchange client of the issuer, or the exact https resource URL
      max_ttl: 15m                         # the cap on exp - iat; 15 minutes when unset
```

The check accepts a token only if all of these hold:

| Check | Rule |
| --- | --- |
| Signature | A signature of a key in the JWKS of the issuer that `iss` names. Asymmetric algorithms only: never `none`, never an HMAC |
| `iss` | The identifier of one of the site's issuers ([0034](0034-several-issuers-per-site.md)). A token of any other issuer is refused |
| `aud` | Contains the route's `bearer.audience`: a declared exchange client of that issuer, which may be the exact `https` resource URL. A token for another audience is refused |
| `typ` | The JWS header's `typ` is the one the issuer's entry names in `bearer.typ`: `at+jwt` (RFC 9068) by default, and `JWT` for an issuer that does not use RFC 9068, such as sluis v1. Any other `typ` is refused |
| ID token | A token with a `nonce` or an `at_hash` claim is an ID token and is refused, whatever its `typ` |
| `exp` | Not past, with a small skew |
| `iat` and the cap | `iat` is present, is not in the future beyond the skew, and `exp - iat` does not exceed the route's `max_ttl`. A longer token is refused |
| `sub` | Present |

- **The verifier is the one session already builds per issuer.** Each issuer gets a third verifier from the same provider as `idTokens` and `logouts` (`internal/signin/signin.go:131`, `:150`, `:151`), so it shares the provider's cached JWKS. It sets `SkipClientIDCheck`, because the audience is the route's and not the sign-in client's, and it names the algorithms the issuer publishes. The check reads `typ`, `iat` and the audience itself, because go-oidc does not.
- **The `typ` is a setting of the issuer, not of the route.** One issuer issues one kind of access token. `bearer.typ` sits in the issuer's entry ([0034](0034-several-issuers-per-site.md)), takes `at+jwt` or `JWT`, and defaults to `at+jwt`. With `JWT` the header no longer tells an access token from an ID token, so two rules do that work. First, the route's `bearer.audience` is an exchange client of the issuer and is never the site's own sign-in client. An ID token's audience is the sign-in client, so it cannot match. **The site file is refused at start when a route's `bearer.audience` equals the `client.id` of any of the site's issuers.** Second, the check refuses a token with a `nonce` or an `at_hash`, which only an ID token carries.
- **The size.** A token longer than a fixed bound (8 KiB) is refused before any parsing.
- **No store, no replay record.** The cap on `exp - iat` bounds replay: a stolen token works until it expires, and no longer than `max_ttl` after it was issued. Keeping every `jti` would put a durable write on every request ([0008](0008-audit.md): no usage on the request path).
- **Revocation** is the issuer's. Dropping the client, or the person's or the workload's group, at the issuer stops new tokens at once. A token already issued works until its `exp`, at most `max_ttl` after `iat`. There is no introspection call.
- **Cached keys.** go-oidc keeps the JWKS for a time (the issuer's `Cache-Control`, or its own default when there is none), and fetches it again when a token names an unknown `kid`. A key the issuer removes is therefore trusted for up to that time. The code pull request limits the refetch (a floor between fetches for each issuer), so that tokens with random `kid` values cannot make session hammer the issuer.

### What the upstream sees

One contract. The app does not learn which way a caller came in.

- **The route mode decides the headers**, as for a browser. On a route of mode `identity-header` the upstream gets the same `X-Session-Identity` ([0016](0016-exchange-client-and-identity-header.md)): `iss` the site's origin, `aud` the route's `audience` or the origin, `sub`, `name`, `email`, `groups` (always a list), `iat`, `exp`, and `idp` ([0035](0035-the-idp-claim.md)). The claims come from the verified token, not from a session. `idp` is the site's id of the issuer that signed the token. `groups` come from the token's `groups` claim, empty when it has none. The header's `aud` and the route's `bearer.audience` are two keys with two meanings: the first is what the app expects, the second is what the caller's token must name.
- **Cedar gets the same input shape** ([0007](0007-policy.md), `core.PolicyInput`): the principal `User::"<sub>"` with `issuer`, `email`, `name` and `groups`, the route, the method and the path. The bundle's schema does not change. A robot is a `User` with the groups its token carries. A policy that must tell a robot from a person tests the group.
- **The `Authorization` header stays an owned header** (`core/check.go:34`). The caller's token is never forwarded: the allow answer removes it, or replaces it with the token of an `exchange` route.
- **Open: a bearer on a route of mode `exchange`.** The exchange needs a subject token ([0005](0005-tokens-per-api-and-issuers.md), [0016](0016-exchange-client-and-identity-header.md)), and what the issuer accepts as one is the issuer's ([0026](0026-exchange-targets-what-the-issuer-allows.md)). The intent is that the presented token is the subject token, and the upstream gets the exchanged `Bearer` for the route's audience. The cache key (a keyed hash of the token, not the token) and the issuer's answer are not settled. Until they are, the first release refuses `bearer` and `both` on an `exchange` route at start.

### The answers

- **A refusal is a 401 on a `bearer` route,** never a redirect. On a `both` route a presented bearer that fails is a 401 too. A `both` route with no credentials keeps the rule of design section 5.3: a top-level navigation is redirected to sign-in, anything else gets the 401.
- **The header.** Every such 401 carries `WWW-Authenticate: Bearer resource_metadata="<PRM url>"`. When a token was presented it adds `error="invalid_token"` (RFC 6750). The JSON body is `{"error": "invalid_token"}` or `{"error": "login_required", "login_url": ...}`, as on a browser route. No body or header says why a token failed beyond that word.
- **The metadata document** (RFC 9728, protected resource metadata, PRM). session serves one at `/.well-known/oauth-protected-resource` of the site: `resource` the site's origin, `authorization_servers` the identifiers of the site's issuers, `bearer_methods_supported` `["header"]`. It lets an MCP client that gets the 401 find the issuer and sign in there. The `resource_metadata` value in the header is its absolute URL. A site with no `bearer` or `both` route serves no document (404), as today.
- **A failure of the keys is a 503** (below), not a 401: the client did nothing wrong.
- **`Headers` on the decision.** The check's decision gets a generic `Headers` field: response headers for a deny or a redirect (a map of name to values). It carries `WWW-Authenticate` now and is open to the next header. The Envoy gRPC adapter puts them on the denied response. The Envoy HTTP adapter does the same, and the example's `allowed_client_headers` must name `www-authenticate`, as it names `location` and `content-type` ([0011](0011-host-adapter-rules.md)). The nginx adapter carries the value in a marker header of the check's 401, as it carries `X-Session-Location` ([0018](0018-nginx-adapter.md)), and `@session_answer` sets `WWW-Authenticate` from it.
- **`authorization` reaches the check.** The check sees only the headers the proxy names ([0011](0011-host-adapter-rules.md), [0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md): `cookie`, `accept`, `sec-fetch-mode`, `sec-fetch-site`, `origin`, `x-requested-with`). The Envoy `allowed_headers` gains `authorization`. nginx already sends the request's headers to `auth_request`.

### Audit

- **A new action `bearer`** in the table (`internal/audit/table.go`) and in the catalogue (`deploy/audit/audit-catalogue.json`, `just catalogue`). Class 3002 Authentication, activity 99 `Bearer`. The table only grows within a major version ([0036](0036-atoom-0.9.0-and-the-audit-catalogue.md)).
- **The record carries** the subject (the pseudonym, as everywhere), the issuer, the route, the `client` (the token's `client_id`, or `azp`, a name the issuer made) and the `jti` when the token has one. Two new members of the product object: `client` and `jti`. Both are identifiers the issuer made. The record never carries the token or the header, and a failure's reason is a closed word (`expired`, `audience`, `typ`, `too_long`, `signature`, `issuer`, `malformed`), never text a request brought ([0023](0023-audit-emitter.md)).
- **When it is emitted.** A refused bearer is a record, with status failure. Open: an accepted bearer. [0008](0008-audit.md) counts allowed requests as metrics and does not log them, and a robot calls often. This record proposes a metric for accepted bearers (`allow/bearer`) and a record for refusals only. The row allows both outcomes, so the choice can change without a new action. Decided on 2026-12-08: audit at mint, not per request, and a per-issuer opt-in for an issuer whose mints are not in the installation's audit ([the decision of that date](#decision-of-2026-12-08-the-accepted-bearer-is-audited-where-it-is-minted)).
- **The catalogue is published before the release that emits it** ([0036](0036-atoom-0.9.0-and-the-audit-catalogue.md), "How it reaches a writer"). A writer quarantines a record whose action its catalogue does not have. This changes the action table and the catalogue, so the pull request that does it needs the deployment's review ([CONTRIBUTING.md](../../CONTRIBUTING.md)).

### API Gateway: not offered in this release

- The HTTP API reserves `Authorization` in parameter mapping, and 0030 and 0011 built the API Gateway handlers on that: the per-API token travels in `X-Session-Token`.
- The authorizer's identity source is the cookie, and API Gateway skips the function when no cookie is present ([0011](0011-host-adapter-rules.md)). A bearer request has no cookie, so it would never reach the check.
- The authorizer cannot set a response header ([0011](0011-host-adapter-rules.md)), so it could not send the `WWW-Authenticate` that MCP clients need.
- So `session authorizer` refuses a site file with a `bearer` or `both` route at start. A site that needs bearer callers uses Envoy or nginx. The documentation says so.

### What the deployment does

Outside this repository. The code pull requests list it again.

- Kernel side: add `authorization` to the ext_authz `headersToExtAuth` (Envoy Gateway's `SecurityPolicy`), and add a route that sends `/.well-known/oauth-protected-resource` to session.
- Remove the `jwt` filter from a route that session now serves, and take its provider's issuer and audience into the site file.
- Declare the exchange client at the issuer. Set the issuer's `bearer.typ` to the `typ` its access tokens carry (`JWT` for sluis v1; `at+jwt` for an issuer that follows RFC 9068).
- Publish the catalogue of the release before the image of that release is rolled.

## Threat model

The assets are the identity the upstream receives and the route's data. The caller is anyone who can reach the host and holds a token or a cookie.

| Threat | Answer |
| --- | --- |
| A bearer on a `browser` route | Never used. The header is read for nothing, and stripped with the other owned headers (S8). The route answers as before: a redirect or a 401 `login_required`, with no `WWW-Authenticate`. A token cannot open a browser route, so the sign-in the site chose stays the only way in |
| CSRF on a `both` route | A bearer request never uses the cookie: with a bearer presented the cookie is not read, so there is no ambient credential for a cross-site page to ride, and no CSRF check is needed. A request with a cookie and no bearer takes the browser path with S5 unchanged (the header `X-Requested-With`, `Origin`, `Sec-Fetch-Site`). A page cannot turn a cookie request into a bearer request, and cannot add a cookie to a bearer request |
| A browser tricked into sending a bearer | A browser attaches `Authorization` only when page script sets it, and only for the page's own token. For a cross-origin request the script must pass a CORS preflight first, which a browser never sends credentials on. **The rule: session never answers a preflight permissively. It emits no `Access-Control-*` header, on any route, and a preflight `OPTIONS` carries neither cookie nor bearer, so on a route that needs a credential it is a 401 and the browser blocks the request.** A site that wants cross-origin browser calls to a bearer route sets CORS at the proxy, for named origins and never `*` with credentials, and takes that risk itself. What a hostile page gains by holding its own token is its own identity, not the visitor's |
| A token for another audience | Refused: `aud` must contain the route's `bearer.audience`. A token meant for another API or another client is refused here. A token whose audience list names several clients works at each of them, so an issuer should mint one audience for each token |
| An expired or over-long token | `exp` must not be past. `exp - iat` must not exceed the route's `max_ttl` (15 minutes by default), so a token that an issuer made long-lived is refused, not trusted. `iat` must be present and not in the future |
| The wrong `typ`, and an ID token as an access token | Only the issuer's `bearer.typ` passes (`at+jwt` by default). On an issuer set to `JWT` (sluis v1) the `typ` does not separate an ID token, so the rest does: the route's audience is an exchange client and is refused at start if it equals a sign-in client's id, so an ID token's audience cannot match it; and a token with `nonce` or `at_hash` is refused. A token not signed by a key of the issuer's JWKS fails first. |
| The token leaking into logs | The header and the token are never logged, by session or in an error, a metric label, a trace or an audit record. The audit record carries the subject (a pseudonym), the client and the `jti`, never the token. The proxy's access log must not print `Authorization`, and the checklist says so |
| Path tricks | Route matching runs on the path after the proxy's normalisation, as for every route ([0011](0011-host-adapter-rules.md)): `cleanPath` (`core/check.go`) refuses dot segments, encoded dots, slashes and backslashes, empty segments and a NUL, and the examples normalise and merge before the check. The route is chosen before the caller mode is read, so a path the proxy and the check read differently would give a `bearer` route's rules to the wrong upstream. Keep a `bearer` or `both` route's `match` narrow, and put it before a broader browser route |
| The issuer's keys unreachable | Fail closed: a token whose key the check cannot fetch is a 503 `{"error":"unavailable"}`, never an allow and never a 401. A token signed by a key already in the cache still verifies until the cache ends |
| Unknown `kid` values used to hammer the issuer | The refetch is limited for each issuer, and a token that fails the cheap checks (size, shape, `iss`, `typ`) is refused before any fetch |
| A forged `X-Session-Identity` from the caller | The caller's own copy is stripped like any owned header, and the app takes only the one the allow answer sets |
| Residual: a stolen token | It works until it expires, at most `max_ttl` after it was issued (15 minutes by default). Dropping the client or the group at the issuer stops new tokens only. There is no replay store and no introspection. A site that cannot accept 15 minutes lowers the cap |
| Residual: a removed issuer key | Trusted until the provider's cache of the JWKS ends |

### Before a site turns on bearer

1. The issuer's access tokens are JWTs with `iat`, `exp`, `sub`, `aud` and, for groups, a `groups` claim. Their `typ` is `at+jwt`, or the issuer's entry says `bearer.typ: JWT` (sluis v1). No route's `bearer.audience` is a sign-in client.
2. The exchange client for the route exists at the issuer, and its tokens live no longer than the route's `max_ttl`.
3. The route's `bearer.audience` is that client, or the exact resource URL, and it is not the site's sign-in client.
4. The proxy's `headersToExtAuth` (Envoy) names `authorization`, and the proxy's access log does not print it.
5. The proxy sets no CORS policy on the route, or sets one for named origins only.
6. The route's `match` is narrow, and the proxy and the check read the same normalised path.
7. The route to `/.well-known/oauth-protected-resource` exists, and the answer lists the issuers the site means.
8. The catalogue with the `bearer` action is published before the image that emits it.
9. The site runs on Envoy or nginx, not on API Gateway.
10. The conformance suite or the remote runner has run against the site with a good token and with each bad one.

## Consequences

- **The browser path does not change.** The default is `browser`, and a site file without the setting starts and answers as before.
- **A new contract surface:** the site file's `callers` and `bearer` keys, the audit action `bearer` and its two members, the PRM document, the `WWW-Authenticate` header, and `authorization` in the proxy's list. The pull requests that build it need the deployment's review ([AGENTS.md](../../AGENTS.md)) and say what the deployment must change.
- **One new dependency on the issuer's token format:** access tokens that are JWTs with `iat` and a `groups` claim, and a `typ` the site file names (`at+jwt` or `JWT`). An issuer that issues another `typ` cannot serve a bearer route. sluis v1 works with `bearer.typ: JWT`.
- **The check does a signature check per bearer request.** The keys are cached in the process, so there is no network call and no store read per request. A bearer route costs less than a browser route (no session read) and has no logout: only expiry ends a token.
- **Robots and people look alike to the app.** Both arrive as `sub`, `idp` and `groups`. The app that must tell them apart keys on `groups` or on the `sub` the issuer gives a workload.
- **Implementation follows in two pull requests:** the core (the caller mode, the verifier, the answers, the audit action) and then the adapters and the PRM document.

## Records this one amends

None of them is edited here. On acceptance, each Status line gets a pointer to this record, as [CONTRIBUTING.md](../../CONTRIBUTING.md) and the [README](README.md) say for a partial supersession.

| Record | What changes |
| --- | --- |
| [0001](0001-purpose-scope-and-name.md) ("Out of scope", line 25) | The non-goal "authenticating API callers that have no browser" is lifted for a route that asks for it: the caller is authenticated by an issuer's access token, not by a session. session still is no identity provider and holds no API caller's session |
| `docs/design.md` line 24 (section 2), and sections 5, 7, 10, 11 and 13 | The same non-goal row. Section 5 (S8 and the 401 rule), section 10's route table and section 13's threat model gain the caller mode, the bearer rules and the rows above |
| [0003](0003-repository-contents.md) (line 30), and `docs/design.md` line 420 | "The per-API door for API callers" stays outside the repository for callers that need the sluis door. A bearer route is session's own, so the line says "not in the repository, except routes of caller mode `bearer`" |
| [0004](0004-browser-session-contract.md) S8 | On a `bearer` or `both` route the check reads `Authorization` before it strips it. It is still stripped, and the browser's cookies and identity headers are stripped as before. S4 and S5 hold for the browser path only: a bearer request has no redirect and no CSRF check, because it has no cookie |
| [0005](0005-tokens-per-api-and-issuers.md) | "The site ignores a browser-sent `Authorization`" holds on a `browser` route only. On `bearer` and `both` routes the header is a credential, verified as above |
| [0030](0030-lambda-handlers-step-5-choices.md) (and [0011](0011-host-adapter-rules.md), API Gateway) | Not changed. This record adds a limit: no bearer route behind API Gateway in this release, the authorizer refuses such a site file at start |
| [0011](0011-host-adapter-rules.md) and [0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md) | The headers sent to the check gain `authorization` (Envoy `allowed_headers`). The deny answer gains a generic `Headers` field: Envoy gRPC and HTTP carry it (HTTP names `www-authenticate` in `allowed_client_headers`) |
| [0018](0018-nginx-adapter.md) (not on the owner's list; it holds nginx's markers) | nginx carries the `Headers` value in a marker of the check's 401, and sets `WWW-Authenticate` from it |
| [0016](0016-exchange-client-and-identity-header.md) and [0035](0035-the-idp-claim.md) | The identity header's claims may come from a verified access token, not only from a session. `idp` is the site's id of the token's issuer. The header's shape does not change |
| [0034](0034-several-issuers-per-site.md) | Each issuer's entry gains `bearer.typ`, and its verifiers gain a third, for access tokens, from the same provider. `iss` of a bearer picks the issuer. The "session's own issuer for everything after" rule has nothing to say for a bearer: there is no session |
| [0007](0007-policy.md) | The policy input's entities come from the verified token on a bearer request, not from a session item. The shape is the same |
| [0008](0008-audit.md), [0023](0023-audit-emitter.md) and [0036](0036-atoom-0.9.0-and-the-audit-catalogue.md) | One new action `bearer`, two new members of the product object (`client`, `jti`). 0008's list of events gains the bearer refusal. 0023's "a record carries no token" holds: `jti` is the token's name, not the token. The catalogue is published before the release that emits it |

Checked and not amended: [0026](0026-exchange-targets-what-the-issuer-allows.md) (it bears on the open point above, and says nothing that changes), [0002](0002-own-go-service-and-external-authorisation.md) and [0014](0014-authorizer-native-go-handler.md) (the check is still external authorisation; the authorizer's change is the refusal above).

## Roads not taken

| Road | Why not |
| --- | --- |
| Keep the non-goal and leave callers to the Envoy `jwt` filter | A site then has two front doors with two sets of rules, and the app sees two contracts. The filters also cannot share the route policy or the audit |
| A session for a bearer caller (a token exchanged for a cookie) | A robot holds no cookie jar, and a session would add state and a logout to a caller that has neither |
| Introspection at the issuer on every request | A network call per request, and a dependency of every call on the issuer. The cap on `exp - iat` bounds the harm for far less |
| A replay store of `jti` | A durable write per request ([0008](0008-audit.md)). The cap bounds replay |
| A shorter or fixed cap | The route chooses: a site with a slow robot may raise it, a sensitive route may lower it. 15 minutes is the default |
| Accept an ID token or any JWT of the issuer | An ID token is for the client that signed the person in, not for a resource. The audience (an exchange client, never the sign-in client), `nonce` and `at_hash` keep the two apart, and `typ` too where the issuer uses `at+jwt` |
| `at+jwt` only, no setting | sluis v1 emits `typ` `JWT`, so no site on sluis v1 could use a bearer route. A per-issuer setting keeps the strict default |
| A `typ` setting on the route | One issuer issues one kind of access token. The setting belongs to the issuer |
| Verify against any key of any issuer, ignoring `iss` | A token of one issuer would pass at another. `iss` picks the issuer and its keys ([0034](0034-several-issuers-per-site.md)) |
| Let the cookie stand in when the bearer is bad | A bad token would silently become the person's own session. A presented bearer is judged alone |
| Answer CORS preflights in session | A permissive answer is the only way a browser could be made to send a bearer cross-origin. session says nothing, and the proxy owns CORS |
| A redirect for a bearer route's 401 | A robot cannot follow a sign-in page. The 401 and the metadata document are what an MCP client reads |
| Offer bearer on API Gateway | The HTTP API reserves `Authorization`, the cookie identity source skips the function, and the authorizer cannot set `WWW-Authenticate` |
| Put the PRM document under `/_session/` | RFC 9728 clients look at `/.well-known/oauth-protected-resource` when the header is missing. The header could point anywhere, but one well-known path serves both |

## Open

- sluis v1 may later emit `at+jwt` (a change on the sluis side). Then the setting returns to the default and `bearer.typ: JWT` is dropped from that issuer.
- The site-file key names (`callers`, the route's `bearer.audience` and `bearer.max_ttl`, the issuer's `bearer.typ`) and whether a route may name some of the site's issuers only.
- A bearer on a route of mode `exchange` (above). Settled by [0058](0058-agents-and-software-as-callers.md): by delegated exchange, when the route asks for it.
- Whether an accepted bearer is an audit record or a metric (above). Decided on 2026-12-08: a metric at session, and a record where the token is minted ([the decision of that date](#decision-of-2026-12-08-the-accepted-bearer-is-audited-where-it-is-minted)). The opt-in `bearer.audit: accepted` for a foreign issuer stays to be built.
- Whether a path-suffixed PRM document is served for a route whose audience is a resource URL of this site (RFC 9728, section 3.1). The first release serves the one document of the origin. Settled by [0058](0058-agents-and-software-as-callers.md): it is served.
- Whether the caller kind (person or robot) joins the Cedar input as a context attribute.
