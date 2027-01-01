# Settings of a site

For the person who writes a site's configuration. A site has one YAML file, the **site file**. It names the site's host, the issuers that may sign people in, and the route table.

- [examples/site.yaml](../examples/site.yaml) is the full example, with comments.
- `session check --site FILE` validates a file. The decoding is strict: an unknown key, a duplicate key, a second document or a value the check cannot serve is refused, and every problem is named.
- session reads the file through the `source` port as the document `site` (the file `site.jws`), and the policy bundle as `policy-bundle` (`policy-bundle.jws`). Nothing is signed: the file is plain YAML ([sites](sites.md#the-site-file-is-plain-yaml)). On Lambda the site file and the policy bundle are the configuration layer ([0012](decisions/0012-lambda.md)).
- Which store and key drivers run, and where the security-audit records go (`--audit-socket`, `--audit-nats`, `--audit-sqs` or `--audit-stdout`, [0024](decisions/0024-audit-transport-is-an-explicit-switch.md)), is a start-up setting, not part of the site file. So is the driver that holds the client's key. All flags: [the command line](reference/cli.md).
- One installation can serve several sites, each with its own file: [several sites](sites.md#how-one-installation-serves-several-sites).

## Example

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

## The keys of the file

| Key | What it holds |
| --- | --- |
| `site` | The site's name: 1 to 32 lower-case letters, digits and `-`, with no `-` at the start or end |
| `host` | The host the site answers on, with the port when it is not 443 |
| `issuers` | One issuer or more ([below](#issuers)) |
| `signin` | Settings of the sign-in page and of the sign-out ([below](#the-sign-in-and-the-session)) |
| `session` | The lifetimes of a session ([below](#the-sign-in-and-the-session)) |
| `policy` | The route policy, optional ([below](#policy)) |
| `error_page` | The name of a document of the source port: the HTML page a navigation gets when an exchange is refused ([0016](decisions/0016-exchange-client-and-identity-header.md)) |
| `email_header` | A plain header with the person's email, off by default ([below](#email-header)) |
| `routes` | The route table ([below](#routes)) |

## Issuers

A site has one issuer or more ([0034](decisions/0034-several-issuers-per-site.md)). With one issuer there is no sign-in page. The top-level `issuer`, `client` and `scopes` of before are refused.

| Key of an issuer | What it holds |
| --- | --- |
| `id` | 1 to 32 lower-case letters, digits and `-`, with no `-` at the start or end, unique in the site. It is the value of `?issuer=<id>` |
| `label` | Required for an issuer that people sign in at, at most 64 characters. The sign-in page shows "Sign in with &lt;label&gt;" |
| `issuer` | The issuer identifier: an `https` URL, unique. Its discovery document is read at start. It must offer PAR, unless the client's `par` is `unavailable` |
| `client.id`, `client.auth` | The site's client at this issuer. `auth` is `private_key_jwt`. The key is the key port's purpose `client-assertion`, one key for every issuer, held by a start-up key driver |
| `client.par` | `required` (the default), or `unavailable` for an issuer with no PAR endpoint, such as sluis v1. With `unavailable` the authorization request goes on the browser's URL. It is refused at start when the issuer's discovery offers PAR ([0033](decisions/0033-sluis-v1-as-an-issuer.md)) |
| `scopes` | With `openid` |
| `resources` | Optional. Up to 8 `https` URLs, sent as `resource=` (RFC 8707) on the authorization request and on the redeeming of the code ([0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) |
| `endpoints` | Optional. `authorization`, `token` and `end_session`: they replace the endpoints of the discovery document, which is still read at start (0043) |
| `bearer` | Optional. How this issuer's access tokens look on a route that takes a bearer ([below](#routes-that-take-a-bearer)) |
| `login` | `false` makes the issuer verify-only ([below](#verify-only-issuers)) |

### Verify-only issuers

`login: false` ([0040](decisions/0040-bearer-callers-beside-browsers.md), as amended by [0041](decisions/0041-session-as-the-single-login-component.md)). Such an issuer only vouches for bearer tokens. An example is the issuer of a fleet of robots whose people sign in elsewhere.

**The entry** has an `id`, an `issuer` and the `bearer` settings (`bearer.typ` applies as for any issuer). It has no `client`, `scopes`, `label`, `resources` or `endpoints`: the site file is refused when it has one of them with `login: false`. The site's `signin` settings are still allowed. The `issuer` is an `https` URL, unique as any issuer. Its discovery document is read at start for its `jwks_uri`, and that is all that is read of it: no PAR, no ID token verifier, no client assertion.

**The site has no client at it.** So:

- it is not on the sign-in page;
- `?issuer=<id>` and a remembered choice never name it;
- it never signs a session in;
- a session record that names it is no session (this can happen when the issuer was a login issuer before the file changed).

A token's `iss` may name it on a route that takes a bearer. Its id is the `idp` of the identity header. The protected resource metadata lists it in `authorization_servers` with the others.

**A site where nobody can sign in.** A site file with no issuer that can log people in is refused at start when a route that is not `public` has `callers` `browser` (also by default) or `both`. Such a site has routes for `bearer` callers and public routes only:

- its sign-in paths answer 404;
- it makes no client assertion: the token block has no ring for `client-assertion`;
- `/_session/jwks` holds the identity header's keys alone, and `session ring show` lists no such ring.

The one key slot of a site is the anchor key, `client-assertion-a`, of a site named by `--anchor-client-assertion`; naming a verify-only site there is refused. `session purposes --site-file` declares the same to a key driver. The client assertion's key is one for the site, never one for each issuer. So a verify-only issuer beside a login issuer changes no key.

## The sign-in and the session

| Key | What it does |
| --- | --- |
| `signin.remember_choice` | A duration, off when unset. When set on a site of several issuers, the issuer a person signed in with is kept in the cookie `__Host-<site>-issuer` for that long. A login that names no issuer then goes to it without the page |
| `signin.post_logout_redirect` | Where the issuer sends the browser after its end-session: a path of the site, an `https` URL, or `none` for no `post_logout_redirect_uri`. Unset is the site's root ([0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) |
| `session.idle` | The idle lifetime. The default is 30 minutes |
| `session.max` | The maximum lifetime. The default is 8 hours |
| `session.refresh_every_route` | Off by default. `true` refreshes the sign-in token when it ends on every route with a session, not only on an exchange route. So a person the issuer no longer accepts loses access then ([0061](decisions/0061-a-site-may-refresh-the-sign-in-on-every-route.md)), and a change of the person's groups counts then, if the issuer answers a refresh with a new ID token ([0082](decisions/0082-the-groups-follow-the-id-token-of-a-refresh.md)). While the issuer fails a refresh for a while (429, 5xx, no answer), requests go on with the old token until it ends, then 503 ([0083](decisions/0083-a-temporary-failure-of-a-refresh.md)). On a site that uses groups, [test the issuer](#test-an-issuer-before-a-refresh-counts) first |
| `session.persistent_cookie` | Off by default. Gives the session cookie an end date ([0062](decisions/0062-a-site-may-give-the-session-cookie-an-end-date.md)) |

### Test an issuer before a refresh counts

A refreshed ID token without `groups` takes the person's groups away. So before you switch on `session.refresh_every_route`, or a route of mode `exchange`, for a site whose policy or identity header uses groups, test the issuer. Once for each issuer, with a client set up as the site's own is, on a test site that nobody else uses (other people raise the counters below too):

1. Take a test person who is in at least one group, and a test site with `session.refresh_every_route: true`. An access token lifetime of a few minutes keeps the wait short; keep it shorter than `session.idle`, or the session ends first.
2. Sign in as that person, open `/_session/whoami` and note `groups`.
3. To test a removal too, the person needs at least two groups: take them out of one at the issuer now.
4. Wait until the access token is due: its lifetime less 30 seconds after the sign-in. When the issuer names no lifetime, session takes 5 minutes.
5. Note `session_refreshes_total` and `session_signins_total`, both with `outcome="ok"`, for the site ([metrics](telemetry.md), summed over the replicas). Then load one page on a route that reads the session (`/_session/whoami` never refreshes), and read both again.
6. Go on only if the refreshes rose **and** the sign-ins did not, and the page did not answer 503. A page that loads is not enough: session may have let it pass on the old token. Then open `/_session/whoami` again and read `groups`. It must answer without a new sign-in: a 401 there means that the session ended.

Otherwise nothing is tested, whatever whoami shows:

| What you see | What it means |
| --- | --- |
| `session_refreshes_total` with `outcome="error"` rose | The refresh failed, and the old groups stay. After a 429, a 5xx or no answer, the page still loads while the old access token has not ended, and answers 503 after that ([0083](decisions/0083-a-temporary-failure-of-a-refresh.md)). Another failure is a 503 at once. Wait at least 10 seconds and load the page again |
| `session_refreshes_total` with `outcome="refused"` rose, and the page answered 503 | The issuer refused the refresh. The old groups stay |
| The page answered 503 although `outcome="ok"` rose | Something failed after the issuer's answer, such as the store: the new groups may not be stored |
| No count of the refreshes rose | No refresh was made: the token was not due yet, session pauses the refresh after a failed one (at most 10 seconds), or session failed before it asked the issuer, for example at the store |
| `session_refreshes_total` with `outcome="ended"` rose | The issuer no longer takes the refresh token, and the session ended |
| `session_signins_total` with `outcome="ok"` rose | The session ended and the browser signed in again, perhaps without asking you. The groups are those of the new sign-in |
| A failed `session.refresh` in the audit records with the reason `no_refresh_token` | The issuer gave no refresh token, and the session ended. No refresh is counted |
| The same with the reason `id_token_subject` | The new ID token named another person or issuer, and the session ended. The refresh is still counted as `ok` |

After a test that counts:

| `groups` now | What it means |
| --- | --- |
| None | The issuer must put `groups` into the ID token at a refresh as at a sign-in |
| As noted in step 2 | A refresh does not take groups away. After step 3 it also means that a removal does not count: the issuer sent no new ID token, or one with the old groups |
| Without the group of step 3, the others there | A refresh keeps the groups, and a removal counts |
| Any other set | The ID token of a refresh carries other groups than that of the sign-in: make the issuer put the same ones into both, and test again |

Look at the audit records too. A failed `session.refresh` with the reason `id_token` means that session did not take the new ID token. It kept the old groups, unless only `auth_time` differed, so unchanged groups prove nothing: find the cause ([what is checked](policy.md#what-a-decision-reads)) and test again.

## Policy

`policy.document` is the name of the plain Cedar bundle document of the source port: a JSON object of a schema and the policies, with no signature and no key ([0051](decisions/0051-no-configuration-is-signed.md)). `policy.bundle` and `policy.verify_key`, the keys of the signed bundle, are refused. Without a policy, the route table decides alone. What a policy can read, and how it is loaded: [Policy](policy.md).

## Routes

Routes are matched in order. The first match wins. A path that matches no route is a 404 `no_route`. A route matches by `prefix` or `exact` path, and may have a `name`, which a policy uses.

The limits:

- A site has at least one route.
- Each route has exactly one of `prefix` and `exact`. It starts with `/`, and is never under `/_session/`.
- Route names are unique. A route with no `name` is named by its path.
- `session.idle` is at most `session.max`.

The check matches on the normalised path, and the host proxy must route on the same normalised path ([threat model](design.md#13-threat-model-summary)).

### Route modes

A route of mode `exchange` must name its `audience`. The modes `public` and `session` take none.

| `mode` | The allow answer carries |
| --- | --- |
| `public` | Nothing. No session is needed |
| `session` | Only that the session is valid, plus the cookie-stripped `Cookie` header |
| `exchange` | `Authorization: Bearer` with the token for the audience (`X-Session-Token` on the API Gateway HTTP API). [How the exchange works](design.md#7-per-api-tokens-rfc-8693) |
| `identity-header` | A signed identity header, `X-Session-Identity`. The route's optional `audience` is its `aud`. [What the app checks](apps.md#the-identity-header) |

`unauthenticated` says what a route answers without a session, `redirect` or `"401"`: [the defaults](design.md#53-unauthenticated-requests).

### Who may call a route

| `callers` | Who is let in | The cookie | `Authorization` |
| --- | --- | --- | --- |
| `browser` (the default) | A person with a session | Read | Ignored and stripped |
| `bearer` | A caller with an access token of one of the site's issuers | Never read | Read, verified, stripped |
| `both` | Either | Read only when no bearer is presented | Read, verified, stripped |

A route of mode `public` takes no caller mode other than `browser`. A route of mode `exchange` takes a bearer only with `bearer.delegation: true`. `session authorizer` (API Gateway) refuses a site file with a `bearer` or `both` route.

### Routes that take a bearer

What session checks in a token, and what it answers: [bearer callers](design.md#54-bearer-callers). To let an AI agent call a site, start with [agents](agents.md). The records are [0040](decisions/0040-bearer-callers-beside-browsers.md) and [0058](decisions/0058-agents-and-software-as-callers.md).

| Key of the route | What it holds |
| --- | --- |
| `bearer.audience` | The token's `aud` must contain it exactly. It is a declared exchange client of the issuer, or the exact `https` resource URL. The site file is refused when it equals the `client.id` of any of the site's issuers |
| `bearer.audiences` | Instead of `audience`: a list of at most 8, of which the token's `aud` must contain one ([0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)) |
| `bearer.max_ttl` | The cap on `exp - iat`: at most `15m`, which is the default |
| `bearer.clients` | Optional: at most 64 exact client ids, the only clients whose tokens the route takes |
| `bearer.issuers` | Optional: only these of the site's issuers |
| `bearer.scopes` | Optional: at most 16, advertised as `scopes_supported` and as the challenge's `scope`, and never checked |
| `bearer.delegation` | `true` lets a route of mode `exchange` take a bearer |

| Key of an issuer | What it holds |
| --- | --- |
| `bearer.typ` | The `typ` of its access tokens: `at+jwt` (RFC 9068, the default) or `JWT` (sluis v1) |
| `bearer.audit` | `accepted` writes an audit record for each accepted bearer of that issuer. Unset, the default, writes none. Any other value is refused when the file is loaded |

The token's signature is checked against the issuer's key set, its `iss` must be one of the site's issuers, and an ID token (a `nonce` or an `at_hash`) is refused. A presented bearer is judged alone: a bad one is a 401 with `WWW-Authenticate: Bearer resource_metadata="<the site's /.well-known/oauth-protected-resource>"` and `error="invalid_token"`, never a redirect and never a fall back to the cookie.

### The challenge and the resource metadata

The host adapters carry that challenge:

| Adapter | How |
| --- | --- |
| Envoy gRPC | The decision's `Headers` go on the denied response |
| Envoy HTTP | They are set on the check's answer, and the proxy's `allowed_client_headers` names `www-authenticate` |
| nginx | The value travels in the marker `X-Session-WWW-Authenticate` of the check's 401, and `@session_answer` sets `WWW-Authenticate` from it |

The proxy sends `authorization` to the check (Envoy's `allowed_headers`, Envoy Gateway's `headersToExtAuth`; nginx sends every header).

For an audience such as `https://<host>/mcp` the metadata is at `/.well-known/oauth-protected-resource/mcp`, its `resource` is that URL, and the route's challenge names it.

session serves the protected resource metadata of RFC 9728 at `/.well-known/oauth-protected-resource` on its sign-in listener, only for a site with a route that takes a bearer. It holds the site's origin as `resource`, the identifiers of the site's issuers as `authorization_servers`, and `["header"]` as `bearer_methods_supported`. A bearer audience that is an `https` URL of the site's host with a path has one more document, at that path after the well-known one, with the audience as `resource` ([0058](decisions/0058-agents-and-software-as-callers.md)).

The proxy routes the well-known path and every path under it to session without a check, as it routes `/_session/`. session emits no `Access-Control-*` header, on that document or anywhere. A site that wants browser pages to read it sets CORS at the proxy for named origins.

### A 401 instead of a redirect

A route that redirects an unauthenticated navigation (the default) or every unauthenticated request (`unauthenticated: redirect`) may name `deny_redirect.headers`: up to 16 header matchers, each with a `name` and one of `exact`, `prefix`, `suffix` or `regex` (RE2, the whole value). Any one that matches makes the answer the 401 with the login address instead. This is Envoy Gateway's `oidc.denyRedirect` ([0043](decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)). The proxy must send the headers they read to the check. [Migrating from Envoy Gateway's OIDC filter](migrating-from-envoy-gateway-oidc.md) says how `session from-securitypolicy` writes these from a policy.

### The CSRF rule of a route

A route may name `csrf`, its CSRF rule on the cookie path ([0049](decisions/0049-csrf-by-origin-alone-on-a-route-whose-upstream-has-its-own-forms.md)):

- `header` (the default, also when the key is left out) is rule [S5](design.md#5-behaviour-contract) as it is.
- `same-origin` keeps the `Origin` and `Sec-Fetch-Site` checks of S5 and drops the `X-Requested-With` header. Then a plain HTML form of the site's own pages can post to an upstream that serves its own forms and protects them itself (a hidden token, a cookie, a state parameter).

**What passes on a `same-origin` route.** A state-changing request passes when `Sec-Fetch-Site`, if present, is `same-origin`, and `Origin`, if present, is exactly `https://<host>`. A sibling host, `null` and a plain `http` origin are refused. With no `Origin`, `Sec-Fetch-Site: same-origin` is needed. A request with neither header is refused. The refusal is the same 403 `csrf`.

Nothing else changes: safe methods, navigations, the bearer path and `/_session/logout` (which keeps the header rule) are as before.

**What the route gives up** is the header's defence against a form injected into an upstream page of the site itself. So set it only on a route whose upstream has CSRF measures of its own.

It is accepted on routes of mode `session`, `exchange` and `identity-header`. It is refused at load on a `public` route and on one whose `callers` is `bearer`. Any value but `header` and `same-origin` is refused.

## Email header

`email_header` ([0057](decisions/0057-an-unsigned-email-header.md)) names a plain request header, such as `x-auth-request-email`, that carries the signed-in person's email to an app that cannot verify the identity header. It is off by default.

The name is in lower case, starts with `x-` and has at most 64 characters. A header of the proxy or of session is refused.

**The header is not signed, so the app must be reachable only through the proxy.**

- A person with no email gets no header.
- A caller's own header is removed on every allow answer of every site, public routes included.
- The proxy has to pass it. In Envoy's HTTP mode the name is in `allowed_upstream_headers`, or a caller's own value reaches the app. nginx sets it in every protected location.

What the app receives: [the email header](apps.md#the-email-header).
