# 0049. CSRF by origin alone on a route whose upstream has its own forms: the route setting `csrf: same-origin`

Status: accepted, 2026-12-15 (maintainer decision, 2026-12-15: the decision as written; the points under Open are the code owner's when the code is written)
Date: 2026-12-15

Lets a route put an upstream behind session when that upstream serves its own browser forms and protects them itself. Today every request on the cookie path is held to S5, and a plain HTML form cannot satisfy it. This record adds one setting on a route that drops the custom header and keeps the origin checks. It changes no code. The numbers 0046 and 0047 are taken by open pull requests, and 0048 is reserved, so this record is 0049.

A route that does not set it behaves exactly as before.

## Context

S5 ([0004](0004-browser-session-contract.md)) refuses a state-changing request on the cookie path unless it carries `X-Requested-With: XMLHttpRequest` ([0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md)), and its `Origin` and `Sec-Fetch-Site` say it came from the site's own pages. `Core.CSRFOK` in `core/check.go` is that rule, and the check applies it to every cookie request that is not a safe method (`core/check.go`, before the session is loaded). There is no per-route way out.

A plain HTML form cannot send a custom header. Script can, so S5 suits an application written for session, which calls its API with the browser helper. It does not suit an upstream that serves its own pages with forms in them and guards those forms with its own CSRF measures (a hidden token, a cookie, a state parameter). The motivating case is an OpenID provider such as Keycloak: its login, passkey and required-action pages post forms to its login-actions endpoint.

The owner decided on 2026-12-15 that a group's central login realms are gated as a whole prefix on a test installation, so that only people with a session reach them. With S5 as it is, every one of those form posts is a 403 `csrf`, and the realm cannot be used.

## Decision

A route has a new optional setting, `csrf`, with two values.

| Value | The rule on the cookie path |
| --- | --- |
| `header` (the default) | S5 as it is: the header, and the origin checks |
| `same-origin` | The origin checks of S5 alone: no `X-Requested-With` is needed |

### What `same-origin` keeps and what it drops

For a state-changing request (any method that is not GET, HEAD or OPTIONS) on the cookie path of a `same-origin` route:

| Part of `CSRFOK` | On a `same-origin` route |
| --- | --- |
| `X-Requested-With: XMLHttpRequest` | Dropped. Not read |
| `Sec-Fetch-Site`, when present, must be `same-origin` | Kept. `same-site`, `cross-site` and `none` are refused |
| `Origin`, when present, must equal `https://<the site's host>` | Kept. The scheme, host and port must all match, so a sibling subdomain (same-site, cross-origin) is refused, and so is `Origin: null` |
| With no `Origin`, `Sec-Fetch-Site` must be present and `same-origin` | Kept. A request with neither header is refused |

So a cross-site form is refused, a cross-origin `fetch` is refused, and a form from a page of another host of the same registrable domain is refused. Only a form posted from a page of the site itself passes.

### Where it applies

- The cookie path only. The bearer path has no CSRF check and is unchanged (`core/bearer.go`, `bearerCheck`: a bearer is no ambient credential).
- Safe methods are unchanged. Navigations are unchanged (the sign-in redirect still follows `IsNavigation`).
- Per route, never for a site. The setting is on a row of the route table, in the site file, as `csrf: same-origin` beside `callers` and `unauthenticated`. A route without it is `header`.
- It is accepted on the modes `session`, `exchange` and `identity-header`. It is refused at start on a route of mode `public` (there is no session to protect) and on a route whose `callers` is `bearer` (it has no cookie path). A value other than `header` and `same-origin` is refused, as a bad `callers` is.
- It is never a setting of session's own paths. Those are under `/_session/`, which no route may match ([0004](0004-browser-session-contract.md), `Rules.Validate`), and `POST /_session/logout` keeps the header rule: `Handler.Logout` calls `CSRFOK` itself, and `CSRFOK` is not changed. Logout is called by the browser helper, which sends the header, so it loses nothing by staying strict.
- The denied event, its reason `csrf`, the 403 body and the metrics are the same: a refusal on a `same-origin` route is the same refusal, for fewer causes.

## Threat model

| Threat | Answer |
| --- | --- |
| A cross-site page posts a form to the route | Refused. `Sec-Fetch-Site` is `cross-site`, or `Origin` is not the site's. The session cookie is also `SameSite=Lax`, so a browser does not send it on a cross-site POST at all |
| A page of a sibling host (same-site) posts a form | Refused. The origin differs, and `Sec-Fetch-Site` is `same-site`. Same-site is no more trusted than cross-site here |
| A cross-origin `fetch` or XHR | Refused for the same reasons. It also needs a CORS preflight, and session never answers one with an allow |
| A client that sends neither `Origin` nor `Sec-Fetch-Site` | Refused. An old browser that sends `Origin` on a POST passes only when the origin is right |
| Residual: a same-origin attacker (script injected into an upstream page, or a page that lets the attacker write HTML) posts a form with no header | Passes. The custom header was the defence in depth against exactly this: script of the site can send it, but an injected HTML form cannot. On a `same-origin` route that defence is gone. The attacker is already inside the upstream's own trust, and the upstream's own CSRF measures are what the route relies on. A site that cannot accept this leaves the route on `header` |
| Residual: the upstream's own CSRF measures are weak or absent | session adds no protection beyond the origin check. The route is for an upstream that has its own, and the site's owner states so by setting it |
| A route that sets it by mistake | One row, and one site file. The default is the strict rule, and the setting is never inherited by another route |

## Consequences

- Contracts that change, which need the deployment's review ([AGENTS.md](../../AGENTS.md)): the site file gains one optional key on a route (`internal/site/site.go`, `core.Route`, design section 10, `examples/site.yaml`). A site file without it behaves as before. The audit catalogue, the start-up flags, the store layout and the wire do not change.
- The check applies `CSRFOK` with the route's setting in place of `CSRFOK` alone on the cookie path. The conformance suite gets a scenario with three cases on a `same-origin` route and its default twin: a same-origin plain form POST without the header passes; a cross-site form POST is refused; and the same same-origin POST on a route that keeps the default is refused with 403 `csrf`. A fourth case, a POST with neither `Origin` nor `Sec-Fetch-Site`, is refused on both.
- Release: it ships in a minor after the one in preparation. This record is the decision, and it changes no code.

## Roads not taken

| Road | Why not |
| --- | --- |
| Skip S5 on the route entirely | It would also drop the origin checks, and a cross-site form would then ride the cookie. The cookie is `SameSite=Lax`, and that would be the only layer left. The origin checks cost a plain form nothing |
| An allow-list of paths that skip the header (such as the provider's login-actions endpoint) | It ties session's site file to the internal paths of one upstream, which change between its versions, and each change would be a missed form post found by a person. The route is the unit the site file already has |
| Leave the upstream ungated for POST, and gate only GET | The owner chose the whole prefix: nobody without a session reaches any page of the realms. Gating GET only leaves the forms open to anyone who can reach the host |
| A site-wide switch | The strict rule is right for every application written for session. A switch for the site would loosen all of them for one upstream |
| Let the route name the header it wants, or accept any non-empty value | A form cannot send any header. It would be the same problem with more settings |
| Accept `same-site` as well | A sibling subdomain is often a different team's, and same-site is the case S5 already refuses |

## Open

Decided by the code owner, 2026-12-16, with the code:

- The value is a named mode, `csrf: header | same-origin`, as the Decision says, and not a boolean (`csrf_header: false`). The named mode leaves room for a third value and reads better in the site file. A boolean spelling is refused at load.
- The design (section 10 and the S5 row) and the migration guide for Envoy Gateway's OIDC filter carry a short note on the setting, and `examples/site.yaml` a commented route. The generator `session from-securitypolicy` never writes the key: Envoy Gateway's own `csrf` is not carried, and the setting is the site owner's choice.
