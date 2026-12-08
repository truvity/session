# 0043. The level-1 drop-in for Envoy Gateway's OIDC filter: the generator `session from-securitypolicy`, and the keys of the small settings

Status: proposed, 2026-12-08 (the code of record 0041, decision 4; the maintainer's review is open)
Date: 2026-12-08

[Record 0041](0041-session-as-the-single-login-component.md) (a pull request still open when this was written, now merged) decides that "drop-in" for Envoy Gateway's `oidc` filter means level 1: a generator, plus the small settings it needs, with the tokens never in cookies. It leaves two things to the code: the name of the generator and the key names of the settings. This record fixes both, and lists what is built and what stays open. It changes no decision of 0041, 0040 or 0005, and it is the only record this change adds.

## Amendment of 2026-12-08: the generator writes verify-only issuers

Added after the first version of this record. Where the text below says that a `jwt` provider becomes an entry with a login client, or that verify-only issuers are not built, read it with this section; the places that said so are reworded.

- **What changes.** `session from-securitypolicy` writes a verify-only issuer (`login: false`) for a `jwt` provider whose issuer the policy's `oidc` section does not name, as [the amendment of 0040 of 2026-12-08](0040-bearer-callers-beside-browsers.md#amendment-of-2026-12-08-verify-only-issuers-the-audience-list-and-what-is-on-master) and [0041](0041-session-as-the-single-login-component.md) decide. The entry has an `id`, an `issuer` and `bearer` settings, and none of `client`, `scopes`, `label`, `resources` and `endpoints`, which the site file refuses on it (`internal/site/site.go`). A `jwt` provider whose issuer is the `oidc` issuer stays one login entry, as before.
- **The output changes for existing inputs.** A policy with a `jwt` provider of a foreign issuer got an entry with a login client (the `oidc` client's id, `--client-id`, or `session-<site>`), a label and `scopes: [openid]`, and a block for it in `client-registration.txt`. It now gets the verify-only entry and no block. A policy with `jwt` alone, which got such entries for every provider, now has no login issuer at all: a site of bearer routes with no client, no sign-in and no client-assertion ring. Its `client-registration.txt` and `report.md` say that there is nothing to register and name no key set, and `--client-id` is reported as not used.
- **What does not change.** The rule for who is a login issuer is the one of 0041: only the `oidc` filter's issuer signs people in. A policy with `oidc` alone, and one whose `jwt` providers all name the `oidc` issuer, give the same files as before.
- **Where.** `internal/egcompat/generate.go` (`plan.jwt`), the site file in `internal/egcompat/emit.go`; the golden cases `oidc-foreign-jwt` and `jwt-only` under `internal/egcompat/testdata`.

## Context

- 0041 (the section "The drop-in for Envoy Gateway's OIDC filter is level 1") names what the generator reads and writes: a site file, an `extAuth` policy with `headersToExtAuth`, the HTTPRoute of `/_session/` and of the protected resource metadata, the client registration text, and one line for every field it could not carry over. It says that a field of level 2 is never guessed at.
- 0041 lists eight small settings. The generator needs five of them that the site file lacks: `resources`, a post-logout redirect, endpoint overrides, a header matcher for the redirect, and an audience list on a bearer route. The other three (an address override for the issuer, a default token lifetime, a key-set URI override and a local key set) are not needed to write a site file that runs: the report names each as open.
- The design-owner defaults of 0041 hold and are built as they are: only `/_session/` paths (no `/oauth2/callback` alias, no `/logout` alias), `forwardAccessToken` never offered, no client secret (`private_key_jwt` only), and, since the amendment of 2026-12-08 above, a `jwt` provider that is no login issuer becomes a verify-only issuer (`login: false`), as [the amendment of 0040 of 2026-12-08](0040-bearer-callers-beside-browsers.md#amendment-of-2026-12-08-verify-only-issuers-the-audience-list-and-what-is-on-master) describes them.

## Decision

### The generator

`session from-securitypolicy [--out-dir DIR] [--name POLICY] [--site NAME] [--host HOST] [--client-id ID] [--session-service NAME] FILE...` reads YAML files (or standard input, `-`) that hold one Envoy Gateway `SecurityPolicy` with `oidc` and/or `jwt`, and its `HTTPRoute` when it is given. It reads files only: no cluster, no issuer, no network. It writes, in `--out-dir` or to standard output:

| File | Content |
| --- | --- |
| `site.yaml` | The site file. It passes `session check`: the generator runs the same check on what it made and refuses to write a file that fails it |
| `extauth-securitypolicy.yaml` | The `SecurityPolicy` of the same name and targets with `extAuth` (gRPC to session's check, `failOpen: false`) and `headersToExtAuth`: `cookie`, `accept`, `sec-fetch-mode`, `sec-fetch-site`, `origin`, `x-requested-with`, `authorization` for a site with a bearer route, and the headers that a `deny_redirect` matcher reads. Its `cors` is kept as written |
| `session-routes.yaml` | The `HTTPRoute` of `/_session/`, and of `/.well-known/oauth-protected-resource` when a route takes a bearer, with no `SecurityPolicy` |
| `client-registration.txt` | For each issuer: the redirect URI, the post-logout redirect URI, the back-channel logout URI, the JWKS URL, and `private_key_jwt` |
| `report.md` | One line for every field of the policy, with its outcome and the record that explains it |

It reads the manifests as plain YAML, not through Envoy Gateway's Go API types: those pull in Kubernetes' client libraries, which session does not carry, and a map lets the generator name every field it does not know, which a typed struct would drop silently. One run makes one site; a file with several policies needs `--name`, and several sites in one installation wait for 0039.

### The outcome of each field

Every line of the report has one outcome: **carried** (the same setting, the same behaviour a person sees), **mapped** (carried, with a difference the line states), **not carried** (nothing of session answers it, with the reason), **refused** (level 2), **open** (a setting 0041 lists that is not built), or a **note** (a default the generator chose). The table of the migration page, [migrating from Envoy Gateway's OIDC filter](../migrating-from-envoy-gateway-oidc.md), gives the outcome of each field.

- `oidc` and `jwt` meet as 0041 says: `oidc` alone is `callers: browser`; `jwt` alone is `callers: bearer`; `oidc` with `passThroughAuthHeader: true` and `jwt` is `callers: both`. `oidc` with `jwt` and no `passThroughAuthHeader` is `browser`, because Envoy Gateway's filter still wants its own cookie then, and the report says that the jwt providers are not carried.
- `denyRedirect` is the route's unauthenticated behaviour. The routes of an `oidc` policy are written with `unauthenticated: redirect`, because Envoy Gateway redirects every unauthenticated request, and the matchers of `denyRedirect` turn a matching request into the 401 with the login address.
- `forwardIDToken` and `claimToHeaders` make the route mode `identity-header`; without them it is `session`.
- An issuer is a login issuer when the policy's `oidc` section signs people in through it. A `jwt` provider whose issuer is the `oidc` issuer stays that one entry, which signs people in and verifies bearers. A `jwt` provider whose issuer no `oidc` provider names becomes a verify-only entry: `login: false`, an `id`, an `issuer` and `bearer` settings, and no `client`, `scopes`, `label`, `resources` or `endpoints`. A policy with `jwt` and no `oidc` has no login issuer, so every issuer is verify-only, and its routes take a bearer only. The report says so, and the registration text has nothing to register for such an issuer. A provider with no `issuer` is left out: session finds the issuer by the token's `iss`.
- When no audience can be carried (Envoy Gateway checks none when a provider names none, and session needs one), the route's audience is the site's own origin, which is the `resource` of the protected resource metadata. The report says so.
- A path of the HTTPRoute becomes a route of the site file. The Gateway API's `PathPrefix /app` matches `/app` and `/app/...` and not `/apple`, so it becomes the exact route `/app` and the prefix route `/app/`. A regular-expression path, a path under `/_session/`, and a match on a header, a query parameter or the method are not carried, and the report says so.

### The key names of the small settings

All five are built; each is optional, and a site file that does not use one is unchanged.

| Setting | Site file | Behaviour |
| --- | --- | --- |
| Resource indicators (RFC 8707) | `issuers[].resources`: a list of at most 8 `https` URLs with no fragment | Sent as one `resource` parameter each on the authorization request (in the pushed request, with PAR) and on the redeeming of the code. The refresh and the exchange name none: RFC 8707 lets a refresh keep the resources of the grant |
| Endpoint overrides | `issuers[].endpoints`: `authorization`, `token` and `end_session`, each an `https` URL | Replace the endpoint of the same name from the issuer's discovery document, which is still read at start (its keys, its PAR endpoint, its revocation endpoint). An endpoint left out is the discovery's |
| Post-logout redirect | `signin.post_logout_redirect`: a path of the site, an `https` URL, or `none` | The `post_logout_redirect_uri` of the end-session request, and where the browser lands when the issuer has no end-session endpoint. `none` sends no `post_logout_redirect_uri`. Unset is the site's root, as before. The address must be registered at the issuer for the client |
| A header matcher beside `unauthenticated` | `routes[].deny_redirect.headers`: a list of at most 16 of `{name, exact\|prefix\|suffix\|regex}` | A request that would be sent to sign in (a navigation on the default, every request on `unauthenticated: redirect`) and one of whose headers matches gets the 401 with the login address. The name is matched without regard to case, the value with it. `regex` is RE2 and must match the whole value, as Envoy's does. Refused on a `public` route, a `401` route and a `bearer` route, which never redirect. The headers a matcher reads must be among the proxy's `headersToExtAuth` |
| An audience list on a bearer route | `routes[].bearer.audiences`: a list of at most 8 | The token's `aud` must contain one of them, exactly, each checked as `audience` is (an exchange client, or an exact `https` URL, never a sign-in client). `audience` and `audiences` are two forms of one setting: exactly one is set |

### Not built, and open

- An address override for the issuer (`provider.backendCluster`), a default lifetime for an exchanged token (`defaultTokenTTL`), a key-set URI override and a local key set (`jwt.providers[].remoteJWKS.uri`, `localJWKS`): 0041 lists them as small; the generator names each as open when a policy uses it.
- The audience of one provider paired with that provider: session has one list for a route, so a token of one issuer with another provider's audience passes. A per-issuer audience is not asked for by 0041.
- A conformance scenario that runs the generated files through Envoy Gateway: the suite runs plain Envoy only, and so does this change.
- Several policies in one run, written as several sites: 0039.

## Consequences

- Contracts that change, which need the deployment's review ([AGENTS.md](../../AGENTS.md)): the site file (five new optional keys, `internal/site/`, design section 10, `examples/site.yaml`) and the commands (`from-securitypolicy`, `cmd/session/main.go`). The start-up flags, the audit catalogue, the images, the identity header and the keys are untouched.
- Not breaking: a site file without the new keys behaves as before. The audience check's error message for a bad bearer audience now says "bearer audience" in place of "bearer.audience".
- The generator is a convenience for a person to review, not a promise that its output is correct for an installation: it writes what it can carry and says what it cannot. The migration still needs the client registered again, `X-Requested-With` on state-changing calls, and apps moved off the sign-in token.

## Roads not taken

| Option | Why not |
| --- | --- |
| Envoy Gateway's Go API types for the input | They pull in Kubernetes' client libraries, session's `go.mod` has none, and a typed struct drops a field of a later version without a word |
| A cluster read (`kubectl get`) | Files are enough, reviewable and testable offline; a cluster read needs a credential this tool has no business holding |
| An alias route for `/oauth2/callback`, a `/logout` alias | 0041's default: the client is registered again anyway, and 0004 keeps one prefix |
| Writing `forwardAccessToken` as a route mode | 0041's default: one token valid on every API is what the per-audience tokens replace |
| A site-file key for each of the three open settings | 0041 marks them small, not asked for by the generator's output, and each is a contract change of its own |
