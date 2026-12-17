# 0041. session as the single login component: browsers and bearer callers, on atoom, on every shape, with several sites, and a level-1 drop-in for Envoy Gateway's OIDC filter

Status: accepted, 2026-12-08 (the owner's decisions of 2026-12-08, 1 to 5 below; the choices marked "default" are the design owner's and the owner may overturn each)
Date: 2026-12-08

This record sets the direction of session after 0040: it is the one component that logs people in and accepts callers' tokens, for every site of an installation, on every shape atoom plans. It puts the work in order, lists what is asked of atoom, and says what "drop-in for Envoy Gateway's OIDC filter" promises and what it does not. It changes no code. It amends records by reference and drops nothing already designed: the [appendix](#appendix-the-ledger-of-the-records) lists every record and what becomes of it.

It rests on a gap report of 2026-12-08 that read records 0001 to 0040 and the code against five goals: built on atoom, every installation shape, several sites in one installation, a drop-in for Envoy Gateway's `oidc` filter, and nothing designed is dropped. The claims put into this record were checked again against the code.

## Context

### What was read, and what was stale

| Source | State read |
| --- | --- |
| session | `master` at the commit of the 0038 documents (records 0001 to 0038). 0039 on its branch (pull request #46, proposed), 0040 on its branch (pull request #47, proposed). The code of 0040 is in two draft pull requests: M1, the core (#48), and M2, the adapters and the protected resource metadata (#49) |
| atoom | the latest tag, v0.15.0, and `master` after it (the lease kind, `key/yubikey`) |
| Envoy Gateway | the upstream API types for `oidc` and `jwt`, and the task pages of its OIDC filter |

Found while checking, and not decisions:

- atoom's `docs/plan.md` says 0.13.0 is the latest release and that the Lambda extension zips are not yet released; the changelog says 0.15.0 and lists the zips. atoom's README still says 0.2.0. The plan is what a consumer reads to decide a bump (ask A11).
- session carries its own in-memory transport (`internal/atoomx/memnet.go`, whose comment says atoom ships no Go helper). atoom has `socket.InProcess`. A clean-up in session, no decision.
- Record 0017 is reserved and has no file, so the ledger has 39 rows.
- The deployment's operations page lists three KMS keys per site. With the rings of [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) a site needs five (two slots of each signing purpose, and the wrapping key). Either the page is behind or the pinned image predates the rings. Not checked against the image.

### Where session binds to one site today

The facts that 0039 and this record build on, from the code:

- One site file (the document `site`), read once at start, one core and one sign-in handler. The check carries the request's `Host` but chooses nothing by it; the host is used for the CSRF `Origin` test, the redirect URIs and the identity header's `iss`.
- Keys, rings, seal installation and store keys have no site in them. The slot names, the alias prefix `session/<site>` and the ring's node are the site.
- Start-up needs `--dynamodb-table`. A store, key or source other than DynamoDB, KMS or software, and file or AppConfig is not selectable. No install without AWS is possible today.
- The Lambda authorizer runs no ring loop (a frozen function has no clock).

## Decision

### The owner's decisions of 2026-12-08

| # | Decision |
| --- | --- |
| 1 | session is the single login component: browser sessions and bearer callers. It is built on atoom, and atoom is asked for what is missing (below) |
| 2 | It runs in every installation shape atoom plans, the tier-0 core nodes included (YubiKey-held keys, rqlite storage), pushed forward unless the infrastructure blocks it |
| 3 | Several sites per installation ([0039](0039-several-sites-as-tenants-of-one-installation.md)) comes before the demo's entry pages. The owner accepts that the demo slips |
| 4 | "Drop-in" for Envoy Gateway's OIDC filter means level 1: the same configuration and the same behaviour, with the tokens never in cookies. Level 2 is refused |
| 5 | Nothing already designed is dropped. The ledger is the appendix |

### One login component (1)

- **What "single" means.** For a site, session is the one service that signs a person in (the code flow of [0004](0004-browser-session-contract.md) to [0005](0005-tokens-per-api-and-issuers.md) and [0034](0034-several-issuers-per-site.md)), the one that accepts a caller's access token ([0040](0040-bearer-callers-beside-browsers.md)), and the one that tells the upstream who it is ([0016](0016-exchange-client-and-identity-header.md), [0035](0035-the-idp-claim.md)). An issuer (sluis, Keycloak, any OpenID provider) stays an issuer. session does not become one, and holds no caller's session.
- **Built on atoom.** What atoom can own, atoom owns, and what it lacks is asked of it (the table below). What stays in session: the OpenID relying-party code (PAR, PKCE, the client assertion, back-channel logout checks), the session core, and the site file. atoom knows no product ([0006](0006-built-on-atoom.md)).
- **The session core stays in session** (default, owner may overturn). [0009](0009-session-core-block.md) says the core moves to atoom at a second consumer. An issuer's own sign-in is not a second consumer of browser sessions, because session is the single login component. The core moves only if a second consumer appears. 0009 is amended by reference (below).

### Every installation shape (2)

A shape is the consumer's, not atoom's: atoom documents drivers and packages, and a shape is what session wires from them. The table says what is built, what session lacks, and what atoom lacks.

| Shape | Status today | What session needs | What atoom needs |
| --- | --- | --- | --- |
| Cluster, drivers linked in-process | Built: DynamoDB, KMS or software keys, file or AppConfig source, NATS or SQS audit | A selection layer for the store, key and source (Postgres, SSM), and `--dynamodb-table` no longer required | A1 |
| Cluster or host, drivers as sidecars over a UNIX socket | Only the audit spool | Store, key and source over a socket; an amendment of [0006](0006-built-on-atoom.md) | A1 |
| Lambda, drivers in-process | Code and unit tests; not run in a real account; `lambda/` not built | A real-account run; the ring's drops on every call (A7); one site (0039 D8); no bearer | A7 |
| Lambda extension | Not needed: session is Go and links its drivers | Nothing | A real-Lambda test, by the owner's go |
| **Tier-0 core node (decided)**: small arm64 board, YubiKey-held keys, rqlite store, systemd | **Missing.** No record or code names it. The image already builds for arm64 | The store (rqlite) and the keys (the card) as driver entries, the audit spool sidecar, an unattended PIN, a slot plan for the card (below) | A1, A6; rqlite is a Rust driver, so it runs over a socket |
| Network listener (a driver in another pod, TLS and a workload token) | Missing; not needed unless a shared key or seal host is chosen | `driver.Socket` over TLS | A1 |
| Local or developer run | Software keys, file source, stdout audit; the store needs DynamoDB Local in a container | A memory store | A5 |
| systemd package of session itself | None; the image only ([0028](0028-the-image.md)) | A package or unit, the consumer's choice | None |

- **The core-node shape is decided.** Keys: atoom's card driver (`key/yubikeypiv`, a Go program with a thin main) over a socket. Its pure-Go sibling `key/yubikey` is a library with no thin main yet and no PIN release between nodes, so the shape does not plan on it. The PIN is held for unattended signing (A6). Store: rqlite over a socket (A1), through atoom's rqlite store thin main. Audit: the spool sidecar that exists. The signing purposes need distinct card slots (two slots of each, and the wrapping key, per [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md)).
- **Infra blockers: none that is hard (read-only check, 2026-12-08).** The infrastructure check found no blocker that stops the shape. The core nodes are not empty: the sluis installation on them already runs a test installation, with a three-voter rqlite cluster and atoom's `key/yubikeypiv` key driver on each card. What session needs on its side is two switches, and both are session or wiring work, not infrastructure:
  - (a) a **store-over-socket** switch, to atoom's rqlite store thin main (today session wires only DynamoDB);
  - (b) a **key-over-socket** switch, to the card key driver (today session's keys are `software` or `awskms`).
- **The card has one exclusive holder, and the sluis installation's key driver holds it today** (design-owner default, owner may overturn). session is a second client of that key driver, with its own slots (four signing keys and one wrapping key per site). The card is not taken from sluis, and session does not open the card itself.
- **This is a TEST shape.** The core nodes are a test stand. Production on them is a separate owner decision (Open), and it needs: real PIV provisioning of the cards; a person to unlock each card after a cold start; TLS and authentication on rqlite; memory limits on the units; an eMMC wear reading; and an ingress.
- **The first step is off the nodes, in CI,** with no card, no PIN and no change to a node. It runs `rqlited`, the rqlite store thin main and the software key thin main over sockets, then session's conformance suite against them. It records session's resident memory, the p50 and p99 latency of a check (a linearizable read), and the behaviour when the rqlite leader is killed.
- **Lambda stays one site** (default, owner may overturn): [0039](0039-several-sites-as-tenants-of-one-installation.md) D8 holds. Several sites in one installation therefore does not apply to the Lambda shape.
- **[0006](0006-built-on-atoom.md) is amended by reference:** "drivers run in-process on every shape" becomes "a driver runs in-process or as a sidecar over a socket, as atoom's driver registry says". The rule that keys are per purpose and installation becomes per purpose and site, as 0039 says.

### Several sites before the demo's entry pages (3)

- **The order is decided:** [0039](0039-several-sites-as-tenants-of-one-installation.md) is built before the demo's entry pages. The owner accepts that the demo slips.
- **0039's choices T1 to T10 are adopted as recommended** (default, owner may overturn): T1 A host match, T2 A `--site` repeatable, T3 B signed site file, T4 A seal block per site, T5 A token block per site, T6 B cap of checks in flight per site, T7 A a bad site is refused alone, T8 A migration with sign-in once, T9 A Lambda one site, T10 A audit catalogue unchanged.
- **T3 B comes right after phase 2** (default), not at the end: one installation hosts several publishers' files, and a site file that names a host is the most sensitive input there is. The phased plan of 0039 moves its step 5 to follow step 2. A site file written outside the deployment's pipeline is refused as a bundle is. *Superseded by [0051](0051-no-configuration-is-signed.md): the signed site file is removed.*
- **The deployment has to change before phase 3.** The deployment's permission boundary ties KMS and the table to one project tag, so an installation per vendor or customer that serves sites of several projects cannot satisfy it as written. The deployment needs a new row kind, a "session installation", with a tag value that spans its sites. See the order of work.

### The drop-in for Envoy Gateway's OIDC filter is level 1 (4)

The levels, from the gap report:

| Level | What it is | Verdict |
| --- | --- | --- |
| 0 | The same `SecurityPolicy` kind with `spec.oidc` replaced by `spec.extAuth`, and one extra `HTTPRoute` for `/_session/`. Exists today (`examples/envoy-gateway/site.yaml`) | Not a drop-in: callback and logout paths, cookie, CSRF header and upstream headers differ |
| **1** | **A generator** from an Envoy Gateway `oidc` (and `jwt`) `SecurityPolicy` to a site file, an `extAuth` policy and a route, plus the small settings below | **Decided** |
| 2 | Reading or writing EG's token cookies, `cookieDomain`, forwarding the sign-in token, client secrets, a GET logout | **Refused.** It breaks [0001](0001-purpose-scope-and-name.md) and [0005](0005-tokens-per-api-and-issuers.md) |

**The generator** (a subcommand of the session binary; the code pull request fixes its name) reads one or several policies and writes:

1. The site file: `issuers[]` from `oidc.provider` and `clientID`, `scopes`, and the routes with their caller mode (`oidc` only gives `browser`; `jwt` only gives `bearer`; `oidc` with `passThroughAuthHeader: true` and `jwt` gives `both`, [0040](0040-bearer-callers-beside-browsers.md)). A `jwt` provider whose issuer is no login issuer becomes a verify-only issuer (below).
2. The `extAuth` policy: `headersToExtAuth` as [0011](0011-host-adapter-rules.md) and [0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md) say, with `authorization` for a `bearer` or `both` route.
3. The `HTTPRoute` for `/_session/` on each host, and the one for `/.well-known/oauth-protected-resource` when a route takes a bearer.
4. The client registration text for the issuer: the redirect URI `https://<host>/_session/callback`, the back-channel URI, the JWKS URL, and `private_key_jwt` in place of the client secret.
5. A list of what it could not carry over and why, one line per field. A field of level 2 is never guessed at.

**The small settings** the report classes small, added to the site file by the code pull requests (the key names are theirs to fix):

| EG field | Setting |
| --- | --- |
| `provider.authorizationEndpoint`, `tokenEndpoint`, `endSessionEndpoint` | Endpoint overrides on the issuer's entry |
| `provider.backendCluster` | An address override for the issuer |
| `resources` (RFC 8707) | `resource=` values on the issuer's entry, for an issuer that binds audience to the resource |
| `postLogoutRedirect.uri` and `disabled` | A post-logout redirect on the site (today it is the site's root) |
| `defaultTokenTTL` | A default lifetime for an exchange when the issuer omits `expires_in` |
| `denyRedirect.headers[]` | A header matcher beside the route's `unauthenticated` setting (the navigation test stays the default) |
| `jwt.providers[].audiences` (up to 8) | A list for `bearer.audience` in place of one |
| `jwt.providers[].remoteJWKS.uri`, `localJWKS` | A key-set URI override, and a local key set |

**What stays different after the generator** (a migration note, not a gap): the client is registered again at the issuer with session's key set; a front-end sends `X-Requested-With` on every state-changing request ([0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md)); an app that read the sign-in token in `Authorization` moves to an exchange route or the identity header; the callback is `/_session/callback` and the logout is `POST /_session/logout`.

**"The same behaviour"** is the behaviour a person sees: sign in at the issuer, come back to the page, stay signed in, sign out. It is not the way the tokens are kept. Where Envoy Gateway redirects every unauthenticated request, the generator sets the route to redirect unless a `denyRedirect` matcher says otherwise.

### Design-owner defaults

The owner may overturn each. They are decided here until then.

| Default | The rule | Why |
| --- | --- | --- |
| Paths | Only `/_session/` paths. No `/oauth2/callback` alias and no `/logout` alias | The client is registered again anyway (secret to `private_key_jwt`), so an alias saves little. [0004](0004-browser-session-contract.md) keeps one prefix, "not per site" |
| `forwardAccessToken` | Never offered | One token would be valid on every API (design, section 7). An app that needs a token gets an exchange route, or the identity header |
| Verify-only issuers | An entry of `issuers[]` may say `login: false` and then has no `client` ([0040](0040-bearer-callers-beside-browsers.md) gains it, below) | A `jwt` provider of EG may trust an issuer that never logs anyone in; `issuers[]` today needs a client in every entry |
| 0039 | T1 to T10 as recommended; T3 B right after phase 2 | See above |
| Lambda | One site | See above |
| The session core | Stays in session; 0009 is amended by reference | See above |

**Verify-only issuers (`login: false`)**, added to [0040](0040-bearer-callers-beside-browsers.md):

- The entry has an `id`, an `issuer` and the `bearer` settings, and no `client`. It is not on the sign-in page, `?issuer=<id>` refuses it, and it can never be the session's own issuer.
- Its keys are read from its discovery document, as any issuer's, and a token's `iss` may name it on a `bearer` or `both` route.
- A site file is refused at start when a route of caller mode `browser` or `both` has no issuer that can log in, because nobody could sign in.
- The protected resource metadata lists it in `authorization_servers`, as it lists every issuer of the site.
- A route's `bearer.audience` may not equal a `client.id` of any issuer, as 0040 says; a verify-only issuer has no `client.id`, so the rule has nothing to test for it.

### Asks of atom

To be filed as issues on atoom. High blocks a step of the order of work; medium is wanted before the step it names; low is small hygiene.

| # | Ask | Reason | Priority |
| --- | --- | --- | --- |
| A1 | Build the `driver` registry of atoom's record on driver selection (module `driver`, `Entry()` per driver, `driver.Socket`, a start-time `Capabilities` check). Today it is accepted and unbuilt | session must pick store, key and source per shape without a flag per driver. Every non-AWS shape, the core node included, needs it | High |
| A2 | A store-port decorator (`store/scoped` or similar) that prepends a fixed prefix to every key, to `Query` prefixes and page tokens, leaves index entries alone, and has a kit case that two prefixes never see each other | 0039 D7 puts `<site>/` before every key. The seal and token blocks already take prefixes; session's own items do not. One tested decorator beats a prefix rule per consumer. 0039's "no atom change" holds for sealing and signing, and is optimistic here | High, before 0039 phase 2 |
| A3 | Measure the single-partition layout of `store/dynamodb` under load (atom's open issue) | All sites of an installation share one table and its ceiling; no measurement exists | High, before the first installation with several sites |
| A4 | A shared remote-key-set verifier for access tokens, taken from `socket/satoken`: fetch, cache, a refetch floor, and the checks of `typ`, `aud`, `iat`, `exp` and size | session bearer needs it, the socket guard has one, sluis will need one. Three codebases hold the same thing, and go-oidc reads neither `typ` nor `iat` | Medium |
| A5 | A Go in-process `store/memory`, and exported test fakes for `key/awskms` and `source/appconfig` | session carries three doubles of atoom drivers. A run with no container is also a shape | Medium |
| A6 | Finish `key/yubikey`: the card service, the PIN release, a thin main; and say how a Go host holds the PIN for unattended signing | The core-node shape (decided). The library serves ES256, ES384 and ECDH-P384 and has no thin main and no PIN release | High for the core-node shape |
| A7 | Document and test that the token ring applies its rules on every call, so a Lambda function with no timer still drops retired keys; optionally a `Reconcile` loop helper | The authorizer runs no loop; drops on an idle site are late | Medium |
| A8 | Confirm the ceiling of the seal block's data-key cache (1 hour) and that a cache per scope is not shared | 0039 D6 estimates about 240 key-agreement calls per 15 minutes for 20 sites on two replicas. A longer cache lowers the cost; the setting is session's | Low |
| A9 | Optional: declare a key purpose after start | A new site needs new key-port purposes, which drivers take only at start, so adding a site is a restart. The restart is acceptable | Low |
| A10 | A generic signed-config loader (watch, `seq`, last good) not tied to Cedar | T3 B: the signed site file has its own last-good set. Without it session writes one | Medium, before T3 B is built |
| A11 | Docs hygiene: the README (0.2.0, token "planned") and `docs/plan.md` (the latest release, the extension zips) | The plan is what consumers read to decide a bump; it is two releases behind | Low |

Not asked: tenant seal scope, the seal block's `KeyPrefix`, the token block's `Node` and `RingPrefix`, several blocks in one process. All are present in atoom (checked in `blocks/seal` and `blocks/token`). The pin moves from v0.12.0 to v0.15.0 first, in its own record, as 0037 did for 0.12.0; the v0.13.0 to v0.15.0 breaking notes concern parts session does not use (inferred, to be built and tested).

### P2.8: a browser login for an ephemeral test host

A test environment that is made for a branch has a host name nobody registered at the issuer. P2.8 lets such a host have a browser login without a site file per host.

- **A host-pattern site.** A site's `host` may be one pattern: a single label under a fixed suffix, `*.<test-suffix>`. One label only (no `*.*`, no bare `*`). An exact `host` of another site wins over a pattern. The match is by the Host the proxy routed on, as [0039](0039-several-sites-as-tenants-of-one-installation.md) D2, lower-cased, with the port 443 dropped.
- **A cookie per host.** The cookie is `__Host-<site>`, which a browser binds to one host and which carries no `Domain`. Each host therefore has its own cookie, and no host's cookie reaches another.
- **A session is bound to its host.** A person can send any cookie to any host, as 0039 argues for the header. So the session record carries the host it was made for, sealed, and the check refuses a session whose host is not the request's. The CSRF `Origin` test and the redirect URI use the concrete host.
- **For devel test sites only.** A pattern site is refused on a production installation, by a setting of the installation, not of the site file.
- **What is not decided here: the issuer's wildcard redirect.** A per-host redirect URI (`https://<host>/_session/callback`) has to be registered at the issuer for each test host. Having sluis accept one wildcard redirect for a single label would save that. It is a separate owner decision, and it covers three things only: the single-label wildcard and nothing wider; declared devel test clients only; and how the takeover of a test host name is prevented (a code delivered to a name someone else controls). P2.8 does not wait for it: without it each test host is registered when its environment is made.

### Order of work

One line, in this order. Each step names what it waits for.

| Step | Work | Notes |
| --- | --- | --- |
| 1 | [0040](0040-bearer-callers-beside-browsers.md) M1 to M5: M1 the core (#48), M2 the adapters and the metadata document (#49), M3 the release, M4 the deployment's change (proxy header, the metadata route, the site and the exchange client), M5 the first run on the development environment | The record is accepted first. `login: false` is folded into 0040 and M1 before M1 merges |
| 2 | [0039](0039-several-sites-as-tenants-of-one-installation.md) phases 2 to 5, stacked after M2 | M1 changes `Rules`, `Route`, `SiteIssuer`, `signin.New` and the audit table; phase 2 rewrites store keys and the seal and token construction. M1 first is safe, because the verifiers are per core. Phase 2 is the layout, one site; T3 B follows it; phase 3 is several sites. A2 and A3 before phase 2 and phase 3 |
| 3 | The deployment's "session installation" row kind | Its permission boundary is per project today. The row spans the sites of one vendor or customer, and carries one tag value for the keys and the table. Before phase 3 reaches a deployment |
| 4 | The demo's entry pages: the demo fronts on one installation | After steps 1 to 3 |
| 5 | The level-1 generator, and the small settings | After the sites, so the generator can write several sites. Its conformance scenario runs the generated files through Envoy Gateway, which the suite does not run today |
| 6 | The core-node shape | A1 and A6, the selection layer, the slot plan. First the off-node proof in CI (above), then a run on a core node as a test shape. No infra-hard blocker; production is an owner decision (Open) |

In parallel and outside the line: the move of the pin to atoom v0.15.0 (its own record); the atoom asks A1 to A11; P2.8, which needs phase 3 and not the issuer's wildcard decision.

## Amendments by reference

None of these records is edited by this one. On acceptance each Status line gets a pointer, as [CONTRIBUTING.md](../../CONTRIBUTING.md) says for a partial supersession.

| Record | What changes |
| --- | --- |
| [0001](0001-purpose-scope-and-name.md) | The non-goal "callers without a browser" is lifted for bearer routes ([0040](0040-bearer-callers-beside-browsers.md)). session is "the single login component" for a site's people and callers. It still is no issuer |
| [0006](0006-built-on-atoom.md) | "Drivers run in-process on every shape" becomes "in-process or as a sidecar over a socket" |
| [0009](0009-session-core-block.md) | The core stays in session. An issuer's sign-in is not a second consumer |
| [0034](0034-several-issuers-per-site.md) and [0040](0040-bearer-callers-beside-browsers.md) | An issuer's entry may say `login: false` and then has no `client` |
| [0039](0039-several-sites-as-tenants-of-one-installation.md) | Adopted, with T3 B after phase 2; see its section of 2026-12-08 |
| [0020](0020-conformance-suite.md) | The suite gains a two-site stand (0039) and a scenario for the generator's output |
| [0037](0037-atoom-0.12.0.md) | The pin moves to v0.15.0 in a record of its own |

Checked and kept: [0004](0004-browser-session-contract.md) (S1 to S8, one site per host, the `/_session/` prefix), [0005](0005-tokens-per-api-and-issuers.md) (no forwarding of the sign-in token), [0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md) (the CSRF header), [0031](0031-logout-across-hosts.md) (logout is POST with CSRF), [0002](0002-own-go-service-and-external-authorisation.md) (external authorisation; the in-path mode is not built).

## Consequences

- One service has one set of rules for a site's people and its callers, and one audit. An app sees one contract.
- session needs a driver-selection layer, an amendment of 0006 and the atoom asks before the core-node shape can run. Until then every shape except the cluster on AWS is a plan.
- The demo's entry pages wait for sites. This is the owner's choice, and the cost is time.
- The generator makes a migration from Envoy Gateway's filter a mechanical step plus the notes above, and it makes the limits of the drop-in explicit.
- Contracts that change, each in a pull request that needs the deployment's review ([AGENTS.md](../../AGENTS.md)): the site file (`login`, the small settings, a host pattern), the start-up flags (driver selection, `--site`), the audit catalogue (0040), the generator's output, and the deployment's row kind.
- **Documents only.** No code, flag or catalogue changes here.

## Roads not taken

| Road | Why not |
| --- | --- |
| Level 2: carry EG's token cookies, `cookieDomain`, the forwarded sign-in token, client secrets | It copies exactly what [0001](0001-purpose-scope-and-name.md) exists to avoid: tokens in a browser's cookies, and one token valid on every API |
| Level 0 only | It is not a drop-in; the callback, logout, cookie and header differ |
| `/oauth2/callback` and `/logout` aliases | They save little: the client is registered again for `private_key_jwt`. A configurable prefix per site costs a contract change ([0004](0004-browser-session-contract.md)) |
| `forwardAccessToken` as a per-route opt-in | Weaker, and offers one token for every API. A named legacy app can be revisited as its own record |
| A separate `trust:` list for verify-only issuers | A second list beside `issuers[]` for the same thing, with its own keys. One list with `login: false` is smaller |
| Move the session core into atoom now | There is no second consumer of browser sessions |
| One installation per site, or per cluster | [0039](0039-several-sites-as-tenants-of-one-installation.md) |
| Several sites on Lambda | The authorizer is configured per API, a function per API is cheap, and one site starts faster ([0039](0039-several-sites-as-tenants-of-one-installation.md) D8) |
| The demo's entry pages first, sites after | The owner chose sites first, and accepts the slip |
| Software keys and Postgres first on the core nodes, cards later (the report's option B) | The owner decided the full shape: YubiKey keys and rqlite, pushed forward unless the infrastructure blocks it |
| Per-site wildcard redirect decided here for P2.8 | It is a security decision about a name nobody owns; it belongs to its own record |

## Open

- Production on the core nodes. The shape stays a test shape until the owner decides otherwise, and then it needs real PIV provisioning, a person to unlock each card after a cold start, TLS and authentication on rqlite, memory limits on the units, an eMMC wear reading, and an ingress. Each is its own piece of work, and the first four are owner or infrastructure work, not session's.
- How many sites fit one card. Each site needs four signing keys and one wrapping key, the sluis installation's key driver already uses part of the card, and a card holds a bounded number of key slots. To be counted from atoom's slot plan and the driver's slot map, not assumed here.
- Whether the PIN of an unattended card is released by a pinned process, a second card or a person at start (A6).
- The sluis wildcard redirect for P2.8: the three questions above.
- The name and the home of the generator (a subcommand, or a tool beside it), and whether it reads a cluster or files.
- The key names of the site file's new settings (`login`, the small settings, the host pattern).
- 0040's open points stay open: a bearer on a route of mode `exchange`, a path-suffixed metadata document, and the caller kind in the policy input. (An accepted bearer as record or metric was decided on 2026-12-08: [0040](0040-bearer-callers-beside-browsers.md#decision-of-2026-12-08-the-accepted-bearer-is-audited-where-it-is-minted).)
- The deployment's row kind: its name, its tag and what the permission boundary says for it.
- Start time and issuer availability grow with sites times issuers, because every issuer's discovery is read at start (0039 D4 makes a failure local).
- Envoy Gateway is not in the conformance suite, only plain Envoy.

## Appendix: the ledger of the records

The 39 records of 0001 to 0040 (0017 is reserved and has no file), and what each becomes. Codes: **K** kept as is; **M** changed for several sites, which [0039](0039-several-sites-as-tenants-of-one-installation.md) supplies; **E** changed for Envoy Gateway compatibility, by the generator or a small setting; **C** in conflict with Envoy Gateway's behaviour, and kept; **A** amended by reference by this record.

| Record | Decides | Becomes |
| --- | --- | --- |
| [0001](0001-purpose-scope-and-name.md) | A relying party that keeps the browser session on the server; replaces EG's OIDC filter because EG keeps tokens in cookies; non-goal: callers without a browser | K, **C** (token cookies are never copied); A (the non-goal is lifted for bearer routes) |
| [0002](0002-own-go-service-and-external-authorisation.md) | Own Go service, deployed as external authorisation; an in-path mode is described, not built | K; **E** (session is an `extAuth` target, not the `oidc` slot) |
| [0003](0003-repository-contents.md) | What the repository holds | K; the chart, `lambda/`, `web/` and `schema/` are still unbuilt |
| [0004](0004-browser-session-contract.md) | S1 to S8: the cookie `__Host-<site>`, one prefix `/_session/`, lifetimes, 503 fail closed, one site per host | K; M (cookie and host stay per site); **C** with EG's cookie names, paths and logout |
| [0005](0005-tokens-per-api-and-issuers.md) | Per-API exchange; the identity header; PAR and `private_key_jwt` | K; M (clients and keys per site); **C** (no forwarded sign-in token, no client secret) |
| [0006](0006-built-on-atoom.md) | Built on atoom: ports, stores, sealing, keys per purpose and installation | A (drivers in-process or over a socket); M (per site) |
| [0007](0007-policy.md) | Cedar as a library, a signed bundle; a cold start without a bundle refuses to run | M ("refuses to serve that site", one loader per site) |
| [0008](0008-audit.md) | Security audit only, never usage | K; 0040 adds the bearer event |
| [0009](0009-session-core-block.md) | The core is a block inside session, to move to atoom at a second consumer | A (stays in session) |
| [0010](0010-logout-pointer-items.md) | Logout with pointer items and tombstones (pointer items superseded by 0031) | K; M (tombstones under `<site>/`) |
| [0011](0011-host-adapter-rules.md) | Host adapter rules for Envoy, nginx, API Gateway; the store timeout | M (dispatch by host); E (`authorization` in `headersToExtAuth`) |
| [0012](0012-lambda.md) | Every Lambda function behind the Web Adapter | K; one site |
| [0013](0013-reference-stand.md) | Reuse of the group SSO reference stand | K |
| [0014](0014-authorizer-native-go-handler.md) | The authorizer is a native Go handler | K; one site; no bearer |
| [0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md) | Envoy HTTP mode; the CSRF header `X-Requested-With`; sign-in fails closed if audit is down | K; **C** (EG has no such rule; a migrating front-end sends it) |
| [0016](0016-exchange-client-and-identity-header.md) | The exchange client, cache items, the identity header | K; M (keys and cache under the site); E (the header replaces `forwardIDToken`) |
| [0018](0018-nginx-adapter.md) | The nginx adapter, markers, 503 | K; M (the `Host` requirement) |
| [0019](0019-signing-keys-on-aws-kms.md) | Signing keys on KMS, `alias/<prefix>/<purpose>` | M (the alias form) |
| [0020](0020-conformance-suite.md) | The conformance suite through Envoy and nginx | M (a two-site stand); A (a scenario for the generator) |
| [0021](0021-atoom-policy-loader-and-seal-block.md) | The policy loader and the seal block; installation `session/<site>` | M (installation and scope) |
| [0022](0022-atoom-token-block.md) | The token block signs the client assertion and the identity header | M (one token block per site) |
| [0023](0023-audit-emitter.md) | The audit emitter, pseudonyms per scope | M (the site's scope) |
| [0024](0024-audit-transport-is-an-explicit-switch.md) | The audit transport is an explicit switch | K |
| [0025](0025-first-version-for-the-first-sites.md) | The first version for the first sites | K |
| [0026](0026-exchange-targets-what-the-issuer-allows.md) | `exchange` targets what the issuer allows | K |
| [0027](0027-atoom-0.7.0-and-the-audit-scope-flag.md) | atoom 0.7.0; `--audit-scope` is a label | K |
| [0028](0028-the-image.md) | The image, amd64 and arm64, no chart | K (arm64 covers the boards) |
| [0029](0029-the-remote-runner.md) | The remote runner for a deployed site | M (once per site) |
| [0030](0030-lambda-handlers-step-5-choices.md) | The Lambda handlers | K; one site |
| [0031](0031-logout-across-hosts.md) | Logout across hosts; back-channel logout; revoke the refresh token | K; M (the back-channel URI through the site's host); **C** (EG's `logoutPath` is any request; logout is POST with CSRF) |
| [0032](0032-atoom-0.8.0-transports-and-the-appconfig-source.md) | atoom 0.8.0: audit transports and the AppConfig source | M (`APP/ENV` with `--site`) |
| [0033](0033-sluis-v1-as-an-issuer.md) | sluis v1 as an issuer | K |
| [0034](0034-several-issuers-per-site.md) | Several issuers per site, the sign-in page | K; A (`login: false`) |
| [0035](0035-the-idp-claim.md) | The `idp` claim | K |
| [0036](0036-atoom-0.9.0-and-the-audit-catalogue.md) | atoom 0.9.0 and the audit catalogue | K (0040 adds an action; 0039 T10 A changes none) |
| [0037](0037-atoom-0.12.0.md) | The atoom 0.12.0 pin | K; the pin moves to v0.15.0 in its own record |
| [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) | The rotation ring: two slots per signing purpose | K; M (rings and slot names per site); the Lambda loop gap goes to A7 |
| [0039](0039-several-sites-as-tenants-of-one-installation.md) | Several sites as tenants of one installation | Adopted: T1 to T10 as recommended, T3 B after phase 2 |
| [0040](0040-bearer-callers-beside-browsers.md) | Bearer callers beside browsers | Kept; A (verify-only issuers); the generator maps `jwt` and `passThroughAuthHeader` to it |
