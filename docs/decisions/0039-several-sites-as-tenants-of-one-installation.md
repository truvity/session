# 0039. Several sites as tenants of one installation: placement, how a request finds its site, and what each site keeps to itself

Status: accepted, 2026-12-15 (maintainer decision, 2026-12-15: the choices T1 to T10 as recommended. Proposed 2026-12-03 on the owner's direction of that date: one installation per vendor or customer, its sites as tenants)
Date: 2026-12-03

Until now an installation of session is one site: one process serves one site file, and every name below the site (the seal block's installation `session/<site>`, the KMS aliases `alias/session/<site>/...`, the store items, the rings' node) assumes it. This record proposes how one installation serves several sites, each a tenant, and fits atoom as it is, on every installation shape, with no change to atoom. It changes no code. It keeps the behaviour contract of [0004](0004-browser-session-contract.md) (S1 to S8, one site per host), several issuers per site of [0034](0034-several-issuers-per-site.md), logout of [0031](0031-logout-across-hosts.md) and the rings of [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md), each now per site. The records it would partly supersede are listed at the end.

## The owner's decision of 2026-12-08, and what the review of the gap report found

Added after the first version of this record, and nothing above it is changed. The direction is the one of [0041](0041-session-as-the-single-login-component.md): session is the single login component, and several sites per installation is built before the demo's entry pages. The owner accepts that the demo slips.

**The choices.** The design owner takes T1 to T10 as recommended, and the owner may overturn each. One is moved forward.

| | Choice | Note |
| --- | --- | --- |
| T1 | A | The host the proxy routed on |
| T2 | A | `--site NAME`, repeatable |
| T3 | **B**, right after phase 2 | Not at the end: one installation hosts several publishers' files. Phase 5 of the plan below follows phase 2, and phase 3 does not wait for it. *Superseded by [0051](0051-no-configuration-is-signed.md): the signed site file is removed.* |
| T4 | A | A seal block per site |
| T5 | A | A token block per site |
| T6 | B | A cap of checks in flight per site |
| T7 | A | A bad site is refused alone |
| T8 | A | Migration with one sign-in again |
| T9 | A | Lambda stays one site |
| T10 | A | The audit catalogue does not change |

**Two findings that this record did not decide** (the gap report of 2026-12-08, section 4.4):

1. **The deployment's permission boundary is per project.** It allows KMS and the table only when the resource's `project` tag equals the role's. One installation per vendor or customer that serves sites of several projects cannot satisfy that as written. The deployment needs a new row kind, a "session installation", with a tag value that spans its sites. This is decided and built before phase 3 reaches a deployment, and it is a step of its own in the order of work of 0041. Inferred from the deployment's operations page for session, not tested.
2. **M1 of [0040](0040-bearer-callers-beside-browsers.md) overlaps phase 2 and comes first.** M1 changes `Rules`, `Route`, `SiteIssuer`, `signin.New` and the audit table. Phase 2 rewrites the same objects: the key prefix, `Rules.Site`, the store keys, and the seal and token construction. The order is M1 and M2 first, which are per core and so safe for every site, then phase 2 and the later phases stacked after M2. The catalogue of 0040 is published before the image that emits it. Both records also need, on each site's host, the route for `/.well-known/oauth-protected-resource` to session.

The phases of the plan below keep their numbers. Their order of work, with the atoom asks that each waits for (a store decorator before phase 2, a measurement of one table's throughput before phase 3), is in 0041.

## Context

### The direction

- **Placement.** session is placed one installation per vendor or customer, that is per edge Gateway, by default. The sites of that vendor or customer are tenants inside it. A site is promoted to its own installation when it needs isolation. There is never one installation per cluster.
- **atoom as designed, with no atoom change, on every installation shape** (a cluster on AWS, the core nodes):
  - **Sealing:** a seal scope per site. atoom's seal block binds the scope into each data key's wrap derivation, under one wrapping key for the installation (on AWS a KMS `ECC_NIST_P384` key-agreement key through `key/awskms`), and its `Erase` drops one scope's keys. No KMS `GenerateDataKey` and no KMS encryption context per site: atoom keeps its one ECDH wrap method.
  - **Signing:** per-site signing keys on the token block's rotation ring, each site its own KMS keys and its own rings, so that a rotation or a revocation touches one site.
  - **Store:** the site as the leading part of every key session writes to its store port, in the installation's one table. IAM is per table, so per installation: IAM does not separate the sites of one installation; the seal scopes and the per-site keys do.

### What session does today, and where it assumes one site

| Part | Today | Where "one site" is built in |
| --- | --- | --- |
| The site file | The document `site` of the source port (`site.jws` under `--config-dir`, or the AppConfig profile of `--source-appconfig APP/ENV/PROFILE`), YAML decoded strictly by `internal/site`, read once at start. **It is not signed**: only the policy bundle it names is a signed JWS, verified under the key the site file pins ([0021](0021-atoom-policy-loader-and-seal-block.md)). *Since [0051](0051-no-configuration-is-signed.md) the bundle is not signed either.* | One document name; one `core.Core`, one `signin.Handler` |
| The check | `core.Request` carries `Host`; the core compares `Origin` with `https://<host>` for CSRF (S5), and does not look at `Host` otherwise | The process answers for its one site whatever the host |
| The store | One `store/dynamodb` table per site. Keys `s/` (sessions, their index entries `sid` and `sub`, and the items under each session key: `e/` cached tokens, `l/` locks), `t/` tombstones, `x/` sign-in transactions, `o/` claimed `jti`, `seal/` the seal block's wraps, `token-ring/` the rings | No site in any key |
| Sealing | One seal block, installation `session/<site>`, the installation's own (empty) scope only; `internal/sealer.Rules` refuses any other scope and refuses `Erase` | The installation is the site |
| Signing | One token block, purposes `client-assertion` and `identity-header`, slots `<purpose>-a` and `<purpose>-b` as key-port purposes, node `session/<site>`, rings under `token-ring/` ([0038](0038-signing-key-rotation-on-the-token-blocks-ring.md)) | Slot names are unique in the key port only because there is one site |
| KMS | `--key SLOT=awskms` finds `alias/<--kms-alias-prefix>/<slot>`, the prefix `session/<site>` by default; the wrapping key `alias/session/<site>/wrapping` ([0019](0019-signing-keys-on-aws-kms.md)) | The prefix is the site |
| Audit | Every record carries `unmapped.session.site`; the pseudonyms are keyed hashes in the installation's own scope, so per site ([0023](0023-audit-emitter.md)); the log's scope is `--audit-scope` | Already per site |
| Metrics | Every series has the label `site` (`session_checks_total{site,...}` and the counters) | Written for one site |

### What atoom 0.12.0 gives, and where its names constrain

- **The seal block** (`blocks/seal`): `Options.Installation` is bound into every wrap's derivation, with the wrap domain, the **scope**, the purpose, the generation and the recipient. `Seal`, `Open`, `Mac`, `Rotate`, `Erase` and `MarkCompromised` take a scope: empty for the installation's own, or 1 to 128 of `A-Z a-z 0-9 . _ -`. A site name (1 to 32 of `a-z 0-9 -`, `core.ValidSiteName`) is a valid scope. `Options.KeyPrefix` (default `seal/`) starts every item the block writes; the wraps are `<KeyPrefix>wrap/<scope>/<purpose>/<generation>/<recipient>`. `Erase` deletes every wrap of a scope, for the purposes named or all, and another instance drops its cached keys of that scope within its cache life. `Sign` takes no scope: a signing purpose is a key of the key port.
- **The key port's purpose names**, which are also the seal block's purpose names and the token block's slot names, must match `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`, at most 64 characters. **A dot is refused.** So a name such as `client-assertion.<site>` cannot name a key; a site can be carried in a key's name only with `-`.
- **KMS alias names** allow letters, digits, `/`, `_` and `-` (atoom's `key/awskms` checks the same); a dot is refused there too. `key/awskms` finds a purpose's key by `alias/<AliasPrefix>/<purpose>`, or by a key ID, ARN or alias name the host gives for that purpose (`KeyIDs`, session's `--key SLOT=awskms:KEY`).
- **The token block** (`blocks/token`): one `Options.Node`, one `Options.RingPrefix` (default `token-ring/`) for the block; a ring is the item `RingPrefix + purpose`. A block may be made more than once in a process, each over its own options.
- **The key drivers are declared their purposes at start.** A purpose not declared at start is refused until a restart.

## Decision

### D1. Placement

- **One installation per vendor or customer, per edge Gateway, by default.** Its sites are tenants: one process (and its replicas) serves every site of the installation. An installation has a name of its own (`--installation`, below), which is no site's name unless it has one site.
- **Never one installation per cluster.** An installation follows the vendor's or customer's edge Gateway, not the infrastructure under it. An installation per cluster would put the sites of several vendors or customers behind one wrapping key, one IAM role and one table: the boundary that the per-vendor placement exists to keep.
- **A site is promoted to its own installation when it needs isolation** (the rule is under D9). An installation of one site is the same code with one tenant.

### D2. How a request finds its site (T1)

**By the host the proxy routed on, matched exactly against the `host` of each site file of the installation.** No header and no path.

| Host | What session reads | What the host adapter or example must do |
| --- | --- | --- |
| Envoy over gRPC | `attributes.request.http.host`, the `:authority` the router matched; Envoy sends it whatever `headersToExtAuth` lists | Nothing new. One `SecurityPolicy` per site's route, or one on the Gateway, all to the same session Service |
| Envoy over HTTP | The `Host` of the check request, which Envoy copies from the original request | Nothing new; the conformance suite asserts it (Open) |
| nginx | The `Host` of the `auth_request` subrequest | The example already sets `proxy_set_header Host $host` in the check's location and in `location /_session/`; it becomes a stated requirement |
| The sign-in paths (`/_session/*`) on every host | The `Host` of the request on `--listen` | The route of the sign-in prefix must not rewrite the host (no `URLRewrite` hostname on Envoy Gateway; `Host $host` on nginx) |
| Back-channel logout | The `Host` of the issuer's post | The back-channel URI registered at the issuer is `https://<site host>/_session/backchannel-logout`, through the Gateway. [0031](0031-logout-across-hosts.md)'s "or the Service" holds only when the issuer's request carries the site's host |
| API Gateway (Lambda) | `requestContext.domainName` (HTTP API) or `Host` (REST API) | Unchanged: a Lambda installation is one site (D8) |

- **The match.** The host is lower-cased, and a port `:443` is dropped, before it is compared with each site file's `host` (which names a port only when it is not the default). No wildcard. Each `host` is unique within the installation; two site files that name one host are both refused (D4).
- **No site for the host:** the check answers 404 `no_site` (fail closed, as `no_route`), and the sign-in paths answer 404. On API Gateway that is the authorizer's deny, a 403 ([0030](0030-lambda-handlers-step-5-choices.md)).
- **A site that is named but not served** (D4): the check and the sign-in paths answer 503 `site_unavailable`, never allow.

**Why not a header the Gateway sets** (`X-Session-Site`): a header is safe only while every proxy strips the browser's copy (S8), and a slip is a bypass across tenants. A person with a valid session at site B sends a request to site A's host with `X-Session-Site: b` and the cookie `__Host-b` (a browser lets its owner send any cookie name): session would check the request against B's routes and B's session and let it through to A's backend. The host cannot slip that way: Envoy and nginx route on the host they hand the check, and the `__Host-` cookie of each site is bound to its host. On Envoy a header set by an `HTTPRoute` filter is applied by the router, after external authorisation has run, so the check would likely not see it at all (to be confirmed if T1 B is ever taken).

**Why not the path:** [0004](0004-browser-session-contract.md) keeps one site per host, because the `__Host-` cookie needs `Path=/`.

### D3. What each site keeps to itself

Each site of an installation has its own of everything below; nothing of one site is read, written or published for another.

| Per site | How |
| --- | --- |
| The site file | The document `site-<name>` of the installation's source (D5), with its own issuers, clients, routes, lifetimes and error page |
| The policy bundle | The bundle its site file names, verified under the key its site file pins, by its own instance of atoom's policy loader: its own last good set, its own refresh, its own digest in its records. *Superseded by [0051](0051-no-configuration-is-signed.md) in part: no key is pinned and nothing is verified; the engine is session's own, one for each site, with the same last good set, refresh and digest.* |
| The core and the sign-in handler | One `core.Core` and one `signin.Handler` per site; a dispatcher by host (D2) in front of the Envoy, nginx and HTTP handlers |
| The cookies | `__Host-<site>`, `__Host-<site>-signin`, `__Host-<site>-issuer`, as today (S1). Site names are unique within an installation, and the cookie of one host never reaches another |
| The issuers' clients | The site's client at each of its issuers, with `https://<host>/_session/callback`, `https://<host>/_session/backchannel-logout` and, at an issuer that reads keys by URL, `https://<host>/_session/jwks`. One installation never shares a client between two sites |
| `/_session/*` | Every path, answered by the site of the host: login, the sign-in page, the callback, logout, back-channel logout, whoami and the JWKS |
| The JWKS | The site's own token block's key set (D6): only the site's keys, every published key of its two rings, `max-age=300` as today |
| The store items | Every key under `<site>/` (D7): sessions and their index entries, cached tokens and locks, tombstones, sign-in transactions, claimed `jti`, the seal block's wraps, the rings |
| The data keys | The seal scope `<site>` (D6): its own data keys for every purpose, its own pseudonym key of each month |
| The signing keys | Its own two rings, four KMS keys (D6) |
| Back-channel logout | The token's `iss` among the site's issuers only; its index entries, tombstones and `jti` under `<site>/`, keyed by the site's own lookup key: a logout at one site never ends a session at another, even for the same person at the same issuer |
| Audit and metrics | The site in every record (`unmapped.session.site`, as today) and in every series (`site`, as today) |

### D4. One bad site is refused while the others serve (T7)

- **At start**, each site is loaded on its own: its site file decoded, its bundle verified and validated, its issuers' discovery read, its keys ensured, its rings brought in line. A site that fails any of these is **not served**: its host answers 503 `site_unavailable` (D2), the reason is logged, and the gauge `session_site_up{site}` is 0. The other sites start. The process refuses to start only when no site can be served.
- **At a reload** of a bundle, atoom's loader keeps the site's last good set, as today ([0007](0007-policy.md)); a failed reload of one site touches no other site.
- **The site file is read at start only**, as today. A change of a site file is a restart, which is also what adding a site needs (D5).
- **Readiness:** `/healthz` answers ok while at least one site is served. A replica that cannot serve one site still serves the others; the alert on `session_site_up` names the site.
- **Two site files that name one `host`, or one site name twice,** are refused, both sites, so that no request can reach the wrong one.

[0007](0007-policy.md)'s "a cold start without a valid bundle refuses to run" becomes "refuses to serve that site".

### D5. Which sites an installation serves, and the start-up flags (T2)

Which sites an installation serves is a start-up setting, as the drivers are: **`--site NAME`, repeatable**. A new site needs new KMS keys, the role's grants on them and new key-port purposes, which the key drivers take only at start; so adding a site is a change of the deployment and a restart, and a list in a document that could change without a restart would buy nothing.

These are changes of the start-up flags and commands, a contract with the deployment ([CONTRIBUTING.md](../../CONTRIBUTING.md)); each needs the deployment's review in the pull request that builds it.

| Flag or command | Proposed | Today's deployment |
| --- | --- | --- |
| `--site NAME` (new, repeatable) | The installation serves the site `NAME`: its site file is the document `site-NAME`. Without `--site`, the installation is the one site of the document `site`, as today | Unchanged while it names no `--site` |
| `--installation NAME` (new) | The installation's name: the seal block's `Installation` is `session/NAME`, and the wrapping key's default alias is `alias/<prefix>/NAME/wrapping`. Required with two or more sites; with one site it defaults to the site's name | Unchanged: the default gives `session/<site>`, today's value |
| `--kms-alias-prefix` | Its default becomes `session`; a site's slot is found by `alias/<prefix>/<site>/<slot>`, the wrapping key by `alias/<prefix>/<installation>/wrapping` | Unchanged with the default (the same aliases as today). **Breaking** for a deployment that sets the flag: `alias/X/<slot>` becomes `alias/X/<site>/<slot>` |
| `--key [SITE/]SLOT=DRIVER[:KEY]` | `SLOT` keeps its names (`client-assertion-a`, ..., `wrapping`); `SITE/` names one site's slot. Without `SITE/` the driver applies to that slot of every site; a `:KEY` needs `SITE/`, because a key is one site's. `wrapping` takes no site | Unchanged |
| `--signing-slot [SITE/]PURPOSE=a\|b` | The current slot of one site's ring, or of every site's without `SITE/`. A rotation at one site restarts the installation with that site's slot changed; the other sites' rings see a restart with no key change ([0038](0038-signing-key-rotation-on-the-token-blocks-ring.md), R4) | Unchanged |
| `--source-appconfig` | With `--site`, `APP/ENV`: every document, the site files `site-NAME` among them, is the profile of its name. `APP/ENV/PROFILE` with `--site` is refused | Unchanged without `--site` |
| `--config-dir` | With `--site`, the files `site-NAME.jws` in the directory, beside the documents they name | Unchanged without `--site` |
| `--dynamodb-table` | The installation's one table, every site's items in it (D7) | Unchanged |
| `--audit-scope` and the audit switches | The installation's, unchanged | Unchanged |
| `session ring show\|revoke` | Takes `--site NAME`, required when the installation has several sites | Unchanged with one site |
| `session check --site FILE ...` | Takes several files and also refuses a host or a site name used twice | Unchanged for one file |
| `session site erase --site NAME` (new, D9) | The offboarding of one site: `Erase` of its seal scope, then the deletion of every item under `<site>/` | New |

The image does not change: the same binary, entrypoint and user ([0028](0028-the-image.md)).

### D6. Sealing and signing per site, on atoom as it is (T4, T5)

**Sealing: one seal block per site, all over the installation's one wrapping key.**

| Option of the seal block | Value |
| --- | --- |
| `Installation` | `session/<installation>`, the same for every site |
| The scope of every call | `<site>`: `internal/sealer.Rules` allows only that scope on that site's block, and the empty scope on none |
| `KeyPrefix` | `<site>/seal/`, so the wraps are `<site>/seal/wrap/<site>/<purpose>/...` and every item of the block is under the site (D7) |
| The key client | The installation's one `key/route`, holding `wrapping` (ECDH-P384, a KMS key-agreement key on AWS) once |
| Purposes | As today (`session-record`, `sign-in-record`, `exchanged`, `session-key`, `lookup-key`, `pseudonym`) and the site's four signing slots |

- A data key of site A is derived for the scope `a` and kept under `a/seal/`. A wrap copied under site B's prefix does not open there, because B's block asks with the scope `b`, which is in the derivation. A sealed record copied to another site does not open either, because its address (its store key) begins with the site.
- **`Erase` of the scope `<site>` drops every data key of the site**, so every sealed item it left behind (sessions, transactions, cached tokens) can no longer be opened: the offboarding of a site is a cryptographic erasure, then a deletion (D9). `Erase` stays refused on the core's client; only `session site erase` calls it.
- The cost: each site's block opens each of its data keys once per instance per cache life (15 minutes), one ECDH call of the key port each. For 20 sites, two replicas and six purposes that is about 240 `DeriveSharedSecret` calls in 15 minutes; the request path does not grow.
- **Not used:** a KMS data key per site (`GenerateDataKey`) or a KMS encryption context per site. atoom keeps its one ECDH wrap method, and the scope in the derivation is the per-site binding.

**Signing: one token block per site, over that site's seal block.**

| Option of the token block | Value |
| --- | --- |
| Purposes | `client-assertion` and `identity-header`, the same names as today, each with its ring ([0038](0038-signing-key-rotation-on-the-token-blocks-ring.md): the figures, the switches, two slots) |
| Slots (the key port's purposes) | `client-assertion-<site>-a`, `client-assertion-<site>-b`, `identity-header-<site>-a`, `identity-header-<site>-b`. At most 51 characters with a site of 32. A name cannot belong to two sites: the slot letter is its last character, so `<site1>-a` and `<site2>-b` never meet |
| KMS aliases | `alias/<prefix>/<site>/<purpose>-a` and `-b`, given to `key/awskms` as the slot's key (`KeyIDs`), so the alias of a site does not depend on its installation. With the default prefix that is today's alias of a one-site installation |
| `RingPrefix` | `<site>/token-ring/` |
| `Node` | `session/<site>`, as today ([0038](0038-signing-key-rotation-on-the-token-blocks-ring.md)): the replicas of the installation share the site's keys |
| `/_session/jwks` | The block's key set: the site's keys only |

- **A revocation or a rotation touches one site.** `session ring revoke --site a` revokes a key of A's ring; the other sites' rings are other items under other prefixes.
- **The kids do not change.** The kid is made from the key ARN ([0019](0019-signing-keys-on-aws-kms.md)); a site whose aliases are today's finds the same keys, so its issuers and apps see nothing, at the migration (D10) or at a promotion (D9) in the same AWS account.
- **Why the names are not `client-assertion.<site>`:** the key port and KMS refuse a dot (Context). The token purposes keep their names inside each site's block, which keeps the JWKS, the `typ` of each token and every test as they are.
- **Note of 2026-12-08 (what is declared).** D6 and T5 A said that the key slots are the installation's and are declared for every site, four for each. A site now declares only the purposes it uses: the two `identity-header` slots always, and the two `client-assertion` slots only when the site has an issuer that people sign in at. A site whose issuers are all verify-only ([0040's amendment](0040-bearer-callers-beside-browsers.md#amendment-of-2026-12-08-verify-only-issuers-the-audience-list-and-what-is-on-master)) declares only `identity-header-<site>-a` and `-b`, so such a site needs two keys, not four. The slot names, the aliases, the rings and the node are unchanged. The change is `signin.KeySlotsFor` and the pull request that made it, "a site declares only the purposes it uses".

### D7. The store: the site leads every key

Every key session writes to its store port begins with `<site>/`, in the installation's one table:

| Item | Today | Proposed |
| --- | --- | --- |
| A session, its index entries `sid` and `sub` | `s/<hash>` | `<site>/s/<hash>` |
| Its cached tokens and locks | `s/<hash>/e/...`, `s/<hash>/l/...` | `<site>/s/<hash>/e/...`, `<site>/s/<hash>/l/...` |
| Tombstones | `t/sid/...`, `t/sub/...` | `<site>/t/sid/...`, `<site>/t/sub/...` |
| Sign-in transactions | `x/...` | `<site>/x/...` |
| Claimed logout `jti` | `o/...` | `<site>/o/...` |
| The seal block's items | `seal/...` | `<site>/seal/...` (D6) |
| The rings | `token-ring/<purpose>` | `<site>/token-ring/<purpose>` (D6) |

- The hashes stay keyed hashes under the site's own `session-key` and `lookup-key` data keys, so a session id or a `sid` hashes differently at each site.
- The back-channel logout's linearizable `Query` by index entry runs under the prefix `<site>/s/`, so it can return only that site's sessions, whatever the value.
- **No item belongs to the installation alone.** Everything is under a site, so a site's items are one prefix to list, to copy or to delete.
- **IAM is per table, so per installation.** session's role may use the whole table. Inside it the sites are apart by the seal scopes (another site's items are ciphertext under another site's data keys), by the keyed hashes and by the per-site signing keys, not by IAM. A site that needs a boundary IAM can see is promoted (D9).
- One table also means one throughput ceiling: `store/dynamodb` keeps every item under one partition key, which DynamoDB serves at a bounded rate. The sites of an installation share it (D9).

### D8. Lambda: an installation of one site (T9)

On API Gateway an installation stays one site. The authorizer is configured per API anyway, a function per API is cheap, and a function that loads one site starts faster. `session authorizer` refuses more than one `--site`, and refuses a request whose `domainName` (or `Host`) is not its site's host, with the deny of D2. The sign-in function (`session serve` behind the Lambda Web Adapter) takes the same single site. The layout of D6 and D7 is the same, with one site, so a Lambda site can move to a cluster installation, or back, by the procedure of D9.

### D9. Blast radius, limits per site, and promotion (T6)

**What one site can do to the others of its installation:**

| Failure | Who it reaches |
| --- | --- |
| A bad site file or bundle, a refused reload | That site only (D4) |
| A site's signing key disabled, missing or revoked | That site's sign-ins and identity headers |
| An issuer down | The sites that use that issuer |
| A crash, a memory leak, a bad release of session, a wrong flag | Every site of the installation |
| The store down or throttled; one table's throughput ceiling reached by one busy site | Every site |
| The wrapping key disabled or unreachable | Every site, once the cached data keys age out (15 minutes) |
| The audit transport down | Every site's sign-ins fail closed ([0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md)); checks go on |
| KMS request quotas, which are per account and Region | Every site that signs on KMS in that account, and anything else there |
| session's role, or the wrapping key's permission, compromised | Every site: the role can read the whole table and open every site's data keys |

**Limits per site (T6, recommended B):** the request rate is the edge's job, set at the Gateway per host (Envoy Gateway's `BackendTrafficPolicy` rate limit on each site's route), and session adds one bound of its own: **a cap of checks in flight per site** (`--site-max-inflight N`, off by default). A site over its cap answers 503 for its own requests only, so a flood at one site cannot take the store client's connections and the process's goroutines from the others. Each check already has its store timeout and exchange timeout. The series `session_checks_total{site,...}` and a new `session_site_inflight_refused_total{site}` show which site is busy.

**The promotion rule.** A site gets its own installation when any of these holds:

1. It needs a boundary one installation cannot give: its own wrapping key, IAM role, table, AWS account, or an audit tenant of its own (a customer's contract, a regulator, data residency).
2. Its load or its failures would hurt its siblings: it needs more than a fair share of the table, the process or the KMS quota, measured by its per-site series over weeks, not a spike; or it needs a release cadence its siblings do not (a canary of session).
3. It runs on another shape: on Lambda, always (D8).

Nothing else promotes a site: not its number of issuers, routes or people.

**The procedure of a promotion** (the deployment's, once T1 to T10 are built):

1. Make the new installation (its table, its wrapping key, its role) with the site's file and bundle, and grant the new role on the site's existing signing keys: their aliases are the site's (D6), so the kids stay and no issuer changes. A move to another AWS account needs new signing keys: Keycloak takes them from the JWKS URL, and an issuer that holds keys inline (sluis v1) needs them registered first ([0038](0038-signing-key-rotation-on-the-token-blocks-ring.md), R5 A).
2. Move the site's route from the old installation's session to the new one, at the Gateway. Its sessions end, because their data keys are bound to the old installation: people sign in again. Do not do it during a rotation of the site's keys: the new store has no ring, so the current keys join again by the shortcut and earlier keys are no longer published, as 0038 says of a lost ring.
3. Restart the old installation without the site's `--site`, then run `session site erase --site NAME` there: `Erase` of the scope, then the deletion of every item under `<site>/`.

The pseudonyms of the site change at a promotion (a new data key of the month): the audit log shows the same person under a new pseudonym from that day. The demotion of a site into a shared installation is the same procedure the other way.

### D10. Audit and metrics (T10)

- **The audit catalogue does not change.** Every record already carries the site in `unmapped.session.site`, and the `signing-key` action of 0038 names it there too. No action is added: a site refused at load is an operational fact (a log line and `session_site_up`), not a security event ([0008](0008-audit.md)). The catalogue is a contract with the deployment ([CONTRIBUTING.md](../../CONTRIBUTING.md)); with T10 A this record leaves it as it is.
- **Pseudonyms** stay per site: the `pseudonym` purpose in the site's scope. The same person has another pseudonym at another site of the same installation, as today across sites.
- **The tenant of a record** stays the operator's, which the writer fills ([0023](0023-audit-emitter.md)); the installation's vendor or customer is not written as the record's tenant (T10).
- **The scope of the log** stays `--audit-scope`, one per installation.
- **Metrics:** every series keeps its label `site`; the process writes one series per site. New: `session_site_up{site}` (D4) and, with T6 B, `session_site_inflight_refused_total{site}`.

### D11. The migration of an installation deployed today (T8)

An installation deployed today serves one site, with keys without the site. Recommended (T8 A): **it moves to the layout of D6 and D7 at the release that builds it, with no data carried over.**

- Nothing to do in KMS: with the default prefix, `--installation` defaulting to the site and the slots' aliases `alias/session/<site>/<slot>`, every key is found under today's alias. The kids, the JWKS and the issuers' registrations do not change.
- The live sessions end, because the new store keys and seal scope have nothing in them: people sign in again once. Sessions live 8 hours at most.
- The rings start empty under `<site>/token-ring/`, and the current keys join by the shortcut. Deploy it outside a rotation, at least `Retain` after the last one.
- Tombstones and claimed `jti` start empty: a back-channel logout replayed across the release would be taken once more, and would find no session to end.
- The pseudonyms of the site change from that day.
- The items under the old prefixes expire on their own (their TTLs), or the deployment deletes them.

## The questions, with options and a recommendation

| | Question | Options | Recommended |
| --- | --- | --- | --- |
| T1 | How a request names its site | A: the host the proxy routed on, exact match with the site files' `host`. B: a header the Gateway sets. C: the path | **A** (D2) |
| T2 | Where the list of sites comes from | A: `--site NAME`, repeatable; a new site is a restart. B: an index document in the source, read again on change | **A**: a new site needs new key-port purposes, which the drivers take only at start (D5) |
| T3 | Is the site file signed | A: no, as today: YAML from the installation's source, whose access is the deployment's. B: signed in the signed config format as a kind of its own (`SessionSite`), verified under one publisher key the installation pins at start (`--site-publisher FILE`). C: B with a publisher key per site, pinned in a signed index of the installation | **B, after step 2**: one publisher per installation is what "a signed site file" needs, and makes a site file written outside the deployment's pipeline refused like a bundle. C waits for a site whose file another party publishes. *Superseded by [0051](0051-no-configuration-is-signed.md): the owner decided that no configuration is signed; the built `--site-publisher` and the kind `SessionSite` are removed, so T3 is A.* |
| T4 | One seal block per site, or one for the installation | A: one per site, `KeyPrefix` `<site>/seal/`, the scope `<site>`. B: one block, the scope named on each call, the wraps under `seal/wrap/<site>/` | **A** (D6): every item of a site under one prefix, so listing, moving and deleting a site is one prefix |
| T5 | Where a site's name goes in its signing keys | A: one token block per site, purposes as today, slots `<purpose>-<site>-a\|b`, aliases `alias/<prefix>/<site>/<purpose>-a\|b`. B: one token block, purposes `<purpose>-<site>`, rings under one `token-ring/` | **A** (D6): the JWKS and token names unchanged; B puts rings outside the site's prefix |
| T6 | Limits per site | A: none in session; the Gateway's rate limits only. B: A, plus a cap of checks in flight per site in session. C: B, plus a token bucket per site in session | **B** (D9) |
| T7 | A site that fails at start | A: not served (503) while the others serve; the start fails only when no site can be served; `/healthz` ok while one site is served. B: any bad site stops the start, today's rule for the whole installation | **A** (D4) |
| T8 | An installation deployed today | A: moves to the new layout at the release, people sign in again once. B: keeps a layout without the site prefix and with the empty scope while it has one site | **A** (D11): one layout to keep; sessions are short and the deployed sites few |
| T9 | Lambda | A: an installation of one site. B: several sites, found by `domainName` | **A** (D8) |
| T10 | The tenant of an audit record | A: the operator's, as today; the site in the product object. B: the installation's vendor or customer, from a start-up flag | **A** (D10): no change of the records or the catalogue; B can come with an installation whose writer needs it |

## Consequences

- One installation per vendor or customer serves every site of it: fewer processes, tables, wrapping keys and roles than one installation per site, at the cost of the shared blast radius of D9, which promotion answers.
- The changes of contract that the build makes, each needing the deployment's review in its own pull request: the start-up flags and commands (D5); the key-port purpose names of the slots and the KMS aliases' form (D6; today's aliases stay valid with the default prefix); the store items (D7, the rings under `<site>/token-ring/`); [docs/key-rotation.md](../key-rotation.md) (`--site` on `session ring`, per-site aliases); the host adapters' new answers `no_site` and `site_unavailable` (D2); the site file's signature, with T3 B. Not changed: the site file's schema, the paths under `/_session/`, the identity header and the JWKS of a site, the API Gateway context keys, the images, the audit catalogue (with T10 A) and the policy bundle's entities.
- Breaking (a minor version before 1.0): the store layout (D7, people sign in again, D11), `--kms-alias-prefix` for a deployment that sets it, and `APP/ENV/PROFILE` with `--site`.
- **Code** (not built by this record): `cmd/session` builds one site set (`core.Core`, `signin.Handler`, a seal block, a token block, a policy loader, exchange clients, an audit emitter over the one transport) per `--site`, and a dispatcher by host for `internal/envoy`, `internal/nginx` and the sign-in mux; `core` takes a key prefix; `internal/sealer.Rules` allows the site's scope; `internal/signin` names the slots with the site; `internal/atoomx` gives `key/awskms` the per-site aliases as `KeyIDs`.
- **Tests:** a two-site stand of the conformance suite on one Envoy (two hosts, one session): a session of one site is not one at the other, also with the other site's cookie name sent to it; each JWKS lists only its site's keys; a back-channel logout at one site leaves the same person's session at the other; one site's bad bundle at start leaves the other serving and answers 503 on its host; an unknown host is `no_site`; `session site erase` leaves the other site's sessions open. Unit tests for the host match, the slot names and the dispatcher. The remote runner already takes `HOST=`; it runs once per site.

## The phased plan

1. **This record**, with the code owner's answers to T1 to T10.
2. **The layout, one site** (the smallest step that carries every break): the store keys under `<site>/` (D7), the seal block per site with its scope and prefix, `--installation`, the token block per site with the slot names and aliases of D6, `--key` and `--signing-slot` with `SITE/`. Still exactly one site per process. The migration of D11 on the development environment, with the remote run before and after.
3. **Several sites**: `--site` repeatable, the host match and the dispatcher (D2), the per-site refusal and `session_site_up` (D4), `--source-appconfig APP/ENV`, `session ring --site`, `session check` of several files, the Envoy Gateway and nginx examples with two hosts, the two-site conformance stand.
4. **Limits and lifecycle**: `--site-max-inflight` (T6), `session site erase`, the procedure of promotion and offboarding as an operator's page beside [docs/key-rotation.md](../key-rotation.md).
5. **The signed site file**, if T3 B or C is chosen.

## Roads not taken

| Road | Why not |
| --- | --- |
| One installation per site, everywhere (today's shape) | A process, table, wrapping key and role for every small site; the owner chose tenants by default, with promotion when a site needs isolation |
| One installation per cluster | It would put several vendors' or customers' sites behind one wrapping key, role and table, and tie session's placement to infrastructure (D1) |
| A KMS data key (`GenerateDataKey`) or an encryption context per site | atoom keeps its one ECDH wrap method; the scope in the wrap derivation binds each data key to its site |
| A wrapping key per site | A KMS key and a policy per site for what the scope already gives; a site that needs its own wrapping key is promoted |
| Signing names with a dot (`client-assertion.<site>`) | The key port and KMS aliases refuse a dot (Context) |
| A header that names the site (`X-Session-Site`) | One missed strip is a bypass across tenants, and on Envoy a route's header is set after the check (D2) |
| Sites by path | `__Host-` cookies need `Path=/`; [0004](0004-browser-session-contract.md) keeps one site per host |
| A table per site inside one installation | A role and a table per site is most of an installation per site; one table with the site leading every key keeps offboarding to one prefix |
| The kind first in the key (`s/<site>/...`) | A site's items would be spread over every prefix: no single listing, copy or deletion of one site |
| Sites added at run time from a document | The key drivers take their purposes at start, so a new site's keys need a restart anyway (T2) |
| A site's failure stopping the installation's start | One vendor's broken bundle would take down its sibling sites at the next restart (T7) |
| An installation-wide JWKS with every site's keys | An app or issuer of one site would trust another site's keys |

## Open

- Envoy's HTTP mode: that the check request carries the original host, asserted by the conformance suite.
- KMS request quotas with many sites in one account and Region: measured on the development environment once two sites share an installation.
- The throughput of one table under the busiest installation, from its per-site series: a reason to promote (D9), not a change of the layout.

## What this record would partly supersede, once accepted

Each of these stays, and its Status line says "partly superseded by 0039" for the part named:

- [0006](0006-built-on-atoom.md): "Keys are per purpose and installation" becomes per purpose and site, in the installation.
- [0007](0007-policy.md): "a cold start without a valid bundle refuses to run" becomes "refuses to serve that site" (D4).
- [0019](0019-signing-keys-on-aws-kms.md): the alias prefix's default `session/<site>` and the alias form `alias/<prefix>/<purpose>` (D5, D6).
- [0021](0021-atoom-policy-loader-and-seal-block.md): the row "Installation and scope" (the installation is `session/<installation>`; the scope is the site) and `Erase` (allowed to `session site erase` only).
- [0023](0023-audit-emitter.md): the pseudonym's scope, "the installation's own (`session/<site>`)", becomes the site's scope; the tenant stays none (T10 A).
- [0032](0032-atoom-0.8.0-transports-and-the-appconfig-source.md): `--source-appconfig APP/ENV/PROFILE` takes `APP/ENV` with `--site`.
- [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md): the slots' key-port names, the rings under `<site>/token-ring/`, the aliases, and `--site` on `--key`, `--signing-slot` and `session ring`. The node `session/<site>`, the figures and the switches stay.

Kept as they are: [0001](0001-purpose-scope-and-name.md), [0004](0004-browser-session-contract.md), [0008](0008-audit.md), [0011](0011-host-adapter-rules.md), [0012](0012-lambda.md), [0016](0016-exchange-client-and-identity-header.md), [0025](0025-first-version-for-the-first-sites.md), [0028](0028-the-image.md), [0030](0030-lambda-handlers-step-5-choices.md), [0031](0031-logout-across-hosts.md) (its keys move under the site; its rules do not change) and [0034](0034-several-issuers-per-site.md) (an installation has sites; a site has issuers).
