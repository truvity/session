# 0047. Workload bearers from cloud issuers: the clouds' own tokens, as verify-only issuers with an audit choice

Status: accepted as rules, with no code, 2026-12-21 (owner decision, 2026-12-15, on the approach; the maintainer's review of 2026-12-21 chose option (a) and asked for the points folded in below; the maintainer confirms on the pull request)
Date: 2026-12-15

Lets a product behind session accept the token that the cloud running the caller issues to that caller, with no token service of ours between them. It adds no code and no key to the site file. It records how the issuers of such tokens are written in a site file, corrects one sentence of [0040](0040-bearer-callers-beside-browsers.md) about the verifier, and settles the one open point of 0040 that these callers make urgent, the caller kind in the policy input.

It builds on [0040](0040-bearer-callers-beside-browsers.md) (bearer callers, verify-only issuers, the audit of an accepted bearer) and [0041](0041-session-as-the-single-login-component.md) (session as the single login component). It does not change the route modes of [0005](0005-tokens-per-api-and-issuers.md) and [0026](0026-exchange-targets-what-the-issuer-allows.md).

## Context

- **What is wanted.** A product accepts the workload token that the cloud issues directly to the caller that runs in it:
  - a Kubernetes projected ServiceAccount token, issued by the cluster's own issuer;
  - an Entra managed-identity token;
  - an AWS outbound identity federation token (`sts:GetWebIdentityToken`).
- **How it reaches the product.** A gate sidecar beside each product carries the token in a `Workload-Token` header, next to `Authorization`. `Authorization` keeps the user's token, so a call can name both the person and the workload that makes it. The platform keeps a catalogue of the calls that are allowed.
- **No issuer of ours mints these tokens,** so no audit of ours holds the mint. 0040 settled that an accepted bearer is audited where the token is minted, and gave the case "a bearer from an issuer whose mints are not in the installation's audit" its own opt-in. A cloud workload token is that case.
- **What 0040 says about the verifier.** In its Context: "One verifier per issuer, built at start from the issuer's discovery document ... made by `oidc.Provider.VerifierContext` of go-oidc ... The provider keeps the issuer's key set (JWKS) in a remote cache", and in its Decision: "The verifier is the one session already builds per issuer. Each issuer gets a third verifier from the same provider as `idTokens` and `logouts` ... so it shares the provider's cached JWKS." That is not what was built.
- **What the code does.** The bearer verifier does not use go-oidc. `internal/signin/bearer.go` is a key set of its own on go-jose: one fetch of the issuer's `jwks_uri` at a time, a floor of 10 seconds between fetches (`BearerKeysFloor`), keys trusted for the issuer's `max-age` kept between a minute and an hour (5 minutes when there is none), asymmetric algorithms only, and a token of an unknown `kid` is refused until the floor has passed. The reason is in that file: go-oidc's remote key set keeps its keys until a token fails to verify, with no end and no floor, which is the hammering and the long trust that 0040 itself wanted to avoid. The checks of `typ`, `aud`, `iat`, `exp` and size are in `core/bearer.go`, as 0040 says. atoom has the open ask [#162](https://github.com/truvity/atoom/issues/162) for a shared remote-JWKS verifier for access tokens, and atoom's record 0046 (accepted) describes it.
- **What a workload token lacks.** A cloud workload token carries no `groups` claim. 0040 says (Decision, "What the upstream sees"): "A policy that must tell a robot from a person tests the group." That works for a robot whose issuer puts a group in its token. It does not work for a Kubernetes, Entra or AWS token, whose claims the cloud fixes. 0040's last line under "Open" asks "whether the caller kind (person or robot) joins the Cedar input as a context attribute".
- **Later, not here.** sluis v2 may issue workload tokens of its own, by exchanging these cloud tokens. That is a separate record, written when the sluis side has decided it.

## Decision

1. **A cloud workload-token issuer is a foreign issuer in the sense of 0040,** one whose mints the installation's audit does not hold. Its entry in the site file is verify-only (`login: false`), and each such entry makes one of two choices:
   - it sets `bearer.audit: accepted`, so session writes a record of the action `bearer`, with status success, for each accepted bearer of that issuer, with the subject, the issuer, the route, the client and the `jti`, and never the token; or
   - the site writes down its acceptance of the issuer as unaudited, which is 0040's rule before a site turns on bearer ("accepted as unaudited on the site's own decision").

   No new session code is needed. The option is built (`core/bearer.go`, `BearerAuditAccepted`; `internal/site/site.go`), and the entry's shape is the one `examples/site.yaml` shows for a verify-only issuer.
2. **0040's description of the verifier is corrected.** 0040 says that the bearer verifier is the go-oidc one that session builds for each issuer (above, the two sentences quoted). The code builds its own key set on go-jose (`internal/signin/bearer.go`: a refetch floor, a TTL, and the checks of `typ`, `aud`, `iat`, `exp` and size), because go-oidc's key set has no TTL and no refetch floor. Read 0040 with this correction wherever it names go-oidc for a bearer. The rest of 0040 about the verifier holds: the algorithms, the cheap checks before a fetch, the fail-closed 503. When atoom's shared remote-JWKS verifier ships (atoom's record 0046, issue #162), session's bearer key set may move onto it. That is planned and not decided here; it is a pin move or a change of its own, with its own record if the behaviour changes.
3. **The caller kind in the policy input (0040's open point): option (a).** A cloud workload token has no groups, so a policy cannot say "this is a workload" by a group. On a call with no person, the verified workload name is the principal and the caller kind, `person` or `workload`, goes into the context. The kind comes from the issuer's entry in the site file, never from the token. If session later reads a person and a workload on one call, the principal stays the person and the workload goes into the context. The code, the site-file key and the context attribute, comes in its own record and pull request, when a route takes workload callers. The options that were weighed:

   | Option | What it is | For | Against |
   | --- | --- | --- | --- |
   | (a) **Chosen.** A context attribute for the caller kind, and the workload's name as the principal's id | The Cedar context gains `caller`, one of `person` and `workload`. It comes from the issuer's entry in the site file (an issuer says what it vouches for), not from the token, so a caller cannot choose it. For a workload the principal is `User::"<verified workload name>"`, not the raw `sub` | A policy can say `context.caller == "workload"` on any route, with no group the cloud cannot give. The name is one stable string across the three clouds. The entity types and the existing policies do not change, and a bundle that does not mention `caller` behaves as before | A new key in the site file and a new context attribute in the schema: both are contracts with the deployment (below), and the bundle must be re-published before a policy uses it. The rule that turns each cloud's claims into the workload name must be written and tested (Open) |
   | (b) Policies key on `sub` patterns only | No change to the input. A policy matches the principal's id with a pattern such as one namespace of one cluster | No code, no schema, no contract | The `sub` is the cloud's own and differs by cloud (a ServiceAccount path, an object id, a role ARN). A person's `sub` and a workload's can collide in one pattern, and nothing says which a request is. A rename in the cloud changes the policy |
   | (c) A separate entity type for workloads | `Workload::"<name>"` beside `User` in the schema, with its own attributes and groups of its own | The type separates the two in the type system. A policy for a person can never match a workload by mistake | A larger change of the schema, of the entity builder and of every route policy that should allow both. It adds a second principal type for a difference that one attribute carries |


4. **The lifetime.** A route's `bearer.max_ttl` stays at most 15 minutes for every issuer, with one exception (owner decision, 2026-12-15): the exact Entra issuers, `https://login.microsoftonline.com/<tenant>/v2.0` of the installation's own tenants, have a numeric cap of 86,700 s on `exp - iat`, with the token's `sub` on the caller list. Any other issuer, any other tenant and any longer life is refused. session refuses anything over 15 minutes today (`MaxBearerTTL`, `core/bearer.go`), so "no new code" holds for projected ServiceAccount tokens (600 s) and AWS tokens (at most 900 s), not for Entra. The code of the Entra cap is deferred until a route takes Entra bearers.

## Consequences

- **0040's rule stays.** An accepted bearer is audited where it is minted. For these issuers that place is outside the installation, so each issuer entry says whether session writes the record (`bearer.audit: accepted`) or the site accepts the gap in writing. A site does not leave the choice unmade.
- **A site that accepts workload bearers lists each cloud issuer** as a verify-only entry: its `id`, its `issuer`, its `bearer.typ` and its `bearer.audit` choice. A route names the audience the cloud puts in the token, which is never a sign-in client of the site. A site with these issuers also has a route of `callers: bearer` or `both`, so session serves the metadata document of 0040 for them.
- **The workload name has one form.** For Kubernetes it is the SPIFFE ID `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>`, the form of atoom's record 0047 (accepted), which sets the Kubernetes form only. The forms for an Azure and for an AWS role have no accepted record on a default branch yet. This record uses the forms and does not define them.
- **No change in this repository's code, site file, flags, catalogue or bundle.** The action `bearer` and its members are in the catalogue already. So this pull request touches none of the files that need the deployment's review ([CONTRIBUTING.md](../../CONTRIBUTING.md)). The code that builds option (a) will: a new site-file key and a new context attribute are two of those contracts.
- **The platform's side.** The gate sidecar and the catalogue of calls belong to the platform, outside this repository.
- **The header.** session's check reads `Authorization` only, and this record does not make it read `Workload-Token`. The gate never moves the workload token into `Authorization`, because that would lose the person's token. If session ever checks a workload itself, it reads `Workload-Token` as a second verified identity: new code, with its own record.
- **Reach of the issuers.** The issuer's discovery document and its key set must be reachable from session at start. A cluster's issuer often is not public. That is the deployment's to arrange, and it is open below.
- **The corrected sentence is the only change to 0040.** Its Status line gets a pointer to this record, as the rule for a partial correction asks. Nothing else in 0040 is edited.

## Roads not taken

| Road | Why not |
| --- | --- |
| session audits nothing for these tokens, so no accepted call is recorded | Refused: then a workload call has no record anywhere. The cloud's own log does not tell the installation which route a call reached |
| session runs its own token service for workloads | Refused: the cloud already issues the token, signs it and publishes the keys. A service of ours would be a second issuer to run, audit and protect, to carry what the cloud already says |
| mTLS between the services, now | Not now. It is the owner's choice for the first step to take the clouds' tokens. It stays possible beside them |
| Treat a workload token as a person's token and tell them apart by group | A cloud's workload token has no groups to test. That is the reason for the choice in 3 |
| Make `bearer.audit: accepted` the default for every verify-only issuer | Refused: an issuer whose mints the installation's audit does hold would be recorded twice. The choice stays on the entry, as 0040 decided |
| Move the bearer key set to atoom's shared verifier in this record | Not decided: the verifier is not shipped, and the move is a change of code. This record says only that the move is planned |

## Open

- How the workload name is made from each cloud's claims, and where: in session, or at the gate sidecar, which would then present a name session trusts. The Azure and AWS-role forms need an accepted record, which the record of sluis on workload names is expected to give; and each cloud's token needs a test.
- What each cloud's `typ` and `aud` are. The expectation is `bearer.typ: JWT`, to be proved with a real token of each.
- Whether session can reach each issuer's discovery document and key set from where it runs, for a cluster's issuer in particular.
- The record for sluis v2 as an issuer of workload tokens, later.
