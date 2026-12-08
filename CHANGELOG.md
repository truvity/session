# Changelog

What changed in session, newest first. Each entry names the pull request's step of the
[plan](docs/design.md#16-status-and-next-steps).

## Unreleased

### Sites in an installation: the signed site file, `session site erase`, and the operators' page

The rest of [0039](docs/decisions/0039-several-sites-as-tenants-of-one-installation.md) (proposed; the maintainer's review is open): T3 B, the signed site file, and the offboarding of a site, with the operators' procedures. Not breaking: an installation that gives no `--site-publisher` reads its site files as before, and `session site erase` is a new command. **A change of the start-up flags and commands, and of the audit catalogue: the deployment's review.** The operators' page is [docs/sites.md](docs/sites.md), which also holds the migration of an installation of one site to the layout of 0039 (D11).

- **The signed site file (T3 B).** `--site-publisher [SITE/]KID=FILE`, repeatable, on `session serve`, `session ring` and `session check`: the publisher's P-384 public key (PEM) and the kid its signatures name. Once any is given, every site file must be atoom's signed document of the new kind `SessionSite` (a JWS, ES384, whose payload is the site file's YAML byte for byte), verified under the keys pinned for its site (`SITE/KID=FILE`, else the keys without `SITE/`; a site with keys of its own does not take the shared ones). A file that is not signed, is signed under another key or kid, is changed after the signature, is of another kind (a signed policy bundle) or belongs to a site no key is pinned for leaves **that site** unserved: its host answers 404 `no_site`, nothing of the file is read (so a forged file cannot take another site's host), `session_site_up{site}` is 0, and the other sites serve. A signed file with no `--site-publisher` is refused with a message that names the flag. Without the flag a site file is the YAML, as before: that is the migration. The record names one publisher key for the installation (T3 B); the `SITE/` form is a key for one site, pinned by the flags and not by a signed index (T3 C), so that the sites of several publishers can share an installation.
- **`session site erase --erase-site NAME`** offboards one site (0039, D9): the seal block's `Erase` of the site's scope (every data key, so what the site sealed no longer opens), then the deletion of every item under `<site>/`, and nothing outside that prefix. It takes the flags of `session serve` for the installation after the site left it. A **dry run** until `--confirm NAME` (the name typed again): it reads the store only and prints what the site holds by kind. It **refuses** while the site is still served (it is among the `--site`, or the installation without `--site` has a document `site` that names it), with a `--confirm` that is not the name, or without an audit switch; it fails, and says so, when items are still written under the site after the deletion, and a second run is safe. The flag is `--erase-site` and not `--site`, which is the installation's list of sites, as `--ring-site` is for `session ring`.
- **New audit action `site-erase`** (API Activity, activity Other "Site Erase", outcome success; the product object has `site` only and no subject), sent and waited for when a site is erased. The committed catalogue `deploy/audit/audit-catalogue.json` grows by the action: **publish it to the writer before the release that emits it is rolled.** 0039's D10 said the catalogue does not change (T10 A) for a site refused at load, which is still so; the offboarding of a site is the one new fact.
- `docs/sites.md`: adding a site, the signed site file and its migration, the migration of an installation of one site, offboarding, promotion and demotion, and what the 404 and 503 of a host mean.
- Go API: `internal/site.Publishers`, `Pin`, `ParsePin`, `NewPublishers`, `Open`, `Kind`, `NameOf`; `internal/offboard` (`Count`, `Delete`); `internal/sealer.Erase` and `EraseRules`; `audit.SiteErasure`; `policytest.Publisher.SignKind` (test helper).

### atoom 0.15.0

A pin move ([0042](docs/decisions/0042-atoom-0.15.0.md)), with no change of behaviour. Not breaking.

- **Every atoom module at 0.15.0**, one version (`go list -m all` lists one). atoom 0.13.0 to 0.15.0 break none of the modules session links; `signed`, the signed document's verifier that `policy` re-exports since 0.14.0, joins the build as an indirect module. `spike/` keeps its pins. `truvity/audit/emitter` stays at 0.21.0.
- `store/dynamodb` 0.13.0 needs `dynamodb:UpdateItem` for the store port's `Add`; session never calls `Add`, so the role's grants stay as they are.
- `internal/atoomx.Mount` calls atoom's `socket.InProcess`, and its own copy of the in-memory listener is gone. The stale comment that said atoom ships no helper is gone with it.

### Bearer callers beside browsers: the adapters and the metadata document

The second part of [0040](docs/decisions/0040-bearer-callers-beside-browsers.md) (proposed; the maintainer's review is open): what puts the core's answers on the wire. Not breaking: a site file without `callers` answers exactly as before, and the new path is served only by a site that has a route for bearer callers. **Do not roll the core's part without this one to a site that turns bearer on**: the challenge of the 401 would not reach the client, and the address it names would be a 404.

- The Envoy gRPC and HTTP adapters and the nginx adapter carry `Decision.Headers` on the wire, which is `WWW-Authenticate` of a bearer route's 401. gRPC puts it on the denied response. HTTP sets it on the check's answer, and the example's `allowed_client_headers` now names `www-authenticate`. nginx carries it in a new marker header of the check's 401, `X-Session-WWW-Authenticate` (several values joined with `, `), and `@session_answer` sets `WWW-Authenticate` from it.
- `authorization` is among the headers the proxy sends to the check: Envoy's `allowed_headers` in `examples/envoy/envoy.yaml` (both listeners) and `headersToExtAuth` in `examples/envoy-gateway/site.yaml`. nginx already sends every header; its example now says so.
- session serves the protected resource metadata (RFC 9728) at `/.well-known/oauth-protected-resource` on the sign-in listener (`--listen`): `{"resource": "<the site's origin>", "authorization_servers": [<the identifiers of the site's issuers>], "bearer_methods_supported": ["header"]}`, with `Cache-Control: public, max-age=300` and no `Access-Control-*` header. A site with no route that takes a bearer serves none (404). Every example routes that one path to session without a check, as it routes `/_session/`: an Envoy route with `ExtAuthzPerRoute` disabled, an nginx `location =`, an Envoy Gateway `HTTPRoute` with no `SecurityPolicy`.
- Tests: the adapters' unit tests and their runs through a real Envoy (both modes) and a real nginx; the conformance suite's `TestBearer` through the three hosts against the test Keycloak, with a robot (a client of the realm, client credentials grant) on a bearer route and a both route, the 401, the metadata, the token from the issuer, and the retry of an MCP client; the refusals (another audience, another `typ`, not a token) with the one-word answer and the challenge, a bearer on a browser-only route ignored, no CORS header on the metadata, the audit record of a refusal without the token.
- Go API: `core.Core.ProtectedResource()`; `internal/nginx.HeaderChallenge`; `internal/bearertest` (test helper).

### Bearer callers beside browsers: the core

The core of [0040](docs/decisions/0040-bearer-callers-beside-browsers.md) (proposed; the maintainer's review is open): a route may take an access token of the site's issuer in `Authorization: Bearer` from a caller that has no browser. The adapters (the answer's `WWW-Authenticate` on the wire, `authorization` in the proxy's headers) and the protected resource metadata document follow in the next pull request, so nothing here reaches a client yet. Not breaking: a site file without the new keys, and every route without `callers`, behave exactly as before.

- New site-file keys. A route: `callers` (`browser`, the default, `bearer` or `both`) and `bearer` with `audience` (required with `bearer` or `both`; what the token's `aud` must contain, exactly) and `max_ttl` (the cap on `exp - iat`; at most 15m, which is also the default). An issuer: `bearer.typ`, the `typ` of its access tokens, `at+jwt` (the default) or `JWT`. The file is refused at start when a route's `bearer.audience` equals the `client.id` of any of the site's issuers, when `bearer` settings stand on a `browser` route, when `callers` is not `browser` on a `public` or `exchange` route (a bearer on an exchange route is open in 0040), and when a route for `bearer` callers asks to redirect.
- The check reads `Authorization: Bearer` on a route that takes one. A presented bearer is judged alone: the cookie is not read, there is no CSRF check, and a bad token is a 401 with `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource", error="invalid_token"` and the body `{"error":"invalid_token"}`, never a redirect and never a fall back to the cookie. It checks the signature (asymmetric algorithms only), `iss` (one of the site's issuers), `aud` (contains the route's `bearer.audience`), the JWS `typ` (the issuer's `bearer.typ`), `exp` and `iat` (present, with 30 s of skew), `exp - iat` at most the route's `max_ttl`, and `sub`; a token with a `nonce` or an `at_hash` is an ID token and is refused. A token longer than 8 KiB is refused before it is parsed. On success the upstream gets the same `X-Session-Identity` as for a browser, with `idp` the site's id of the token's issuer, `groups` from the token's `groups` claim, and the caller's `Authorization` stripped. An issuer whose keys cannot be had is a 503.
- The keys of an issuer for its access tokens are fetched from the `jwks_uri` of its discovery by session's own key set (`internal/signin/bearer.go`): kept for the issuer's `Cache-Control` (one to 60 minutes, five when it says nothing), fetched at most once in 10 seconds, and never trusted past that.
- `session authorizer` (API Gateway) refuses a site file that has a route with `callers` `bearer` or `both` at start.
- New audit action `bearer` (Authentication, activity Other "Bearer"; outcomes success and failure), with two new members of the product object, `client` and `jti`. The core emits a record for a refused bearer, with a closed reason (`expired`, `audience`, `typ`, `too_long`, `signature`, `issuer`, `malformed`, `id_token`, `ttl`, `not_yet`, `claims`) and the subject, client and jti only once the signature verified; an accepted bearer is counted as the metric `allow/bearer` and has no record. The committed catalogue `deploy/audit/audit-catalogue.json` grows by the action: **publish it to the writer before the release that emits it is rolled.**
- Go API: `core.Route` gains `Callers` and `Bearer`; `core.SiteIssuer` gains `BearerTyp`; `core.Decision` gains `Headers`; `core.Event` gains `Client` and `JTI`; `core.EventBearer`; `core.BearerVerifier` and `Core.SetBearer` (given by `signin.New`).

### The rotation ring of the signing keys

The token block's rotation ring for both signing purposes ([0038](docs/decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md), owner's answers R1 A, R2 B, R3 and R4 as proposed, R5 A, R6 A, R7 A, R8 B). A rotation no longer breaks apps or issuers: a new key is published before it signs, and the previous key stays in `/_session/jwks` until every token it signed has expired. Before 1.0 a breaking change raises the minor version: the release is 0.3.0. The procedure for operators is [docs/key-rotation.md](docs/key-rotation.md).

- **Breaking, start-up flags: `--key` names key slots, not purposes.** `client-assertion` and `identity-header` each have two slots, `<purpose>-a` and `<purpose>-b`, both bound at every start: `--key client-assertion-a=awskms --key client-assertion-b=awskms --key identity-header-a=awskms --key identity-header-b=awskms` (and `--key wrapping=awskms` as before). `--key client-assertion=...` and `--key identity-header=...` are refused at start with a message that names the slots. On KMS a slot's key is the alias `alias/<--kms-alias-prefix>/<slot>`, so a site has four signing keys (`ECC_NIST_P256`, `SIGN_VERIFY`), each with `kms:DescribeKey`, `kms:GetPublicKey` and `kms:Sign` for session's role. **Migration, with no gap:** (1) before deploying, add the alias `<purpose>-a` to each existing signing key (the kid is made from the key ARN, so it does not change), make the `-b` keys and grant the role on them, and at an issuer that holds the client assertion's key inline (sluis v1) add the `client-assertion-b` public key to the client's `jwks`; (2) deploy with `--key <slot>=awskms` for the four slots and slot `a` current: the first signature finds no ring and makes the existing key active at once, with the kid readers hold; (3) after the rollout the bare purpose aliases may go. On the key file driver the slots are new files, so a local key directory gets new keys.
- New: `--signing-slot PURPOSE=a|b`, repeatable, the current slot of a ring: the slot whose key is to sign (`a` when not named). A scheduled rotation binds the spare slot to a new key and restarts with that slot current; the new key is published for `Lead`, then signs; the old key signs for `Overlap` more on the replicas that have not restarted, and leaves the JWKS after `Retain`.
- The figures are constants, not settings: the client assertion's `TokenLifetime` 2 minutes, `CacheMaxAge` 6, `Lead` 10, `Retain` 10; the identity header's 2, 11, 15, 10; `Overlap` 10 minutes for both; `Bootstrap` 0, `AtOnce` and `Confirm` off. A test holds them to the JWKS's `max-age`, the tokens' lifetimes and the skew.
- The node is the installation, `session/<site>`, shared by the replicas; the rings are items of session's store under `token-ring/` (`token-ring/client-assertion`, `token-ring/identity-header`), read linearizably at every signature. A ring that cannot be read fails the signature closed: the identity header answers 503 and the sign-in fails. No new right for the store.
- `session serve` runs `Reconcile` of both rings every 60 seconds, with up to 10 seconds of jitter, so that an idle ring moves on time. `session authorizer` runs none.
- `/_session/jwks` lists every published key of both rings (pre-published, active and retiring), the client assertion's first, still with `max-age=300`, and is served from an in-process copy at most 10 seconds old.
- New: `session ring show` and `session ring revoke --purpose PURPOSE --kid KID`, run with the flags of `session serve` (its serve-only flags are accepted and ignored): the rings with each key's slot, state, since when and the kid this node signs with; and the revocation of a key, at once and for good. A revoke of a kid the ring does not hold is recorded too, so that key never joins.
- New audit action `signing-key` (API Activity, activity Other "Key Ring", outcome success): one record for each change of a ring, from the instance whose write made it, with `site`, `purpose`, `kid`, `change`, `state` and `reason` (`shortcut`), never a subject; `api.operation` is the token block's call and `src_endpoint.name` is `session`. Handed to the emitter without waiting; `session ring revoke` waits for its record before it exits. The committed catalogue `deploy/audit/audit-catalogue.json` grows by the action.
- Go API: `signin.Purposes()` declares the four slots; `signin.TokenPurposes(current)` takes the current slots; `signin.Signer.JWK` is the key the ring signs with; `sealer.Options` takes `Observe` and `Clock`; `sealertest.TokensOn` runs instances of one node on a shared store; `signin.Options.Now` is the clock of the JWKS copy; `kctest.RealmSpec.JWKSURL`.
- Tests: the ring on the store double with a clock the test moves (the migration, a rotation through every state, two replicas of one node, a compromise, a revocation, the JWKS copy's age, a ring that cannot be read); a client declared at Keycloak by the site's JWKS URL across a rotation of the client assertion; sluis v1 with both slots' keys inline across a rotation, and a key it does not hold refused; the conformance suite declares the client by JWKS URL and rotates both purposes between two sign-ins through each host.

## v0.2.0 - 2026-11-30

atoom 0.12.0 under every module and the audit catalogue's record accepted (0036, owner C1 A, C2 A, C3 A). No flag, site file, record or behaviour changes from v0.1.0. The image is `ghcr.io/truvity/session:0.2.0`.

### atoom 0.12.0

- **Every atoom module at 0.12.0** ([0037](docs/decisions/0037-atoom-0.12.0.md)). `go list -m all` lists one atoom version. `spike/` keeps its pins. atoom 0.10.0 to 0.12.0 have no breaking change for the modules session links, so no code, flag, record or catalogue changes. `truvity/audit/emitter` stays at 0.21.0, its newest release; the build selects atoom 0.12.0 for it.
- `just test-sluis-v1` runs against sluis 1.88.3, pinned by its multi-arch index digest.

## v0.1.0 - 2026-11-27

The first release: the version the first site runs. The demo site on devel (`session-demo.devel.truvity.xyz`, issuer Keycloak's `staff-truvity`) passes the remote conformance suite (`just test-remote`), which was the tag's done-line ([0025](docs/decisions/0025-first-version-for-the-first-sites.md), [0028](docs/decisions/0028-the-image.md), owner D80 A). The image is `ghcr.io/truvity/session:0.1.0`.

### The claim `idp`

- Added (not breaking): the identity header (`X-Session-Identity`) and `/_session/whoami` carry `idp`, the site file's id of the session's issuer ([0035](docs/decisions/0035-the-idp-claim.md), owner decision D115 A), on every site, with one issuer too. An app that keys data by person uses `idp` and `sub` together.
- Go API: `core.Rules.Issuers` is a list of `core.SiteIssuer` (the id and the identifier), no longer of identifiers.
- The conformance suite checks `idp` in whoami and in the identity header, locally and through the remote runner (the id `ISSUER=` names).

### atoom 0.9.0, audit 0.21.0 and the audit catalogue

- **Every atoom module at 0.9.0** and `truvity/audit/emitter` at 0.21.0 ([0036](docs/decisions/0036-atoom-0.9.0-and-the-audit-catalogue.md), owner decision D118 A). `go list -m all` lists one atoom version. `spike/` keeps its pins. The transport message is atoom's generic `Message{id, payload}` (B12). Its bytes are the same as before, so no flag, record or queue changes. `internal/audit.Lines` refuses an empty message with `message.id` and `message.payload`.
- New: `session catalogue [--release V]` writes the payload of session's `AuditCatalogue`, the one item `default` with `release`, `policy`, `table` and `schemas`, made from the action table in `internal/audit`. The release defaults to the binary's version. The command refuses a release that is not a semantic version, and schemas that fail audit's schema policy. audit's writer quarantines every record of a project without a catalogue.
- New: the committed catalogue `deploy/audit/audit-catalogue.json`, for the release 0.0.0, which covers every build before the first tag. `just catalogue` writes it, and `just check-catalogue` fails in the CI job `lint` while it is not what the table makes. Signing it as `AuditCatalogue` and publishing it to the writer's source as `audit-catalogue.jws` is the deployment's work, described in 0036.

### sluis v1 as an issuer

- New, site file: an issuer entry's `client.par`, `required` (the default) or `unavailable` ([0033](docs/decisions/0033-sluis-v1-as-an-issuer.md), owner decisions D92 A and O2 A). With `unavailable` the sign-in at that issuer sends the authorization request on the browser's URL instead of by PAR; the callback's checks are the same (the binding cookie, the state once, the nonce, PKCE S256, RFC 9207 `iss`, the code redeemed with the client's `private_key_jwt` assertion). session refuses to start with `unavailable` when the issuer's discovery offers PAR, so the setting never turns PAR off where the issuer has it, and logs a warning at start for each issuer that signs in without it. Any other value is refused.
- New: `just test-sluis-v1`, the sign-in handler against sluis v1 in a container (no PAR, `private_key_jwt`): the authorization request on the URL taken by sluis, session's client assertion accepted at its revocation endpoint and refused the second time, and the logout to its end-session. The image pin is a placeholder until a sluis release has `private_key_jwt`; until then the recipe says so and passes. `SESSION_TEST_SLUIS_V1_BIN` runs the same test against a sluis binary.

### Several issuers per site

- **Breaking, site file:** a site names its issuers in a list, `issuers` ([0034](docs/decisions/0034-several-issuers-per-site.md), owner decision D84 A). Each entry has an `id`, a `label`, the issuer identifier `issuer`, its `client` and its `scopes`. The top-level `issuer`, `client` and `scopes` are gone, and a file that still has them is refused with a message that names 0034: move them into one entry of `issuers` and give it an `id` and a `label`. With one issuer, behaviour is as before. No migration: nothing is deployed.
- New: `/_session/signin`, the sign-in page of a site of several issuers: one plain link for each, "Sign in with \<label\>", no script, session's own neutral template, with a strict `Content-Security-Policy`. `/_session/login` without `issuer=` sends the browser there; `?issuer=<id>` on either path goes to that issuer at once.
- New: `signin.remember_choice`, a duration, off by default: the issuer a person signed in with is kept in `__Host-<site>-issuer`, and a login that names no issuer goes to it. The check strips the cookie from what the site gets.
- Each sign-in is a PAR and PKCE flow at the issuer chosen, with the site's client there and an assertion for that issuer; the transaction records the issuer, and a callback whose `iss` names another issuer is refused (the mix-up defence). A session whose issuer the site file no longer names is no session.
- The exchange, the refresh, the revocation and the end-session go to the session's own issuer. Without a live session, a site of several issuers ends at the remembered issuer, or sends the browser back to the site. A back-channel logout token is verified by the site's issuer its `iss` names, and ends only that issuer's sessions; a token of another issuer is refused with the audit reason `issuer`.
- Go API: `core.Options.Issuer` is now `Issuers`, by issuer identifier; `core.Rules.Issuers` lists the site's issuers; `signin.Options` takes `Issuers` and `Remember`.
- **Breaking, remote runner:** `ISSUER=` is the id of the site file's issuer to sign in through (needed when the file has several), no longer a URL; the runner adds `?issuer=<id>` to the sign-in page.
- New: `TestConformanceTwoIssuers`, two Keycloak realms through Envoy over gRPC: the page, `?issuer=`, a sign-in through each, a mix-up refused, a policy by issuer, the exchange at the session's issuer, logout and back-channel logout through the right issuer.

### atoom 0.8.0: the audit transports NATS and SQS, and the AppConfig source

- **Every atoom module at 0.8.0** ([0032](docs/decisions/0032-atoom-0.8.0-transports-and-the-appconfig-source.md)); `go.mod` adds atoom's `transport/nats`, `transport/sqs` and `source/appconfig`. `spike/` keeps its pins. The token block's rotation ring (atoom's B8b) is not adopted: the first sites rotate no signing key ([0025](docs/decisions/0025-first-version-for-the-first-sites.md)); it is the next step.
- New: `--audit-nats URL`, atoom's Go NATS JetStream transport driver in the process (D65 A), with `--audit-nats-stream`, `--audit-nats-subject` (required), `--audit-nats-creds` or `--audit-nats-token-file`, and `--audit-nats-tls-ca`. The stream is the deployment's; session only publishes, and JetStream drops a retry by the message's uid.
- New: `--audit-sqs QUEUE_URL`, atoom's Go SQS transport driver in the process on a FIFO queue, the audit switch of a Lambda function (D44 A).
- The audit transport is exactly one of `--audit-socket`, `--audit-nats`, `--audit-sqs` and `--audit-stdout`; none or several are refused at start, and so is a `--audit-nats-*` setting without `--audit-nats`. The message for none changed: "an audit transport is required".
- New: `--source-appconfig APP/ENV/PROFILE`, atoom's Go AWS AppConfig source driver in the process (D71 A): the site file is the profile `PROFILE`, every other document the profile of its name. Exactly one of `--config-dir` and `--source-appconfig`; the message for none is "--config-dir or --source-appconfig is required".
- New: `just test-nats`, `--audit-nats` against a NATS server with JetStream in a container, in the CI job of the containers: a sign-in's record lands once.

### Logout across hosts

- **The back-channel logout lookup uses atoom's index entries** ([0031](docs/decisions/0031-logout-across-hosts.md)), in place of the pointer items of [0010](docs/decisions/0010-logout-pointer-items.md): each session item carries the entries `sid` and `sub` (keyed hashes of the issuer and the value), resent by every put of it, the idle refresh and the write of refreshed tokens included; a back-channel logout finds the sessions with a linearizable `Query` by entry. A sign-in no longer reads or rewrites a shared item, so parallel sign-ins of one subject never retry. No migration: nothing is deployed.
- **A logout without a live session goes to the issuer's end-session** too (without `id_token_hint`), so "sign out" always ends the issuer's session.
- **The person's logout revokes the refresh token** at the issuer's `revocation_endpoint` (RFC 7009, with the client's assertion), best effort and bounded by the exchange timeout, when discovery names one. A failure is counted in the new `session_logout_revocation_failed_total` and the logout goes on.
- The logout answer also clears the sign-in binding cookie `__Host-<site>-signin`.

### Step 5, part one: the API Gateway authorizer

- New: `session authorizer`, the API Gateway Lambda authorizer as a native Go handler of the check ([0014](docs/decisions/0014-authorizer-native-go-handler.md), [0030](docs/decisions/0030-lambda-handlers-step-5-choices.md)), for the HTTP API (payload 2.0, simple responses) and the REST API (REQUEST authorizer, and payload 1.0). It runs only as a Lambda function. No session is the error `Unauthorized` (401), every other refusal a deny (403), an unavailable check a function error (500); an allow carries the token, the identity header and the site's cookies in the context keys `authorization`, `identity` and `cookie`, for the integration's parameter mapping.
- New: `internal/apigateway`, the adapter, beside `internal/envoy` and `internal/nginx`. `go.mod` gains `github.com/aws/aws-lambda-go` 1.55.1.
- The sign-in function on Lambda is `session serve --check-grpc ''` behind the Lambda Web Adapter; no code of its own.
- Not yet deployable with audit to a writer: on Lambda the transport is atoom B9's `transport/sqs`, not yet released; `--audit-stdout` serves the emulator and local runs only.

### Step 4: the image

- **The image** `ghcr.io/truvity/session` ([0028](docs/decisions/0028-the-image.md)): `.github/workflows/image.yaml` publishes `master-<commit>` on a push to `master` (version `0.0.0-master.<commit>`) and `X.Y.Z` on a tag `vX.Y.Z`, for `linux/amd64` and `linux/arm64`, from `just build-image`. A pull request publishes nothing.
- **The remote runner** ([0029](docs/decisions/0029-the-remote-runner.md)): `just test-remote HOST=...` runs the remote-capable conformance scenarios against a deployed site, with the site file `conformance/remote/site.yaml`. Each scenario says where it runs; the local suite is unchanged.
- **The test backend** `ghcr.io/truvity/session-echo` (`conformance/echo`), published beside `ghcr.io/truvity/session` with the same tag; the local stand serves the same handler.

### atoom 0.7.0: the key drivers are told no installation

- **atoom 0.7.0** for every atoom module ([0027](docs/decisions/0027-atoom-0.7.0-and-the-audit-scope-flag.md)). `spike/` keeps the pins it ran with. `truvity/audit/emitter` stays at 0.19.0 and runs on it.
- **Breaking, start-up:** `--environment` is renamed `--audit-scope`. It is the scope of the security-audit log only (`local` when unset); nothing in session decides by its value. `--environment` is no longer a flag, so a deployment that passes it fails to start: rename it to `--audit-scope` with the same value, and the records keep the same scope.
- session tells no key driver an installation: atoom 0.7.0's `key/software` has no environments, and `atoomx.KeyOptions.Environment` and the environment argument of `atoomx.SoftwareKeys` are gone. Any label now works with a purpose on the software driver. A deployment that must not hold keys in files puts its purposes on AWS KMS with `--key PURPOSE=awskms[:KEY]`.
- atoom's clients send the correlation header `Atoom-Correlation-Id`; session reads no correlation header itself.

### The audit transport is an explicit switch

- **Breaking, start-up:** `session serve` takes exactly one of `--audit-socket PATH` and the new `--audit-stdout` ([0024](docs/decisions/0024-audit-transport-is-an-explicit-switch.md)). With neither it refuses to start, and with both too, whatever `--environment` says. `--audit-stdout` writes each security-audit record as one JSON line to stdout, for local development; a local run that relied on an unset `--environment` now adds `--audit-stdout`.
- **Breaking, start-up:** `--environment local` is no longer special. `--environment` is a label: the scope of the audit log (`local` when unset) and, until atoom 0.7.0, the environment the software key driver is told, verbatim. atoom 0.6.0's software driver takes only unset, `development`, `staging` or `production`, and refuses any other value when a purpose is on it.

### Step 3.7: the emitter of truvity/audit

- **Security-audit records go through the emitter of `truvity/audit`** (`github.com/truvity/audit/emitter` 0.19.0, [0023](docs/decisions/0023-audit-emitter.md)), over atoom's `transport` port, in place of the stand-in. Every atoom module stays at 0.6.0; `transport` and `socket` are added.
- **Breaking, audit:** each record is an OCSF 1.9.0 record in RFC 8785 canonical JSON, of session's action table: `sign-in` (with its failure, the old `sign-in-failed`), `logout`, `back-channel-logout`, `denied` (API Activity, with the policy decision), `token-exchange` and `refresh` (the old `refresh-failed`). The site, the issuer, the route and the audience are in `unmapped.session`; a policy denial's digest is `policy.version`, with the bundle's name as `policy.uid`. A reason that is not a closed word is `unrecognised`.
- **Breaking, audit:** the subject is never in a record: it is a pseudonym, `p1.<YYYYMM>.<value>`, made by the seal block under the new keyed-hash purpose `pseudonym`, one data key a month, label `session-pseudonym-v1`.
- A sign-in waits until the transport says its record is durable, and fails closed with 503 when it does not; every other event is best effort, bounded by a second, counted in `session_audit_dropped_total` when lost, and reported by the emitter's next record.
- New: `session serve --audit-socket PATH`, the emit socket of the environment's transport driver (atoom's `transport-spool`). Without it, a driver in the process writes each record as one JSON line to stdout, for local development only.
- **Breaking, start-up:** `--environment` is unset by default (it was `development`); unset or `local` is local development, where the drivers are told no environment. Every named environment (`devel`, `stage`, `production` or any other value) refuses to start without `--audit-socket`.
- New: `internal/audit` holds session's action table and its schemas (`Table`, `Schemas`), the client of an emit socket and `Lines`; the seal block's `Pseudonym`; the conformance suite runs the emitter and checks its records after each host.
- The default build's version is `0.0.0-dev` (it was `dev`): the records name it, and the writer takes only a semantic version.

### atoom 0.6.0: the token block

- **atoom 0.6.0** for every atoom module, and one new one: `blocks/token` ([0022](docs/decisions/0022-atoom-token-block.md)). `spike/` keeps the pins it ran with.
- **The client assertion and the identity header are signed by atoom's `token` block**, in place of session's own JWS code: in process, over the seal block session already runs, which signs through the key port. `key/route` gives the seal block one key client in front of the drivers, so each purpose stays on the driver `--key` chose.
- **`/_session/jwks` is the block's key set** of the two purposes, with the same `Cache-Control: max-age=300`. The keys and their members are the same; only the order of the members inside each key differs.
- Unchanged for issuers and apps: the header (`alg` ES256, `kid` the key port's `key_id`, `typ` `JWT` or `session-identity+jwt`, in that order), the claims, the lifetimes and the identity header's 30-second reuse.
- The seal block's rules now allow `Sign` and `PublicKey` under the two signing purposes, and nothing more. The block reads each public key at its start and for each key set rather than for each signature, and checks each signature before it answers. The start ensures the signing keys with the wrapping key: a missing or wrong KMS key fails it as before.
- New: `sealertest.Tokens`, the seal and token blocks over the signing keys a test chose; a test that the headers are byte for byte the earlier ones.

### atoom 0.5.0: the policy loader and the seal block

- **atoom 0.5.0** for every atoom module (`common`, `key`, `key/awskms`, `key/software`, `source`, `source/file`, `store`, `store/dynamodb`, `socket`), and two new ones: `policy` and `blocks/seal` ([0021](docs/decisions/0021-atoom-policy-loader-and-seal-block.md)). `spike/` keeps the pins it ran with.
- **The policy bundle is atoom's signed bundle**, loaded by atoom's `policy` library in place of the interim loader: a JWS of the kind `PolicyBundle` (ES384), read through the source port as `policy-bundle`, verified under the one key the site file pins, validated against its schema in strict mode, swapped in atomically and refreshed on the file driver's watch. A failed reload keeps the last good set; a cold start without a valid set refuses to run.
- **Breaking, site file:** `policy.verify_key` is required with `policy.bundle`: a `kid` and the publisher's P-384 public key as PEM. `policy-bundle.jws` is now the signed document, not Cedar text; its payload carries the schema and the policies by id (`examples/policy-bundle.json`, with session's schema, `internal/policy.Schema`).
- **Breaking, audit:** `policy_digest` is the SHA-384 of the bundle's payload in lower-case hex (96 characters), in place of `sha256:` and the SHA-256 of the Cedar text. A request that does not fit the bundle's schema is a 403, audited as `denied` with the reason `misfit`.
- **Sealing is atoom's `seal` block**, in place of the local sealer: data keys for each purpose of the installation `session/<site>`, wrapped by the new key purpose `wrapping` (ECDH-P384: the key file, or `--key wrapping=awskms` on an `ECC_NIST_P384` `KEY_AGREEMENT` key with `kms:DeriveSharedSecret`), with the wraps in session's store under `seal/`. Store keys are HMAC-SHA384.
- **Breaking, start-up:** `--seal-root` and `session seal-root` are gone. Items sealed by the local sealer do not open, and the store keys change: nothing is deployed, so nothing is migrated.
- New: `internal/sealer` (and `sealertest`), `internal/policy/policytest`, which signs bundles in tests; the KMS double answers `DeriveSharedSecret` for a key-agreement key.

### Step 3.4: the conformance suite

- **The conformance suite** ([0020](docs/decisions/0020-conformance-suite.md), proposed): `conformance/`, one set of scenarios run in a real headless browser (Chromium's headless shell 157, pinned by digest, driven by chromedp) against Keycloak through Envoy over gRPC, Envoy over HTTP and nginx, each running its example configuration as it is.
- The scenarios: a public route and the JSON 401; the sign-in redirect, Keycloak's form and the callback, with the S1 cookie read from the browser; a protected route with header stripping; the sign-in prefix; CSRF with and without the header; the exchange and identity-header routes, verified against the realm and `/_session/jwks`; a refused exchange; a store outage; bad paths; logout and Keycloak's end-session; back-channel logout; a refresh refused after an unseen logout, with the cookie cleared by the check.
- Where hosts differ by design, the suite asserts each host's answer: the empty 503 of Envoy's HTTP mode, Envoy's normalised dot segments and its own 400 on an encoded slash or backslash, nginx's 400 `bad_path` and the raw merged-slash path it passes the site.
- API Gateway and the Lambda authorizer are not in it: they need AWS, and run the scenarios in step 5's real-AWS check.
- New: `just test-conformance`, and the CI job `conformance`; `go.mod` adds chromedp v0.22.0 (tests only).

### Step 3.3: signing keys on AWS KMS

- **The key driver of each signing purpose is a start-up setting** ([0019](docs/decisions/0019-signing-keys-on-aws-kms.md), proposed): `session serve --key client-assertion=awskms` and `--key identity-header=awskms:<key ID, ARN or alias>`, repeatable, on atoom's `key/awskms` driver in-process. A purpose not named stays on the key file (`--key-dir`, now required only then). Without a named key, a purpose's KMS key is the alias `alias/<--kms-alias-prefix>/<purpose>`, `session/<site>` by default; `--kms-endpoint` names another endpoint.
- session never makes a KMS key: the deployment makes them (`ECC_NIST_P256`, `SIGN_VERIFY`), and the role needs `kms:DescribeKey`, `kms:GetPublicKey` and `kms:Sign`. A missing, disabled or wrong key fails the start.
- The kid is the key port's `key_id` as before (on KMS the key ARN and the fingerprint); the identity header's 30 s reuse keeps KMS off the request path.
- New: `internal/kmstest`, an in-process KMS double; the tests count KMS signatures and run sign-in, exchange and the identity header against Keycloak with both keys on it. No test calls AWS.
- atoom: `key/awskms` added at 0.3.0, the other pins unchanged.

### Step 3.2: the nginx adapter

- **nginx `auth_request`** ([0018](docs/decisions/0018-nginx-adapter.md), proposed): `session serve --check-nginx` serves the check at `/auth` and the refused exchange's page at `/error-page`. An allow carries the headers to set; every refusal is a 401 with markers (`X-Session-Action`, `X-Session-Status`, `X-Session-Location`, `X-Session-Body`) that `examples/nginx/nginx.conf` turns into the check's own answer and body, as on Envoy.
- The example reads `$uri$is_args$args` in the protected location (inside the check's own location `$uri` is the subrequest's path, which the first spike missed), refuses raw paths with dot segments or encoded dots, slashes or backslashes, and sets every owned header on every request.
- A failed or unreachable check is a 503 on nginx too, not 500.
- New: `just test-nginx`, the example run in nginx 1.30.8 (pinned by digest), in CI.

### Step 3.1: the exchange client and the identity header

- **The route modes `exchange` and `identity-header` start** ([0016](docs/decisions/0016-exchange-client-and-identity-header.md)); until now they were refused at start ([0015](docs/decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)).
- **`exchange`:** the allow answer carries `Authorization: Bearer` with a token of the route's `audience`, from an RFC 8693 token exchange at the issuer (`internal/exchange`), in the request the sluis v2 exchange serves. The token is cached under the session in the store, sealed, until its end minus 30 seconds; a lock in the store makes parallel checks exchange once; an old sign-in token is refreshed first under the same lock. A refused exchange is a 403 (the site's `error_page` to a navigation, JSON otherwise) and the session stays; a refresh refused with `invalid_grant` ends the session; an issuer outage is a 503.
- **`identity-header`:** the allow answer carries `X-Session-Identity`, a JWS of `typ` `session-identity+jwt` signed by the new key purpose `identity-header`, with the person's subject, name, email and groups, living a minute. `/_session/jwks` publishes it beside the client key.
- Logout, back-channel logout and a failed refresh delete the cached tokens with the session.
- New: `session serve --exchange-timeout` (2 s), the site file's `error_page`, the audit events `token-exchange` and `refresh-failed`, the metric `session_exchange_cache_write_failed_total`.
- The Envoy example's check timeout is 4 s (store timeout plus exchange timeout).
- Fix: deletes go in chunks of 100, DynamoDB's limit for one transaction; a back-channel logout of a person with more than 99 sessions failed on DynamoDB.

### Step 2: the check core, the sign-in handler and the Envoy adapters

- The check core on atoom's ports, the sign-in handler against Keycloak, and the Envoy gRPC and HTTP adapters ([0015](docs/decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)).
