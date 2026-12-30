# session

The single login component of an installation: it signs people in at their browsers, and it accepts the access tokens of callers that have no browser, for every site of the installation, behind Envoy Gateway, nginx or AWS API Gateway.

The latest release is on the [releases page](https://github.com/truvity/session/releases). The [changelog](CHANGELOG.md) lists every release.

## Why session exists

Envoy Gateway's OIDC filter signs a person in inside the proxy. Three things about it made us write `session`:

- **It keeps the tokens in browser cookies.** The tokens themselves leave the server, and a stolen cookie carries them. One token works for every API behind the site ([0001](docs/decisions/0001-purpose-scope-and-name.md), [0004](docs/decisions/0004-browser-session-contract.md)).
- **It documents no back-channel logout.** Its logout clears its own cookies. A logout at the issuer does not reach it.
- **It runs only inside Envoy.** A site behind nginx or AWS API Gateway needs another component ([0002](docs/decisions/0002-own-go-service-and-external-authorisation.md)).

What `session` does instead:

- **One component for every site.** One installation signs people in for several sites, each on its own host ([0039](docs/decisions/0039-several-sites-as-tenants-of-one-installation.md), [0041](docs/decisions/0041-session-as-the-single-login-component.md)). The person signs in once at the issuer. Each site keeps its own session.
- **Tokens stay on the server.** The browser holds only an opaque cookie, `__Host-<site>`: `Secure`, `HttpOnly`, `SameSite=Lax`, no `Domain` ([0004](docs/decisions/0004-browser-session-contract.md)). The tokens never reach the browser.
- **A careful sign-in.** The code flow always uses PKCE. It uses PAR and `private_key_jwt`, so `session` holds no client secret ([0004](docs/decisions/0004-browser-session-contract.md), [0005](docs/decisions/0005-tokens-per-api-and-issuers.md)). It checks the `iss` of the authorization response (RFC 9207) when the issuer's discovery says so ([0033](docs/decisions/0033-sluis-v1-as-an-issuer.md)).
- **A signed identity header for the upstream.** `X-Session-Identity` is a compact JWS, ES256, of `typ` `session-identity+jwt`. It lives 60 seconds. It carries `iss`, `aud`, `sub`, `name`, `email`, `groups` and `idp`. The upstream verifies it against `/_session/jwks` ([0016](docs/decisions/0016-exchange-client-and-identity-header.md), [0035](docs/decisions/0035-the-idp-claim.md)).
- **A token per audience.** On a route of mode `exchange`, `session` trades the session's token for a token of that route's audience (RFC 8693 token exchange) and caches it. No token works for every API ([0005](docs/decisions/0005-tokens-per-api-and-issuers.md), [0016](docs/decisions/0016-exchange-client-and-identity-header.md)).
- **Back-channel logout.** The issuer posts a logout token, and `session` ends the person's sessions on every replica. A retry by the issuer is safe ([0031](docs/decisions/0031-logout-across-hosts.md), [0053](docs/decisions/0053-a-back-channel-logout-is-safe-to-retry.md)).
- **Callers without a browser.** A route may accept `Authorization: Bearer` from robots, command-line tools and MCP clients. The tokens are JWT access tokens (`at+jwt`, RFC 9068, by default). The site serves its protected resource metadata (RFC 9728), also for a resource with a path such as an MCP server's, and the app learns which client is calling ([letting an AI agent call your site](docs/agents.md)). This works on Envoy and nginx ([0040](docs/decisions/0040-bearer-callers-beside-browsers.md)).
- **The same contract on every host.** Envoy external authorisation over gRPC (preferred) or HTTP, nginx `auth_request`, and an AWS API Gateway Lambda authorizer ([0002](docs/decisions/0002-own-go-service-and-external-authorisation.md), [0011](docs/decisions/0011-host-adapter-rules.md), [0012](docs/decisions/0012-lambda.md), [0015](docs/decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md), [0018](docs/decisions/0018-nginx-adapter.md)). The Lambda authorizer has code, unit tests and [a packaging tested in an emulator](docs/lambda.md); it has not run in a real account, where it starts only with `--allow-memory-read-by-same-user` ([0066](docs/decisions/0066-on-lambda-the-one-refused-hardening-step-may-be-accepted.md)), which lets every extension of the function read the opened keys, and it takes no bearer routes.
- **A drop-in for Envoy Gateway's OIDC filter.** `session from-securitypolicy` turns an `oidc` and `jwt` policy into session's files ([0043](docs/decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md)).

## What it is not

- **Not an issuer.** Keycloak or any OpenID provider stays the issuer. It signs the person in and holds their sign-in. `session` is its client ([0001](docs/decisions/0001-purpose-scope-and-name.md), [0041](docs/decisions/0041-session-as-the-single-login-component.md)). It has no passwords and no second factor of its own.
- **No front-channel logout.** It needs the issuer's page to load session's page in an iframe with session's cookie. Browsers block third-party cookies. Back-channel logout already reaches every replica ([0031](docs/decisions/0031-logout-across-hosts.md)).
- **No cookie shared across hosts.** One site per host, and the cookie has no `Domain` ([0004](docs/decisions/0004-browser-session-contract.md)). Carrying Envoy Gateway's token cookies or its `cookieDomain` over is refused ([0041](docs/decisions/0041-session-as-the-single-login-component.md)).
- **No reader of bodies.** The check sees only headers ([0002](docs/decisions/0002-own-go-service-and-external-authorisation.md)).

## How it compares

Checked 2026-12-18, against each product's current documentation, not by running it. "not documented" means the documentation does not settle the cell. "n/a" means the row does not apply to the product's design.

| | session | Envoy Gateway OIDC filter[^eg] | oauth2-proxy[^o2p] | Pomerium[^pom] | Authelia[^authelia] | mod_auth_openidc[^mod] |
| --- | --- | --- | --- | --- | --- | --- |
| PAR (RFC 9126) | Yes, unless the issuer has none ([0004](docs/decisions/0004-browser-session-contract.md), [0033](docs/decisions/0033-sluis-v1-as-an-issuer.md)) | not documented | not documented | not documented | n/a: its own login | Yes |
| `private_key_jwt` | Yes, the only method ([0005](docs/decisions/0005-tokens-per-api-and-issuers.md)) | No: a client secret | not documented: a client secret | not documented: a client secret | n/a: its own login | Yes |
| PKCE | Yes, S256, always ([0004](docs/decisions/0004-browser-session-contract.md)) | Yes | Yes (`code_challenge_method`) | not documented | n/a: its own login | Yes, S256 by default |
| `iss` check (RFC 9207) | Yes, when discovery says so ([0033](docs/decisions/0033-sluis-v1-as-an-issuer.md)) | not documented | not documented | not documented | n/a: its own login | Partial: required in its FAPI 2.0 profile; RFC 9207 not named |
| Back-channel logout | Yes ([0031](docs/decisions/0031-logout-across-hosts.md), [0053](docs/decisions/0053-a-back-channel-logout-is-safe-to-retry.md)) | not documented | not documented | not documented (front-channel logout is) | n/a: its own login | Yes |
| Tokens kept server-side, not in cookies | Yes ([0004](docs/decisions/0004-browser-session-contract.md)) | No: encrypted token cookies | Optional: the Redis store; the default keeps them in cookies | Yes | n/a: holds no issuer tokens; sessions in memory or Redis | Yes by default (`server-cache`); cookies optional |
| Envoy `ext_authz` gRPC | Yes, and HTTP ([0011](docs/decisions/0011-host-adapter-rules.md), [0015](docs/decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)) | n/a: a filter inside Envoy | not documented | not documented (it runs its own Envoy) | HTTP only | No: an Apache module |
| nginx `auth_request` | Yes ([0018](docs/decisions/0018-nginx-adapter.md)) | No | Yes | No: forward auth removed in 0.22 | Yes | not documented |
| API Gateway Lambda authorizer | Yes, not yet run in a real account ([0012](docs/decisions/0012-lambda.md)) | No | not documented | not documented | not documented | not documented |
| Per-audience token exchange (RFC 8693) | Yes ([0005](docs/decisions/0005-tokens-per-api-and-issuers.md), [0016](docs/decisions/0016-exchange-client-and-identity-header.md)) | not documented | not documented | not documented | No (planned, as a provider) | not documented |
| Bearer callers (RFC 9068, RFC 9728) | Yes, both; Envoy and nginx ([0040](docs/decisions/0040-bearer-callers-beside-browsers.md)) | Partial: bearer JWTs through the `jwt` policy; RFC 9068 and 9728 not documented | Partial: `skip_jwt_bearer_tokens`; RFC 9068 and 9728 not documented | Partial: issuer tokens and JWTs (`bearer_token_format`); RFC 9728 for MCP servers; RFC 9068 not documented | Partial: its own provider's tokens, opt-in; RFC 9068 as a provider; no RFC 9728 | Partial: a resource-server mode, deprecated for mod_oauth2; RFC 9728 not documented |
| Signed identity header to upstreams | Yes: `X-Session-Identity`, ES256, 60 s ([0016](docs/decisions/0016-exchange-client-and-identity-header.md), [0035](docs/decisions/0035-the-idp-claim.md)) | No: it forwards the issuer's access or ID token | No: plain headers | Yes: `X-Pomerium-Jwt-Assertion`, ES256 | No: plain `Remote-*` headers | Yes: `OIDCPassUserInfoAs signed_jwt` |

Where the others do more:

- **Envoy Gateway's filter** needs no extra service and no store. It can share its cookies across subdomains (`cookieDomain`); `session` refuses that on purpose.
- **oauth2-proxy** is stateless with its default cookie store, and shares a sign-in across subdomains with `cookie_domains`.
- **Pomerium** is a whole access proxy: a policy language, device identity, an MCP gateway, and an OpenID bridge for upstream apps.
- **Authelia** signs people in itself, with LDAP or a file, second factors and passkeys. It is also an OpenID provider, and as one it serves PAR, `private_key_jwt`, PKCE and RFC 9207 to its own clients. It is not a client of another issuer.
- **mod_auth_openidc** has DPoP (RFC 9449), certificate-bound tokens (RFC 8705) and a FAPI 2.0 profile.

[^eg]: Envoy Gateway, the latest documentation: the [API reference](https://gateway.envoyproxy.io/docs/api/extension_types/) (`OIDC`, `OIDCProvider`), the [OIDC task](https://gateway.envoyproxy.io/docs/tasks/security/oidc/) and the [JWT task](https://gateway.envoyproxy.io/docs/tasks/security/jwt-authentication/); Envoy's [OAuth2 filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/oauth2_filter).
[^o2p]: oauth2-proxy 7.15: the [configuration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview), the [session storage](https://oauth2-proxy.github.io/oauth2-proxy/configuration/session_storage), the [endpoints](https://oauth2-proxy.github.io/oauth2-proxy/features/endpoints) and the [nginx integration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/integrations/nginx).
[^pom]: Pomerium: the [identity provider settings](https://www.pomerium.com/docs/reference/identity-provider-settings), [authentication](https://www.pomerium.com/docs/capabilities/authentication), [getting the user's identity](https://www.pomerium.com/docs/capabilities/getting-users-identity), the [bearer token format](https://www.pomerium.com/docs/reference/bearer-token-format), [MCP](https://www.pomerium.com/docs/capabilities/mcp) and [upgrading](https://www.pomerium.com/docs/deploy/upgrading).
[^authelia]: Authelia: the [OpenID Connect support chart](https://www.authelia.com/integration/openid-connect/introduction/), the [first factor](https://www.authelia.com/configuration/first-factor/introduction/), [Envoy](https://www.authelia.com/integration/proxies/envoy/), [nginx](https://www.authelia.com/integration/proxies/nginx/), [trusted header SSO](https://www.authelia.com/integration/trusted-header-sso/introduction/) and [bearer tokens](https://www.authelia.com/integration/openid-connect/oauth-2.0-bearer-token-usage/).
[^mod]: mod_auth_openidc 2.4.20.6: the reference [`auth_openidc.conf`](https://github.com/OpenIDC/mod_auth_openidc/blob/master/auth_openidc.conf), the [ChangeLog](https://github.com/OpenIDC/mod_auth_openidc/blob/master/ChangeLog) and the wiki page [OAuth 2.0 Resource Server](https://github.com/OpenIDC/mod_auth_openidc/wiki/OAuth-2.0-Resource-Server).

## Migrating from oauth2-proxy

oauth2-proxy tells the upstream who the person is in plain headers. `session` puts the same facts in claims of the signed `X-Session-Identity`, on a route of mode `identity-header` ([0016](docs/decisions/0016-exchange-client-and-identity-header.md), [0035](docs/decisions/0035-the-idp-claim.md), [0040](docs/decisions/0040-bearer-callers-beside-browsers.md)):

| oauth2-proxy header | Claim of `X-Session-Identity` |
| --- | --- |
| `X-Forwarded-User`, `X-Auth-Request-User` | `sub`, with `idp`: a subject is unique only within its issuer |
| `X-Forwarded-Email`, `X-Auth-Request-Email` | `email` |
| `X-Forwarded-Groups`, `X-Auth-Request-Groups` | `groups`, always a list |
| `X-Forwarded-Preferred-Username` | None. `name` is the display name |

The upstream stops trusting the plain headers. It verifies the header's signature against the site's `/_session/jwks`, and checks `typ`, `iss`, `aud` and `exp` ([0016](docs/decisions/0016-exchange-client-and-identity-header.md)). A caller's own copy of the header is stripped, so the upstream sees only the one `session` set ([0040](docs/decisions/0040-bearer-callers-beside-browsers.md)). An upstream that took the access token (`pass_access_token`) gets a token of its own audience instead, on a route of mode `exchange` ([0016](docs/decisions/0016-exchange-client-and-identity-header.md)).

## What has been agreed

The owner's decisions of 2026-12-08, written in [record 0041](docs/decisions/0041-session-as-the-single-login-component.md):

- **One login component.** `session` is an OIDC client, of one issuer or several per site, that keeps a website's browser session on the server: the cookie holds only a session id, and the tokens never reach the browser. It answers "may this request pass?" for the proxy in front of the site (external authorisation: Envoy `ext_authz`, nginx `auth_request`, an API Gateway Lambda authorizer). The same check accepts `Authorization: Bearer` on a route that asks for it, from robots, command-line tools and MCP clients, on Envoy and nginx ([0040](docs/decisions/0040-bearer-callers-beside-browsers.md)). It holds no caller's session. An issuer may be verify-only (`login: false`): it only vouches for bearer tokens, and no one signs in at it.
- **Built on atoom, and atoom is asked for what is missing.** Stores, keys, sealing and configuration come from [atoom](https://github.com/truvity/atoom)'s ports, drivers and blocks (v0.38.0, pinned in `go.mod`). What atoom lacks is asked of it in issues; open on 2026-12-24 are [#96](https://github.com/truvity/atoom/issues/96), [#144](https://github.com/truvity/atoom/issues/144) and [#162](https://github.com/truvity/atoom/issues/162) to [#166](https://github.com/truvity/atoom/issues/166) (the ledger of the asks is in [design, section 16](docs/design.md#16-status-and-next-steps)). Who may reach a route is decided by Cedar, as a library. Its security-audit events go to [audit](https://github.com/truvity/audit). It never emits usage records.
- **Several sites per installation**, each behind its own host with its own issuers, keys, store prefix and policy ([0039](docs/decisions/0039-several-sites-as-tenants-of-one-installation.md), the operators' page [docs/sites.md](docs/sites.md)).
- **Every installation shape atoom plans.** The store and the keys may run in the process or as processes of their own over a UNIX socket (`--store-socket`, `--key-socket`, [0044](docs/decisions/0044-store-and-keys-over-a-socket.md)); the tier-0 core nodes are a test shape on that.
- **A level-1 drop-in for Envoy Gateway's OIDC filter:** the same configuration and the same behaviour that a person sees, with the tokens never in cookies. `session from-securitypolicy` turns an `oidc` and `jwt` policy into a site file, an external-authorisation policy and the routes ([0043](docs/decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md), [migrating](docs/migrating-from-envoy-gateway-oidc.md)). Carrying the filter's token cookies over (level 2) is refused.
- **Nothing designed earlier is dropped.** The ledger of 0041 says what each earlier record becomes.

### Installation shapes

A shape is the consumer's wiring of atoom's drivers, not an atoom feature. Where each stands on 2026-12-08, on `master`:

| Shape | State |
| --- | --- |
| Cluster, drivers linked in the process | Built: DynamoDB (`--dynamodb-table`) or PostgreSQL (`--postgres-dsn-file`, `--postgres-dsn-env`; [0064](docs/decisions/0064-postgresql-and-a-memory-store-in-the-process.md)), KMS or software keys, a file or AppConfig source, NATS or SQS audit. SSM and a driver registry are not there ([atoom #96](https://github.com/truvity/atoom/issues/96)) |
| Cluster or host, drivers as processes of their own over a UNIX socket | Built for the store and the keys, and proved off the nodes in CI (`just test-socket-drivers`); the audit spool is a socket as before |
| Lambda, drivers in the process | Code and unit tests; not run in a real account; one site; no bearer routes (the authorizer refuses them) |
| Tier-0 core node (test shape): small arm64 board, key on a YubiKey, rqlite store, systemd | The switches are built; not run on a node. The off-node proof stands a software key driver in for the card. Production on the nodes is a separate decision |
| Local run | The store in memory (`--memory-store-loses-everything`, `session serve` only, refused wherever a real installation shows), software keys with atoom's lab root (`--root-key lab`, not for real use; [0065](docs/decisions/0065-the-lab-root-on-a-developers-local-run.md)) or the root on a KMS emulator on the loopback, a file source, audit on stdout |

### What is built and what is planned (2026-12-24)

| State | What |
| --- | --- |
| Built, released by v0.6.0 (2026-12-24) | Browser sessions, the exchange client and the identity header, Envoy (gRPC and HTTP), nginx and Lambda authorizer adapters, several issuers per site, daily signing pairs wrapped under one root key on AWS KMS, made by `session mint` and opened in memory by `session serve` (0052, since v0.5.0), the audit emitter, the conformance suite; bearer callers beside browsers (0040) and verify-only issuers; several sites per installation and `session site erase` (0039); no configuration is signed (0051); the store and the keys over a socket and `session purposes` (0044); the level-1 generator and its five small settings (0043); a back-channel logout that is safe to retry (0053); a sign-out page (0054). the checks of the ID token of a sign-in and of a refresh (0055, since v0.5.3); an email header for apps that cannot verify the identity header, off by default (0057, since v0.6.0); AI agents and other software as callers (0058, since v0.6.0); atoom 0.37.0 (on `master`, not yet released). The [changelog](CHANGELOG.md) lists each release |
| Planned | The deployment's row kind for an installation of several sites; the demo's entry pages; a browser login for an ephemeral test host (a host-pattern site, development only); the run on a core node; a real-account Lambda run; the asks of atoom ([design, section 16](docs/design.md#16-status-and-next-steps)) |

`core/` is the session core, the block of [0009](docs/decisions/0009-session-core-block.md); it stays in `session` unless a second consumer of browser sessions appears. `spike/` holds throwaway prototype code from the first spike and the fit spike.

## Layout

| Path | Content |
| --- | --- |
| `core/` | The session core: records, cookie, idle and absolute expiry, logout pointers and tombstones, the exchange cache and lock, the identity header, the check |
| `cmd/session` | The service: `session serve` (`--site` and `--installation` for several sites; one of `--dynamodb-table`, `--store-socket`, `--postgres-dsn-file`, `--postgres-dsn-env` or `--memory-store-loses-everything` for the store, and `--key-socket`), `session mint` (one pass that makes the signing generations that are missing; a scheduler runs it hourly; `--root-installation` and `--root-key` name the root, as for `serve`), `session authorizer` (the API Gateway Lambda authorizer), `session check --site FILE` (repeatable), `session catalogue` (the payload of session's audit catalogue), `session from-securitypolicy` (the level-1 drop-in for Envoy Gateway's OIDC filter: a site file, the `extAuth` policy and routes, the client registration and a report, from an Envoy Gateway `SecurityPolicy`), `session ring show` and `session ring revoke` (the signing rings), `session site erase` (offboard a site), `session purposes` (the key purposes to declare to a key driver over a socket) |
| `cmd/session-signin`, `internal/signintool` | `signin` (the image `session-signin`), for test sign-ins (decision 0059): `check` (the standard list against a product's site, with one real click in a headless browser), `smoke` (the signed-out checks of any site), `login` and `token` (a test identity's session or access token for another tool) |
| `examples/stack/` | A complete sign-in stack on one machine without a cloud account: Keycloak, session, DynamoDB Local, a KMS emulator, Envoy and a demo product; `just test-stack` runs it ([README](examples/stack/README.md)) |
| `internal/signin` | The sign-in handler: the sign-in page of a site of several issuers, login (PAR, PKCE, `private_key_jwt` through the key port) at the issuer chosen, callback, logout, back-channel logout, whoami, jwks; the JWT signer over the key port |
| `internal/audit` | truvity/audit's emitter over atoom's transport port: session's action table, the pseudonyms, the transport client and a local driver of JSON lines, and the catalogue made from the table |
| `charts/session` | the Helm chart of the service, published with a release as `oci://ghcr.io/truvity/charts/session` (decision 0067) |
| `deploy/audit/audit-catalogue.json` | session's committed audit catalogue for the release 0.0.0; `just check-catalogue` holds it to the table (decision 0036) |
| `internal/kctest` | The test Keycloak: realms through the admin API, a browser at the login form |
| `internal/envoy` | The Envoy adapters: gRPC (`envoy.service.auth.v3.Authorization`, preferred) and HTTP external authorisation |
| `internal/nginx` | The nginx adapter: the check for `auth_request`, answering every refusal as a 401 with markers |
| `internal/exchange` | The exchange client: the RFC 8693 token exchange and the refresh at the issuer's token endpoint, for the route mode `exchange` |
| `examples/` | A site file and a policy document (a plain Cedar bundle); `envoy/envoy.yaml` and `nginx/nginx.conf`, the Envoy and nginx configurations the tests run; `envoy-gateway/`, the same rules in Envoy Gateway's API (not run) |
| `internal/atoomx` | atoom's drivers mounted in this process, called through their generated clients; the key driver of each key slot (`--key`: software, AWS KMS or a driver over a socket), and the store and key clients of a driver that runs apart (`--store-socket`, `--key-socket`) |
| `conformance/` | The conformance suite: the same scenarios in a headless browser through Envoy (gRPC and HTTP) and nginx, against Keycloak, and a site of two issuers (two realms), and one installation of two sites (two hosts) |
| `internal/kmstest` | A test double of AWS KMS for atoom's `key/awskms` driver (atoom's own is internal to its module); no AWS is called |
| `internal/sealer` | atoom's `seal` block in this process, as the core's `Sealer`: session's purposes and rules, the wrapping key on the key port |
| `internal/policy` | The Cedar route policy: a plain policy document, the entities and their schema ([docs/policy.md](docs/policy.md)) |
| `internal/sites` | The dispatcher of an installation of several sites (decision record 0039): the host table, the 404 of a host no site has, the 503 of a site not served, each site's cap of checks in flight |
| `internal/site` | The site file: its issuers (one or more, decision 0034), lifetimes, policy and routes |
| `internal/egcompat` | The generator behind `session from-securitypolicy`: reads Envoy Gateway's `SecurityPolicy` (`oidc`, `jwt`) and `HTTPRoute`, writes session's files and the report of what could not be carried over; its golden tests are in `testdata/` |
| `internal/storetest` | A test double of the store port (from before atoom had a Go memory store) |

## Building

Inside `devbox shell` (or `devbox run -- just <recipe>`): `just build`, `just test` (no container), `just test-dynamodb` (the core on atoom's `store/dynamodb` driver against DynamoDB Local), `just test-postgres` (the core and the conformance suite on atoom's `store/postgres` driver against PostgreSQL), `just test-keycloak` (the sign-in handler, the token exchange and the identity header against Keycloak 26.8), `just test-envoy` (the adapters through Envoy 1.39), `just test-nginx` (the adapter through nginx 1.30), `just test-conformance` (the conformance suite in Chromium's headless shell through every host), `just test-oidf` (the relying-party test plans of the OpenID Foundation conformance suite, run by its own server; not a certification; [0056](docs/decisions/0056-the-openid-foundation-relying-party-tests.md)), `just test-socket-drivers` (the store and the keys as processes of their own over UNIX sockets: a three-node rqlite cluster with atoom's rqlite store and software key drivers, the conformance suite on them, the memory, latency and leader-kill figures, and the binary on PostgreSQL through atoom's PostgreSQL store driver; [0044](docs/decisions/0044-store-and-keys-over-a-socket.md)); all in containers pinned by digest and removed at the end, `just lint`, `just vuln`, and `just check` for all of them.

atoom is pinned to its release 0.38.0 in `go.mod`, one version for every atoom module; an upgrade is a deliberate bump (decision 0006). `spike/` keeps the pins it ran with.

## Documents

- [Design](docs/design.md): purpose, shapes, behaviour contract, flows, the use of atoom, site file, repository contents, threat model, status and open questions.
- [Decision records](docs/decisions/README.md): one record for each subject (0017 is reserved; 0046 to 0048 have no record), with the table that maps the old numbers.
- [Installing](docs/install.md): for operators, what an installation needs, Envoy, Envoy Gateway, nginx and other proxies, the first mint, and switching the policy of a live route.
- [One machine, no cluster](docs/one-machine.md): systemd units, PostgreSQL on the same machine, nginx or Envoy in front, and which root keys work there.
- [For an app behind session](docs/apps.md): `whoami`, the sign-out contract with front-end code, and verifying the identity header.
- [Let an AI agent call your site](docs/agents.md): MCP clients and robots, and what the proxy, the issuer and the app need.
- [Replacing oauth2-proxy](docs/replacing-oauth2-proxy.md): feature by feature, what differs, and the order of the move.
- [Sites in an installation](docs/sites.md): for operators, the plain site file, adding a site, the migration of an installation of one site, offboarding a site with `session site erase`, and promoting a site to an installation of its own.
- [Migrating from Envoy Gateway's OIDC filter](docs/migrating-from-envoy-gateway-oidc.md): `session from-securitypolicy`, the order of the move, what stays different, and the outcome of each field of `oidc` and `jwt`.
- [Signing keys](docs/key-rotation.md): for operators, the root key and its encryption context, `session mint`, the move off the slots, a compromise and `session ring`.
- [Changelog](CHANGELOG.md).
- [Contributing](CONTRIBUTING.md): the working rules, and the files that are a contract with the deployments, whose change needs the deployment's review ([AGENTS.md](AGENTS.md) is the short form).
- [Fit spike](docs/spike-2026-11-22.md): the check core on atoom drivers in-process, authorizer events through the Lambda Web Adapter, and the script for the real-AWS checks.
- [Archive](docs/archive/): the findings of the first spike and its run notes. Superseded records are in [docs/decisions/archive](docs/decisions/archive/).
- [spike/](spike/): the throwaway prototype of the first spike and the code of the fit spike.

## Licence

MIT. See [LICENSE](LICENSE).
