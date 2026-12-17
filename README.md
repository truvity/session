# session

The single login component of an installation: it signs people in at their browsers, and it accepts the access tokens of callers that have no browser, for every site of the installation, behind Envoy Gateway, nginx or AWS API Gateway.

What it does, and what has been agreed about it (the owner's decisions of 2026-12-08, written in [record 0041](docs/decisions/0041-session-as-the-single-login-component.md)):

- **One login component.** `session` is an OIDC client, of one issuer or several per site, that keeps a website's browser session on the server: the cookie holds only a session id, and the tokens never reach the browser. It answers "may this request pass?" for the proxy in front of the site (external authorisation: Envoy `ext_authz`, nginx `auth_request`, an API Gateway Lambda authorizer). The same check accepts `Authorization: Bearer` on a route that asks for it, from robots, command-line tools and MCP clients, on Envoy and nginx ([0040](docs/decisions/0040-bearer-callers-beside-browsers.md)). It is not an issuer: sluis, Keycloak or any OpenID provider stays the issuer, and `session` holds no caller's session. An issuer may be verify-only (`login: false`): it only vouches for bearer tokens, and no one signs in at it.
- **Built on atoom, and atoom is asked for what is missing.** Stores, keys, sealing and configuration come from [atoom](https://github.com/truvity/atoom)'s ports, drivers and blocks (v0.15.0, [0042](docs/decisions/0042-atoom-0.15.0.md)). What atoom lacks is asked of it in the issues [#96](https://github.com/truvity/atoom/issues/96), [#144](https://github.com/truvity/atoom/issues/144) and [#162](https://github.com/truvity/atoom/issues/162) to [#167](https://github.com/truvity/atoom/issues/167) (the ledger of the asks is in [design, section 16](docs/design.md#16-status-and-next-steps)). Who may reach a route is decided by Cedar, as a library. Its security-audit events go to [audit](https://github.com/truvity/audit). It never emits usage records.
- **Several sites per installation**, each behind its own host with its own issuers, keys, store prefix and policy ([0039](docs/decisions/0039-several-sites-as-tenants-of-one-installation.md), the operators' page [docs/sites.md](docs/sites.md)).
- **Every installation shape atoom plans.** The store and the keys may run in the process or as processes of their own over a UNIX socket (`--store-socket`, `--key-socket`, [0044](docs/decisions/0044-store-and-keys-over-a-socket.md)); the tier-0 core nodes are a test shape on that.
- **A level-1 drop-in for Envoy Gateway's OIDC filter:** the same configuration and the same behaviour that a person sees, with the tokens never in cookies. `session from-securitypolicy` turns an `oidc` and `jwt` policy into a site file, an external-authorisation policy and the routes ([0043](docs/decisions/0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md), [migrating](docs/migrating-from-envoy-gateway-oidc.md)). Carrying the filter's token cookies over (level 2) is refused.
- **Nothing designed earlier is dropped.** The ledger of 0041 says what each earlier record becomes.

### Installation shapes

A shape is the consumer's wiring of atom's drivers, not an atoom feature. Where each stands on 2026-12-08, on `master`:

| Shape | State |
| --- | --- |
| Cluster, drivers linked in the process | Built: DynamoDB (`--dynamodb-table`), KMS or software keys, a file or AppConfig source, NATS or SQS audit. Postgres, SSM and a driver registry are not there ([atoom #96](https://github.com/truvity/atoom/issues/96)) |
| Cluster or host, drivers as processes of their own over a UNIX socket | Built for the store and the keys, and proved off the nodes in CI (`just test-socket-drivers`); the audit spool is a socket as before |
| Lambda, drivers in the process | Code and unit tests; not run in a real account; one site; no bearer routes (the authorizer refuses them) |
| Tier-0 core node (test shape): small arm64 board, key on a YubiKey, rqlite store, systemd | The switches are built; not run on a node. The off-node proof stands a software key driver in for the card. Production on the nodes is a separate decision |
| Local run | Software keys, a file source, audit on stdout; the store needs DynamoDB Local, or a store driver over a socket, until atoom has a Go memory store ([atoom #163](https://github.com/truvity/atoom/issues/163)) |

### What is built and what is planned (2026-12-08)

| State | What |
| --- | --- |
| Built, on `master` | Browser sessions, the exchange client and the identity header, Envoy (gRPC and HTTP), nginx and Lambda authorizer adapters, several issuers per site, daily signing pairs wrapped under one root key on AWS KMS, made by `session mint` and opened in memory by `session serve` (0052, in the unreleased changes; the earlier release has signing keys on AWS KMS with a rotation ring), the audit emitter, the conformance suite; bearer callers beside browsers (0040) and verify-only issuers; several sites per installation and `session site erase` (0039); no configuration is signed (0051); the store and the keys over a socket and `session purposes` (0044); the level-1 generator and its five small settings (0043); atoom 0.15.0 (0042). The latest release is v0.2.0 (2026-11-30): the [changelog](CHANGELOG.md) lists what is "Unreleased" |
| Planned | The generator writing verify-only entries for a `jwt` provider that is no login issuer; the deployment's row kind for an installation of several sites; the demo's entry pages; a browser login for an ephemeral test host (a host-pattern site, development only); the run on a core node; a real-account Lambda run; the asks of atoom ([design, section 16](docs/design.md#16-status-and-next-steps)) |

`core/` is the session core, the block of [0009](docs/decisions/0009-session-core-block.md); it stays in `session` unless a second consumer of browser sessions appears. `spike/` holds throwaway prototype code from the first spike and the fit spike.

## Layout

| Path | Content |
| --- | --- |
| `core/` | The session core: records, cookie, idle and absolute expiry, logout pointers and tombstones, the exchange cache and lock, the identity header, the check |
| `cmd/session` | The service: `session serve` (`--site` and `--installation` for several sites; `--dynamodb-table` or `--store-socket`, and `--key-socket`, for the drivers), `session mint` (one pass that makes the signing generations that are missing; a scheduler runs it hourly; `--root-installation` and `--root-key` name the root, as for `serve`), `session authorizer` (the API Gateway Lambda authorizer), `session check --site FILE` (repeatable), `session catalogue` (the payload of session's audit catalogue), `session from-securitypolicy` (the level-1 drop-in for Envoy Gateway's OIDC filter: a site file, the `extAuth` policy and routes, the client registration and a report, from an Envoy Gateway `SecurityPolicy`), `session ring show` and `session ring revoke` (the signing rings), `session site erase` (offboard a site), `session purposes` (the key purposes to declare to a key driver over a socket) |
| `internal/signin` | The sign-in handler: the sign-in page of a site of several issuers, login (PAR, PKCE, `private_key_jwt` through the key port) at the issuer chosen, callback, logout, back-channel logout, whoami, jwks; the JWT signer over the key port |
| `internal/audit` | truvity/audit's emitter over atoom's transport port: session's action table, the pseudonyms, the transport client and a local driver of JSON lines, and the catalogue made from the table |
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
| `internal/storetest` | A test double of the store port (atoom's memory store driver is Rust only) |

## Building

Inside `devbox shell` (or `devbox run -- just <recipe>`): `just build`, `just test` (no container), `just test-dynamodb` (the core on atoom's `store/dynamodb` driver against DynamoDB Local), `just test-keycloak` (the sign-in handler, the token exchange and the identity header against Keycloak 26.8), `just test-envoy` (the adapters through Envoy 1.39), `just test-nginx` (the adapter through nginx 1.30), `just test-conformance` (the conformance suite in Chromium's headless shell through every host), `just test-socket-drivers` (the store and the keys as processes of their own over UNIX sockets: a three-node rqlite cluster with atoom's rqlite store and software key drivers, the conformance suite on them, and the memory, latency and leader-kill figures; [0044](docs/decisions/0044-store-and-keys-over-a-socket.md)); all in containers pinned by digest and removed at the end, `just lint`, `just vuln`, and `just check` for all of them.

atoom is pinned to its release 0.15.0 in `go.mod`, one version for every atoom module; an upgrade is a deliberate bump (decision 0006). `spike/` keeps the pins it ran with.

## Documents

- [Design](docs/design.md): purpose, shapes, behaviour contract, flows, the use of atoom, site file, repository contents, threat model, status and open questions.
- [Decision records](docs/decisions/README.md): 43 records, one for each subject (0017 is reserved), with the table that maps the old numbers.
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
