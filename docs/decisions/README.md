# Decision records of session

Each record stands alone: status and date, context, decision, consequences and roads not taken. The [design](../design.md) puts them together and shows how the parts work.

## The records

| Record | Subject |
| --- | --- |
| [0001](0001-purpose-scope-and-name.md) | Purpose, scope and name |
| [0002](0002-own-go-service-and-external-authorisation.md) | Our own Go service, deployed as external authorisation |
| [0003](0003-repository-contents.md) | Repository contents |
| [0004](0004-browser-session-contract.md) | The browser session contract (S1 to S8, defaults) |
| [0005](0005-tokens-per-api-and-issuers.md) | Per-API tokens by token exchange, and the issuers |
| [0006](0006-built-on-atoom.md) | Built on atoom: ports, drivers, stores and sealing |
| [0007](0007-policy.md) | Policy: Cedar as a library, with a shared bundle |
| [0008](0008-audit.md) | Audit: the security class only, never usage |
| [0009](0009-session-core-block.md) | The session core is a block, built inside session first |
| [0010](0010-logout-pointer-items.md) | Logout without a secondary index: pointer items and one tombstone read (pointer items superseded by 0031) |
| [0011](0011-host-adapter-rules.md) | Host adapter rules: Envoy, nginx, API Gateway, the store timeout |
| [0012](0012-lambda.md) | Lambda: every function behind the Web Adapter |
| [0013](0013-reference-stand.md) | Reuse of the group SSO reference stand |
| [0014](0014-authorizer-native-go-handler.md) | The authorizer is a native Go handler |
| [0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md) | Envoy HTTP mode and the CSRF header; the choices of step 2 (partly supersedes 0011) |
| [0016](0016-exchange-client-and-identity-header.md) | The exchange client and the identity header: the choices of step 3.1 |
| [0018](0018-nginx-adapter.md) | The nginx adapter: the choices of step 3.2 (partly supersedes 0011) |
| [0019](0019-signing-keys-on-aws-kms.md) | Signing keys on AWS KMS: the choices of step 3.3 |
| [0020](0020-conformance-suite.md) | The conformance suite: the choices of step 3.4 |
| [0021](0021-atoom-policy-loader-and-seal-block.md) | atoom's policy loader and seal block: the choices of the move to atoom 0.5.0 |
| [0022](0022-atoom-token-block.md) | atoom's token block: the choices of the move to atoom 0.6.0 |
| [0023](0023-audit-emitter.md) | The emitter of truvity/audit: the choices of the switch from the stand-in |
| [0024](0024-audit-transport-is-an-explicit-switch.md) | The audit transport is an explicit switch, not a value of `--environment` (partly supersedes 0023) |
| [0025](0025-first-version-for-the-first-sites.md) | The first version for the first sites: step 4, and what step 5 waits for |
| [0026](0026-exchange-targets-what-the-issuer-allows.md) | The route mode `exchange` targets what the site's issuer allows: with sluis v2, resource clients only |
| [0027](0027-atoom-0.7.0-and-the-audit-scope-flag.md) | atoom 0.7.0 and `--audit-scope`: the key drivers are told no installation (partly supersedes 0024) |
| [0028](0028-the-image.md) | The image of session, and what else a deployed first site needs from this repository (how it is built superseded by 0067) |
| [0029](0029-the-remote-runner.md) | The remote runner: the conformance scenarios against a deployed site, and the echo test backend |
| [0030](0030-lambda-handlers-step-5-choices.md) | The Lambda handlers: the choices of step 5 before atoom's B9 |
| [0031](0031-logout-across-hosts.md) | Logout across hosts: end-session, back-channel logout, the lookup, cookies and audit (partly supersedes 0010) |
| [0032](0032-atoom-0.8.0-transports-and-the-appconfig-source.md) | atoom 0.8.0: the audit transports NATS and SQS, and the AppConfig source |
| [0033](0033-sluis-v1-as-an-issuer.md) | sluis v1 as an issuer: the gaps, and what session and sluis v1 each change (partly supersedes 0005 and 0025) |
| [0034](0034-several-issuers-per-site.md) | Several issuers per site: the sign-in page, a flow per issuer, and the session's own issuer for everything after |
| [0035](0035-the-idp-claim.md) | The issuer's id in the identity header and in whoami: the claim `idp` |
| [0036](0036-atoom-0.9.0-and-the-audit-catalogue.md) | atoom 0.9.0, audit 0.21.0, and session's AuditCatalogue: the form, the names and where it lives |
| [0037](0037-atoom-0.12.0.md) | atoom 0.12.0, and sluis 1.88.3 for the sluis v1 test |
| [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) | Signing-key rotation on the token block's ring: the purposes, the figures, the switches and the issuer with an inline key |
| [0039](0039-several-sites-as-tenants-of-one-installation.md) | Several sites as tenants of one installation: placement, how a request finds its site, and what each site keeps to itself |
| [0040](0040-bearer-callers-beside-browsers.md) | Bearer callers beside browsers: a route that takes an issuer's access token from a caller without a browser, its answers, audit and threat model |
| [0041](0041-session-as-the-single-login-component.md) | session as the single login component: browsers and bearer callers, on atoom, on every shape, with several sites; level-1 drop-in for Envoy Gateway's OIDC filter; the asks of atoom and the order of work |
| [0042](0042-atoom-0.15.0.md) | atoom 0.15.0: a pin move, and the in-memory transport from atoom's `socket.InProcess` |
| [0043](0043-level-1-drop-in-for-envoy-gateways-oidc-filter.md) | The level-1 drop-in for Envoy Gateway's OIDC filter: the generator `session from-securitypolicy`, and the keys of the small settings (proposed) |
| [0044](0044-store-and-keys-over-a-socket.md) | The store and the keys over a socket: `--store-socket`, `--key-socket`, `session purposes`, and the off-node proof of the core-node shape (proposed) |
| [0045](0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) | Keys on a card: working keys made in software and sealed to every node's card; the cases of a node added, removed, or a card lost (proposed) |
| [0049](0049-csrf-by-origin-alone-on-a-route-whose-upstream-has-its-own-forms.md) | CSRF by origin alone on a route whose upstream has its own forms: the route setting `csrf: same-origin` |
| [0050](0050-an-interim-with-no-spare-signing-slot.md) | An interim: a signing purpose with no spare slot (`--key SLOT=none`), until the root key scheme; suspends 0038's two-slot rule for login sites (proposed; superseded by 0052, whose code retires `--key SLOT=none`) |
| [0051](0051-no-configuration-is-signed.md) | No configuration is signed: a plain policy document (`policy.document`), a plain site file, a plain audit catalogue; supersedes the signed parts of 0007, 0021, 0036 and 0039 (T3 B) |
| [0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md) | session moves to wrapped signing rings under one root key per installation: `session mint` and `session serve` as two workloads, the seal rules, hardening, and the retirement of the slots; supersedes 0050 and the slots of 0038; built in the unreleased changes (proposed); its hardening is amended by 0066 |
| [0053](0053-a-back-channel-logout-is-safe-to-retry.md) | A back-channel logout is safe to retry: the sessions end first and the `jti` is claimed after; a logout by subject reaches only the sessions created up to its `iat` plus one minute; a tombstone never moves back (proposed) |
| [0054](0054-a-sign-out-page.md) | A sign-out page, `GET /_session/signout`: one button that makes the logout of S6, for an app with no sign-out of its own (proposed) |
| [0055](0055-the-id-token-of-a-refresh.md) | The ID token of a refresh is checked before it is stored; one that names another person ends the session; the groups of a stored one replace the session's (0082) (proposed) |
| [0056](0056-the-openid-foundation-relying-party-tests.md) | session is tested with the OpenID Foundation's relying-party test plans, with one recorded difference (proposed) |
| [0057](0057-an-unsigned-email-header.md) | A site may send the person's email in a plain, unsigned header: `email_header`, off by default (proposed) |
| [0058](0058-agents-and-software-as-callers.md) | Agents as callers: metadata for a resource with a path, the calling client in the identity header and an optional list of clients; a bearer on an `exchange` route by delegated exchange (proposed) |
| [0059](0059-signin-tool-and-test-stack.md) | `signin`, a tool that signs test identities in and checks a site, and a stack on one machine with a KMS emulator for tests only (proposed) |
| [0060](0060-a-policy-reads-only-the-fields-a-decision-is-given.md) | A policy reads only the fields a decision is given; another field or a tag refuses the document (proposed) |
| [0061](0061-a-site-may-refresh-the-sign-in-on-every-route.md) | A site may refresh the sign-in on every route, `session.refresh_every_route`, off by default; one refresh lock for each session (proposed) |
| [0062](0062-a-site-may-give-the-session-cookie-an-end-date.md) | A site may give the session cookie an end date, `session.persistent_cookie`, off by default; the login-required answers are counted by cause (proposed) |
| [0063](0063-error-answers-are-problem-json.md) | Error answers are `application/problem+json` with the members of before; a 503 carries `Retry-After` (proposed) |
| [0064](0064-postgresql-and-a-memory-store-in-the-process.md) | PostgreSQL linked into the process, and a memory store for a developer's local run only: the switches and the refusals (proposed) |
| [0065](0065-the-lab-root-on-a-developers-local-run.md) | A developer's local run may use atoom's lab root, `--root-key lab`, only with the store in memory: no KMS emulator needed; adds to 0064 (proposed) |
| [0066](0066-on-lambda-the-one-refused-hardening-step-may-be-accepted.md) | On AWS Lambda, the one hardening step that Lambda refuses is accepted only with `--allow-memory-read-by-same-user`, off by default; every extension of the function can then read the process; amends 0052 (proposed) |
| [0067](0067-goreleaser-ko-and-a-chart.md) | Images by GoReleaser and ko, and a Helm chart `charts/session`, released through the shared workflow; supersedes the build of 0028 and, of 0025, the approval of each tag; releases by the release bot (proposed) |
| [0068](0068-atoom-0.38.0-and-the-stages-of-the-move.md) | atoom 0.38.0, a security fix: the flags `--wraps`, `--entries` and `--revoked-kid`, strict by default, and the three stages in which an installation with data moves (proposed) |
| [0069](0069-a-chart-for-what-session-needs-around-it.md) | A second chart, `charts/session-infra`, makes the store (DynamoDB through ACK, or PostgreSQL through CloudNativePG), the two AWS roles and the two KMS keys; each a switch of its own, off by default; an uninstall leaves data and keys (proposed) |
| [0070](0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md) | A start of `session serve` waits up to 2 minutes for a key store that is temporarily not available, and no site starts without its keys; a refusal is final at once; `mint` and AWS Lambda do not wait; amends D4 of 0039 (proposed) |
| [0071](0071-opentelemetry.md) | OpenTelemetry in every build: logs and metrics on, traces off, nothing sent without an address; the new metrics (proposed) |
| [0072](0072-session-finishes-the-issuers-logout-itself.md) | A verified back-channel logout is finished by session, for up to 2 minutes, also when the store is slow or the issuer no longer waits; the issuer has its answer within 4 seconds (proposed) |
| [0073](0073-data-keys-under-the-root-and-a-key-service.md) | An installation may keep its data keys under the root key, `--data-keys under-root`, and the root may be at a key service over the network; the key service's example and test are built, the shape not production ready (proposed) |
| [0074](0074-session-finishes-the-persons-logout-too.md) | The person's own logout, once its session was read, is finished by session as the issuer's is: deleted, recorded once and the refresh token revoked, also when the delete's answer is lost or the browser goes away (proposed) |
| [0075](0075-the-authorizer-on-lambda-before-a-first-run.md) | On Lambda what is kept for a time is timed by the wall clock; the authorizer finishes the audit records of a ring's change inside the request and opens the signing pair at its start; the functions' memory, timeout and rights (proposed) |
| [0076](0076-the-minter-waits-for-its-socket-and-key-store-is-a-word.md) | `mint` waits up to 30 seconds for the socket of its key driver, and still makes one attempt for each ring; a data key that cannot be made or opened is `key_store` in logs and counters, not `store` (proposed) |
| [0077](0077-an-operator-rotates-the-data-keys.md) | `session data-keys rotate` makes new data keys for what the sites seal, with the role of `serve`; a 503 because a data key is gone from the store is `rotate`, with a log line and an alert that say what to do (proposed) |
| [0078](0078-the-authorizer-reads-a-due-policy-before-it-decides.md) | The authorizer reads a policy document that is due before it decides, at most 1.5 s, and keeps the set in force when it cannot (proposed) |
| [0079](0079-a-start-opens-the-data-keys-of-a-sign-in.md) | A start of `serve` opens the data keys that a sign-in uses, side by side, best effort and at most 5 s, so that a sign-in right after a restart needs no key store (proposed) |
| [0080](0080-an-installation-moves-to-the-chart-side-by-side.md) | An installation with manifests of its own moves to the chart side by side, under other names; the chart makes selector labels and object names no more settable (proposed) |
| [0081](0081-the-emitter-name-is-the-records-actor.md) | The emitter name a transport carries is `session@<scope>`, the actor of the record (proposed; supersedes one sentence of 0032) |
| [0082](0082-the-groups-follow-the-id-token-of-a-refresh.md) | The groups of a session follow the ID token of a refresh; one without the claim means no groups (proposed; supersedes, for the groups, what 0007 and 0016 say of claims cached at sign-in) |
| [0083](0083-a-temporary-failure-of-a-refresh.md) | A refresh that fails for a while (429, 5xx, no answer) passes on the sign-in token that has not ended, and pauses the refresh of that session in all replicas (proposed; supersedes, for such a failure, the 503 of 0016 and 0061) |
| [0084](0084-a-release-attests-its-images-and-charts.md) | A release signs and attests its images and charts by digest, with one shared signing workflow (proposed) |

## How the records are kept

- On 2026-11-21 the records were rewritten once, cleanly, to state the current design and to fold in every amendment. History before that is in git.
- **From this rewrite on, the records are append-only.** A change to a decision is a new record that supersedes the old one. The old record moves to [archive/](archive/) and keeps its number, with a "superseded by" note. Typos and links may be fixed in place.
- A record that is accepted but not yet built says what is built and what is planned. "Open:" marks a question nobody has decided.

## Renumbering in the clean rewrite

The records have new numbers. The old numbers appear in the archive, in the [archived spike findings](../archive/spike-2026-11-18.md), and in git history. The archived records `0009`, `0010` and `0014` keep their old numbers and are not the records with the same numbers above.

| Old record | Subject | Now |
| --- | --- | --- |
| 0001 | Purpose and scope | 0001 |
| 0008 | Name | 0001 |
| 0002 | Our own Go service | 0002 |
| 0003 | Deployment is external authorisation | 0002 |
| 0004 | Repository contents | 0003 |
| 0005 | Browser session behaviour contract | 0004 |
| 0011 | Defaults accepted | 0004 |
| 0012 | Answers to the first open questions | 0004 (Q5), 0005 (Q4, Q7, Q9), 0006 (Q2, Q3), 0011 (Q1, Q6, Q8) |
| 0006 | Per-API tokens by token exchange | 0005 |
| 0007 | Issuers, and the sluis v1 check | 0005 |
| 0017 | session is built on atoom | 0006 (ports, stores, sealing), 0007 (policy), 0008 (audit), 0009 (block), 0012 (Lambda), 0013 (reference stand) |
| 0013 | Logout without a secondary index | 0010 |
| 0015 | API Gateway handlers and caching | 0011, 0012 |
| 0016 | Host adapter rules | 0011 |
| 0009 | Ports shaped like the sluis v2 building blocks | [archived](archive/0009-ports.md), superseded by 0006 |
| 0010 | Sessions in DynamoDB on every shape | [archived](archive/0010-dynamodb-sessions-everywhere.md), superseded by 0006 |
| 0014 | Installs without AWS | [archived](archive/0014-installs-without-aws.md), superseded by 0006 |

## Archive

- [0009 Ports shaped like the sluis v2 building blocks](archive/0009-ports.md)
- [0010 Sessions in DynamoDB on every shape](archive/0010-dynamodb-sessions-everywhere.md)
- [0014 Installs without AWS](archive/0014-installs-without-aws.md)
- [Findings of the first spike](../archive/spike-2026-11-18.md) and its [run notes](../archive/spike-2026-11-18-run.md)
