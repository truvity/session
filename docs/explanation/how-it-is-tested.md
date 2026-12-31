# How session is tested

This page says what the tests of session run, and what they do not prove. It covers the protocol (what session does in front of a real proxy, a real browser and a real issuer) and the ways to install it. The state of each shape is in [Choose an installation](../choose-installation.md#the-shapes).

**No test here runs against AWS.** The tests use DynamoDB Local and emulators of KMS. They check no signature, role or key policy. Try your roles and key policies in a test installation first.

## What runs

**Stops a merge** means that the run is part of the `check` job of CI. A run marked "no" has a job of its own that `check` does not wait for.

### The protocol

| What | Command | What it covers | Stops a merge |
| --- | --- | --- | --- |
| Browser tests through Envoy and nginx | `just test-conformance` | [The conformance suite](#the-conformance-suite), in a headless browser | Yes |
| Envoy and nginx adapters | `just test-envoy`, `just test-nginx` | A real Envoy with [examples/envoy/envoy.yaml](../../examples/envoy/envoy.yaml), both modes, and a real nginx with [examples/nginx/nginx.conf](../../examples/nginx/nginx.conf) | Yes |
| Keycloak 26.8 | `just test-keycloak` | The sign-in handler, the token exchange and the identity header | Yes |
| sluis version 1 | `just test-sluis-v1` | What session asks of sluis. **No person signs in** ([below](#sluis-version-1)) | Yes |
| OpenID Foundation relying-party test plans | `just test-oidf` | [Below](#the-openid-foundation-tests). Not a certification | Yes |

### Stores and keys

| What | Command | What it covers | Stops a merge |
| --- | --- | --- | --- |
| DynamoDB Local | `just test-dynamodb` | The core on the DynamoDB store driver | Yes |
| PostgreSQL | `just test-postgres` | The core and the conformance suite on the PostgreSQL store driver | Yes |
| NATS | `just test-nats` | The audit records on `--audit-nats` | Yes |
| rqlite and key drivers over a socket | `just test-socket-drivers` | [The store and the keys as processes of their own](#drivers-over-a-socket) | Yes |
| The root at a key service | `just test-key-service` | `mint` and `serve` with atoom's key service driver, against a stand-in of the service | Yes |
| The root in OpenBao | `just test-openbao-root` | [The built binary over a real OpenBao](../choose-installation.md#the-root-in-openbao). Run for a pull request that changes what it tests, and once a week | No |

### The ways to install

| What | Command | What it covers | Stops a merge |
| --- | --- | --- | --- |
| The charts, rendered | `go test ./charts/` | Goldens, the schema, the rights of the AWS roles, the alerts, and the settings file in [the install page](../install.md#kubernetes-with-the-chart) | Yes |
| The charts in a small cluster | `just test-chart-postgres`, `just test-chart-dynamodb` | `session-infra` and `session` in a cluster of one node, with a software key driver as the root | Yes |
| The three chart examples | `just test-shapes` | Installs them, signs a person in at Keycloak, upgrades from the last release, empties the store and uninstalls. Run for a pull request that changes what it tests, and once a week | No |
| The sign-in stack | `just test-stack` | Everything in containers, with a browser | Yes |
| One machine, in containers | `just test-one-machine` | The files of `deploy/one-machine`, in containers | Yes |
| One machine, under systemd | `just test-one-machine-systemd` | The units on a CI runner's systemd, with a sign-in. Only on a machine that is thrown away ([what it checks](../one-machine.md#what-is-checked)) | No |
| Lambda | `just test-lambda` | The packages in AWS's runtime interface emulator. Not on AWS Lambda | Yes |

`just test-shapes` replaces some settings of the examples with those of the emulators: [the script](../../hack/shapes-in-kind.sh) says which, and what it does not prove.

[charts/testdata](../../charts/testdata) holds the inputs of the render tests, also for drivers over sockets. Their driver images and arguments are placeholders that do not run.

## The conformance suite

The suite is in `conformance/` ([0020](../decisions/0020-conformance-suite.md)). It drives a real headless browser (Chromium's headless shell, through chromedp) through the real flows, against a test Keycloak. It runs with each host in turn: Envoy over gRPC, Envoy over HTTP and nginx, each with its example configuration as it is.

**The steps are the same on every host:**

- a public route, and the JSON 401 without a session;
- the sign-in redirect, Keycloak's form and the callback, with the S1 cookie read from the browser;
- a protected route with header stripping (S8);
- the sign-in prefix without a check;
- CSRF with and without the header (S5);
- the exchange and identity-header routes, verified against the realm and `/_session/jwks`;
- a refused exchange;
- a rotation of both signing keys between two sign-ins, with the client declared at Keycloak by the site's JWKS URL, and the header signed before the rotation still verifying after it ([0038](../decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md));
- a store outage (503);
- the dot-segment, encoded-dot, encoded-slash and merged-slash paths;
- the logout and Keycloak's end-session (S6);
- back-channel logout;
- a refresh refused after a logout the issuer did not send.

The rules S1 to S8 are in the [behaviour contract](../design.md#5-behaviour-contract).

**Further stands:**

| Stand | What it runs |
| --- | --- |
| Two issuers (two realms of the test Keycloak), through Envoy over gRPC | The sign-in page, `?issuer=`, a sign-in through each, a mix-up refused, a policy by issuer, the exchange at the session's issuer, and logout and back-channel logout through the right issuer ([0034](../decisions/0034-several-issuers-per-site.md)) |
| One installation of two sites, through all three hosts (`TestSites`) | [Several sites](../sites.md#how-one-installation-serves-several-sites) ([0039](../decisions/0039-several-sites-as-tenants-of-one-installation.md)) |
| A bearer caller through Envoy and nginx, and a verify-only issuer (`TestBearer`, `TestBearerVerifyOnlyIssuer`) | [0040](../decisions/0040-bearer-callers-beside-browsers.md) |

Where the hosts differ by design (a 503 without its body in Envoy's HTTP mode, nginx's 400 on a bad path and its single `Set-Cookie`), the suite asserts each host's answer. The browser is on TLS, because the cookie is `Secure` and the CSRF rule wants an `https` origin. The bad paths are sent outside the browser, which would normalise them.

The suite also covers two findings of an earlier reference stand ([0013](../decisions/0013-reference-stand.md)): a redirect only on a navigation, and `id_token_hint` at logout.

### Drivers over a socket

`just test-socket-drivers` runs the suite again, with the store and the keys as processes of their own ([0044](../decisions/0044-store-and-keys-over-a-socket.md)). This is the [small board shape](../design.md#installation-shapes): an rqlite cluster of three voters, atoom's rqlite store driver and software key driver over sockets. It measures the resident memory and the latency of a check, and kills the rqlite leader under load. It also runs the binary on PostgreSQL through atoom's PostgreSQL store driver, and stops and starts the database.

## sluis version 1

`just test-sluis-v1` (`internal/signin/sluisv1_test.go`) starts a real sluis version 1. **It signs nobody in.** It checks that:

- session refuses to start when the site file requires PAR, because sluis version 1 has none;
- sluis takes session's sign-in request, and sends the browser on to its own sign-in page;
- sluis takes session's signed client assertion once, and refuses the same one again (at its revocation endpoint);
- sluis refuses an assertion signed by a key that it does not hold;
- session's sign-out goes to sluis's end-session address. The test does not open that address.

**What it does not prove:** that a person can sign in and out, or that sluis's back-channel logout reaches session. Whole sign-ins of a person at sluis version 1 were done by hand on 27 and 28 December 2026. CI does not repeat them.

## The OpenID Foundation tests

`just test-oidf` (`conformance/oidf`, [0056](../decisions/0056-the-openid-foundation-relying-party-tests.md)) takes the relying-party test plans of the OpenID Foundation conformance suite. Its server plays the issuer with good and hostile answers: the ID token's checks, the refresh, both logouts and, over PAR, the authorization response's `iss` and `state`. It is not a certification, and the record says which modules do not run.

## What is not in the conformance suite

| Not in the suite | Where it is tested instead |
| --- | --- |
| The API Gateway authorizer | `just test-lambda` runs it in AWS's emulator |
| sluis | `just test-sluis-v1`, [with no person signing in](#sluis-version-1) |
| Back-channel logout across two replicas | |
| Session expiry in the browser | |
| Policy decisions | session's own tests check them through atoom's loader. atoom's decision test set holds `cedar-go` to `cedar-policy` |

## What is not tested

- AWS: real KMS, DynamoDB, IAM and EKS Pod Identity.
- The Envoy Gateway example.
- The SQS audit transport. NATS is tested.
- A switch of the check on a live route with the app up.
- A key service in production: see [the example](../../examples/kubernetes/README.md#a-key-service).
