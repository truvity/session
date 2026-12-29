# A sign-in stack on one machine

Keycloak, session, DynamoDB Local, a KMS emulator ([local-kms](https://github.com/nsmithuk/local-kms), MIT), Envoy, a demo
product and, for the tests, a headless Chromium. No cloud account. Test keys and test people only
([decision 0059](../../docs/decisions/0059-signin-tool-and-test-stack.md)).

From the repository root, with Docker (Engine 25 or later, Compose v2):

```sh
just test-stack        # builds session and session-signin with ko, starts the stack, runs the checks, removes it
```

Nothing in the stack has a route to another network: the test runs inside it, so no port is published on the host.
local-kms is a test double. It checks no signature and holds no key policy; it does hold the encryption context. Never use
it in a deployment.

| Service | What | Healthy when |
| --- | --- | --- |
| `net` | the one network namespace | - |
| `cert` | a self-signed certificate for the gateway | it exits 0 |
| `kms` | local-kms with one seeded test root key | `ListKeys` answers |
| `dynamodb`, `table` | the store and its table | it answers; the table is made |
| `keycloak` | the realm `demo` of `config/realm.json` | `/health/ready` |
| `mint`, `session` | `session mint`, then `session serve` | `probe`: `/healthz` |
| `product` | `session-echo`, a stand-in | `probe`: it answers |
| `gateway` | Envoy, TLS on 8443, asks session over gRPC | `/ready` |
| `browser` | headless Chromium, for `signin check` | its DevTools port is open |

## What a product adds

1. **Its image**, listening on `127.0.0.1:8082`, in place of `product`. Its own databases and the like are more services
   with `network_mode: "service:net"`. Taken ports: 4599, 8000, 8080, 8081, 8082, 8443, 9000, 9001, 9090, 9222, 9901.
2. **Its routes and policy** in `config/session/`, and its gateway routes in `config/envoy.yaml` (drop the demo page).
3. **Its test people and groups** in `config/realm.json`.
4. **A product file** like [`config/signin/signin.yaml`](config/signin/signin.yaml): the site, its issuer, the name of its
   session cookie (`__Host-<site name>`), an API path, a path that takes a POST, a restricted path, the identities, and one
   page with one button and the path of the call that the button makes (`button.request`).
5. **The header.** Its pages send `X-Requested-With: XMLHttpRequest` on every call that changes something. The browser
   check clicks the button and fails when the call is refused.

## The checks

`signin check` prints `PASS`, `FAIL` or `BLOCKED` for each check. `BLOCKED` is a check that could not run, never a pass: the
exit status is 2 unless the product file declares it under `blocked:` with a reason. A failed check is exit status 1. A run
where nothing passed is exit status 2.

- `browser-click` waits for the call to `button.request` and for every other state-changing call to the site that the click
  sent, then wants 2xx of each.
- `bearer-token` wants 200 with the token, and 401 without one and with a tampered one.
- `back-channel-logout` and `old-cookie-dead` first see the session answer 200, so that a later 401 means something.

## Where the passwords go

The product file is trusted, the site's answers are not. A password, a code or a token is sent only:

- to the origin of `issuer` (or `token.issuer`): the login form, the address it posts to, and the issuer's authorization and
  token endpoints;
- to `backchannel.url`, for its admin.

Each of these is `https`, or plain `http` on the loopback (`localhost` or a loopback address), which is what this stack
uses. Every path of the file starts with one `/`, so it stays on the site.

`signin smoke https://site.example` needs no identity and no product file: a signed-out API call is 401, a navigation goes
to the sign-in, the sign-in leads to an issuer, and a logout without the header is 403.

`signin login --out state.json` and `signin token` give a test identity's session or access token to another test tool.
Both print or write a live credential: use them with test identities only.

## Identities

A test identity proves itself with a password at the realm's login form. Another kind of identity (a test identity provider
behind the realm, passkeys) is another provider in `internal/signintool/provider.go`; `with: mimic` is reserved there and
reports `BLOCKED` today.

## Not covered

A realm generated from a deployment's own configuration, brokering to another provider, passkeys, session expiry, uploads,
several sites, the exchange mode, arm64, and what a real KMS adds: key policy, access control and throttling.
