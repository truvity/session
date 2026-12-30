# Sign-in for the websites behind your gateway

`session` signs people in to your websites. It runs beside the gateway in front of them (Envoy, nginx or AWS API Gateway), and the gateway asks it about each request: may this pass?

It is for teams that run websites behind such a gateway, already have an OpenID Connect issuer such as Keycloak, and do not want to build a sign-in into every app. `session` is a client of that issuer. It has no passwords and no second factor of its own.

- **The access and refresh tokens stay on the server.** The session cookie holds only a session id ([0004](decisions/0004-browser-session-contract.md)).
- **The app can get a signed header.** It says who is asking, and the app verifies it ([apps](apps.md)).
- **A logout at the issuer ends the session here too**, when the issuer sends back-channel logouts ([0031](decisions/0031-logout-across-hosts.md)).
- **One installation serves several sites**, each with its own host, keys and policy ([sites](sites.md)).
- **Robots and AI agents can call too**, with an access token of your issuer, behind Envoy and nginx ([agents](agents.md)).

## How it fits together

```mermaid
flowchart TB
    B[Browser] -->|request with a cookie| G[Gateway]
    G -->|may this pass?| S[session]
    G -->|request, if yes| A[Your app]
    S -->|sign-in, tokens| I[Issuer]
    S -->|sessions| D[(Store)]
    S -->|keys| K[(Key store)]
```

The app's traffic does not go through `session`. The gateway sends `session` the headers of a request, never the body. When the store does not answer, a request that needs a session is refused ([design](design.md#4-deployment-external-authorisation)).

## Ways to install it

[Choose an installation](choose-installation.md) compares them: the store, the root key, and what each needs.

| Way | Where it stands |
| --- | --- |
| [Kubernetes, with the Helm chart](install.md#kubernetes-with-the-chart) | Published with each release. CI installs it in a small cluster, with PostgreSQL and with DynamoDB Local. AWS roles and keys are checked as documents only. |
| [One Linux machine, with systemd](one-machine.md) | The files are in each release. The tests run its commands in containers, not under systemd. For real use the root key is in AWS KMS: the form without a cloud, at a self-hosted key service, is not production ready. |
| [AWS Lambda, behind API Gateway](lambda.md) | Tested in AWS's emulator only, **not run on real AWS Lambda**. One site, and no robots or agents. |

The same browser tests run through Envoy and through nginx. The [example for Envoy Gateway](install.md#envoy-gateway) is not part of them, and neither is API Gateway.

`session` is below version 1.0, so a new minor version can break an installation. The [changelog](../CHANGELOG.md) says what to change.

## Where to go next

<div class="grid cards" markdown>

- **Try it**

    With Docker, one command starts Keycloak, Envoy, `session` and a demo page, signs a test person in, and removes it all: the [sign-in stack](../examples/stack/README.md). To work against your own issuer, start a [local run](install.md#a-developers-local-run).

- **Install it**

    Read [what an installation needs](install.md#what-an-installation-needs) and [the first start](install.md#the-first-start-mint-first). If you have a sign-in already, move [from Envoy Gateway's OIDC filter](migrating-from-envoy-gateway-oidc.md) or [from oauth2-proxy](replacing-oauth2-proxy.md).

- **Check how it is secured**

    Start with the [threat model](design.md#13-threat-model-summary), then [the keys](key-rotation.md) and [how it is tested](design.md#14-testing). The [decision records](decisions/README.md) give the reason for each choice.

</div>

## Built with

- <!-- atoom-link -->atoom<!-- /atoom-link -->: the stores, the keys, the sealing and the configuration.
- [Cedar](https://www.cedarpolicy.com/), as the Go library [cedar-go](https://github.com/cedar-policy/cedar-go): who may reach a route.
- [go-oidc](https://github.com/coreos/go-oidc), [oauth2](https://pkg.go.dev/golang.org/x/oauth2) and [go-jose](https://github.com/go-jose/go-jose): OpenID Connect and signed tokens.
- [audit](https://github.com/truvity/audit): the security events.

`session` is written in Go, under the MIT licence. The source is [truvity/session](https://github.com/truvity/session).
