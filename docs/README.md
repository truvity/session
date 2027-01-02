# Sign-in for the websites behind your gateway

`session` signs people in to the websites behind your gateway, at the OpenID Connect issuer you already have, and keeps their tokens on the server. The gateway asks `session` about each request: may this pass? It can take the place of oauth2-proxy. It has a generator for moving from the OIDC filter of Envoy Gateway; no test here has run the files it makes with Envoy Gateway.

**State: released, and early.** <!-- newest-release -->The newest [release](https://github.com/truvity/session/releases)<!-- /newest-release --> is below 1.0: a new minor version can break an installation. The [changelog](../CHANGELOG.md) says what to change. The tests use emulators of AWS, and none runs against AWS itself. Truvity runs `session` on AWS, with DynamoDB and AWS KMS.

<div class="grid cards" markdown>

- **What you get**

    - No access or refresh token in the browser. The cookie holds only a session id.
    - A sign-out at the issuer ends the session here too, when the issuer sends back-channel logouts.
    - Rules for each route say who may open it, for example one group only.
    - A signed header tells your app who is asking.
    - One installation serves several sites.
    - Programs and AI agents can call too, with a token of your issuer, behind Envoy and nginx.

- **What you need**

    - Envoy or nginx in front of your sites.
    - An issuer that accepts a client with a key (`private_key_jwt`), such as Keycloak. `session` takes no client secret. Tested with Keycloak 26.8, and by hand with sluis version 1 ([how it is tested](explanation/how-it-is-tested.md#sluis-version-1)).
    - PostgreSQL or DynamoDB.
    - A key in AWS KMS, for production today. It works from outside AWS too. A self-hosted key service is in test.
    - A place for the audit records: NATS, SQS or a socket, with a writer behind it. Without it nobody can sign in.
    - In each app, `X-Requested-With: XMLHttpRequest` on each request other than `GET`, `HEAD` or `OPTIONS`. A route can lift this rule.

</div>

**Next:** [see when it does not fit](#it-does-not-fit-when), [try it](#try-it), or [choose an installation](choose-installation.md).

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

The app's traffic does not go through `session`. The gateway sends `session` the headers of a request, never the body. `session` is a client of your issuer and has no passwords of its own. When the store does not answer, a request that needs a session is refused.

## It does not fit when

- you need a reverse proxy in front of the app;
- one sign-in cookie must work on several subdomains (session has [one site per host](sites.md), and the issuer's own session gives single sign-on between them);
- your issuer takes only a client secret, or is not OpenID Connect;
- an app must read the person from plain `X-Forwarded-*` headers.

If your gateway's own filter is enough, keep it: see [when to take something else](when-to-take-something-else.md). [How it compares](../README.md#how-it-compares) with oauth2-proxy, the OIDC filter of Envoy Gateway and three others.

## What is tested

- On each pull request, browser tests run through Envoy and nginx.
- So do relying-party test plans of the OpenID Foundation. This is not a certification.
- With the store down, a check that needs a session is refused. A browser test holds that.
- `session` holds no client secret. [How it is tested](explanation/how-it-is-tested.md) says what the tests do not prove.

## Try it

1. **From your Envoy Gateway policy.** Give your `SecurityPolicy` to the generator. It writes five files, with a site file and a report among them. It makes no network call and reads no cluster. The steps are in [the move from Envoy Gateway](migrating-from-envoy-gateway-oidc.md).

    ```
    session from-securitypolicy --out-dir out securitypolicy.yaml httproute.yaml
    ```

2. **With Docker, Go, `ko` and `just`.** [The sign-in stack](../examples/stack/README.md) starts Keycloak, Envoy, `session` and a demo page. It signs a test person in, prints PASS or FAIL, and removes it all. It opens no port.

3. **In a cluster.** [The trial](../examples/kubernetes/README.md#the-trial) is for development only.

The program `session` is in each [release](https://github.com/truvity/session/releases), as an archive and as the image `ghcr.io/truvity/session`.

## Ways to install it

Kubernetes with the Helm chart, one Linux machine with systemd, or AWS Lambda. AWS Lambda, behind AWS API Gateway, is a planned test: it has run in an emulator, not on AWS itself. [Choose an installation](choose-installation.md) compares the ways and says how far each is tested.

**What was run with Envoy.** The tests of this repository run Envoy 1.39.6: the [example configuration](../examples/envoy/envoy.yaml) over gRPC and over HTTP (`just test-envoy` and the browser tests of the conformance suite), and the [sign-in stack](../examples/stack/README.md) over gRPC. **Envoy Gateway:** no test here runs it, the [Envoy Gateway example](../examples/envoy-gateway/site.yaml) has not been run, and no decision record names a version of it. The same browser tests run through nginx. They do not run through API Gateway.

## Where to go next

- **Move to it:** [from oauth2-proxy](replacing-oauth2-proxy.md) or [from the OIDC filter of Envoy Gateway](migrating-from-envoy-gateway-oidc.md).
- **Check how it is secured:** the [threat model](design.md#13-threat-model-summary), [the keys](key-rotation.md) and [how it is tested](explanation/how-it-is-tested.md). The [decision records](decisions/README.md) give the reason for each choice.

## Built with

`session` is an example of a product on [atoom](https://atoom.id), a public library of building blocks. It uses atoom for its keys, its encryption and its storage. There is nothing extra to install, unless you choose a driver that runs beside `session`. The library is early, and its interfaces can still change. `session` pins one version.

[Cedar](https://www.cedarpolicy.com/), as the Go library [cedar-go](https://github.com/cedar-policy/cedar-go), decides who may reach a route. OpenID Connect and the signed tokens come from [go-oidc](https://github.com/coreos/go-oidc), [oauth2](https://pkg.go.dev/golang.org/x/oauth2) and [go-jose](https://github.com/go-jose/go-jose).

`session` is written in Go, under the MIT licence: [truvity/session](https://github.com/truvity/session).

**A security problem:** report it in private with GitHub's [Report a vulnerability](https://github.com/truvity/session/security/advisories/new), not in an issue.

**Where this fits.** `session` is one of four things in a sign-in. Your issuer knows the people. Your gateway asks `session` about each request. `session` keeps the sign-in and the tokens. Your app decides what a person may do inside it. It sends its security events to [audit](https://github.com/truvity/audit).
