# Sign-in for the websites behind your gateway

`session` signs people in to the websites behind your gateway, at the OpenID Connect issuer you already have, and keeps their access and refresh tokens on the server. The gateway asks `session` about each request: may this pass? It can take the place of oauth2-proxy. It has a generator for moving from the OIDC filter of Envoy Gateway; no test here has run the files it makes with Envoy Gateway.

**State: released, and early.** <!-- newest-release -->The newest [release](https://github.com/truvity/session/releases)<!-- /newest-release --> is below 1.0: a new minor version can break an installation. The [changelog](../CHANGELOG.md) says what to change. The tests use emulators of AWS, and none runs against AWS itself. Truvity runs `session` on AWS, with DynamoDB and AWS KMS. AWS Lambda has run in an emulator of AWS Lambda, not on AWS Lambda itself.

## What you get

- No access or refresh token in the browser. The cookie holds only a session id.
- A sign-out at the issuer ends the session here too, when the issuer sends back-channel logouts: its own messages that a person signed out.
- Rules for each route say who may open it, for example one group only.
- A route can send your app a signed header that says who is asking.
- One installation serves several sites.
- Programs and AI agents can call too, with a token of your issuer, behind Envoy and nginx.

## What you need

- Envoy or nginx in front of your sites. AWS API Gateway has run in an emulator only.
- An issuer that accepts a client with a key (`private_key_jwt`), such as Keycloak. `session` takes no client secret. Tested with Keycloak 26.8, and by hand with [sluis](https://sluis.id) version 1, another OpenID Connect issuer ([how it is tested](explanation/how-it-is-tested.md#sluis-version-1)).
- PostgreSQL or DynamoDB.
- A key in AWS KMS, for production today. It works from outside AWS too. A self-hosted key service (a service of your own that keeps the root key) is in test.
- A place for the audit records: NATS, SQS or a socket, with a writer behind it. Without it nobody can sign in.
- In each app, `X-Requested-With: XMLHttpRequest` on each request other than `GET`, `HEAD` or `OPTIONS`. A route can lift this rule.

## The pages

- [How it works](how-it-works.md), and [examples](examples.md) of what goes in and what comes out.
- [When not to use it](when-to-take-something-else.md).
- Install: [choose an installation](choose-installation.md), then [Kubernetes](install.md), [one machine](one-machine.md), [AWS Lambda](lambda.md) or a [run for development](how-to/development.md). [Connect your proxy](proxies.md).
- Set up: [site settings](site-settings.md), [sites](sites.md), [policy](policy.md), [apps](apps.md), [agents](agents.md), [a small internal service](how-to/small-service.md).
- Move: [from oauth2-proxy](replacing-oauth2-proxy.md), [from Envoy Gateway's OIDC filter](migrating-from-envoy-gateway-oidc.md), [from your own manifests](how-to/move-to-the-chart.md).
- Operate: [keys](key-rotation.md), [back up and restore](how-to/backup-and-restore.md), [monitoring](monitoring.md), [telemetry](telemetry.md), [uninstall](how-to/uninstall.md).
- Reference: [command line](reference/cli.md), [chart values](reference/chart-values.md).
- Check how it is secured: the [threat model](design.md#13-threat-model-summary), the [design](design.md) and [how it is tested](explanation/how-it-is-tested.md).

**A security problem:** report it in private with GitHub's [Report a vulnerability](https://github.com/truvity/session/security/advisories/new), not in an issue.

`session` is written in Go, under the MIT licence: [truvity/session](https://github.com/truvity/session).
