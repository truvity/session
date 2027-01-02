# Connect your proxy

At the end, your proxy asks session about each request and sends the paths under `/_session/` to it. Install session first: [Install session on Kubernetes](install.md) or [One machine](one-machine.md).

> **Warning, seen with Envoy Gateway: take the app offline first, before you change the check of a live route.** For up to about 60 seconds, requests can reach the app with no check. [The steps](#changing-the-policy-of-a-live-route-leaves-it-unchecked-for-a-while).

## Which proxies work

The states: **released** means a published version that you can install. **In test** means it runs, but not yet for work you depend on. **Planned test** means the real run has not happened.

| Proxy | State |
| --- | --- |
| Envoy | **Released.** Tested in CI, with `ext_authz` over gRPC and over HTTP |
| Envoy Gateway | **Planned test:** an example that **has not been run**. Check it against your version |
| nginx | **Released.** Tested in CI, with `auth_request` |
| Another proxy that speaks Envoy `ext_authz` | It works with session's protocol. Not tested |
| Traefik `forwardAuth`, Caddy `forward_auth` | **Do not work.** They send the original request in other headers |
| AWS API Gateway | **Planned test:** it has run in an emulator of AWS Lambda, not on AWS Lambda itself. See the [Lambda authorizer](lambda.md) |

**What was run with Envoy.** The tests of this repository run Envoy 1.39.6: the [example configuration](../examples/envoy/envoy.yaml) over gRPC and over HTTP (`just test-envoy` and the browser tests of the conformance suite), and the [sign-in stack](../examples/stack/README.md) over gRPC. **Envoy Gateway:** no test here runs it, the [Envoy Gateway example](../examples/envoy-gateway/site.yaml) has not been run, and no decision record names a version of it. The same browser tests run through nginx. They do not run through API Gateway.

session is not a reverse proxy. It answers "may this request pass?" and never carries the app's traffic.

## The Service and its ports

The chart makes the Service `session` in the namespace `session` (with a release named `session`).

| Port | Flag and default of `session serve` | What | Turn on in the chart |
| --- | --- | --- | --- |
| 8080 | `--listen`, `:8080` | The paths under `/_session/`: browsers through the proxy, and the issuer's back-channel logout (its own message that a person signed out) | Always |
| 9001 | `--check-grpc`, `:9001` | Envoy `ext_authz` over gRPC | `checks.grpc` (on) |
| 9002 | `--check-http`, off | Envoy `ext_authz` over HTTP, path prefix `/check` | `checks.http` |
| 9003 | `--check-nginx`, off | nginx `auth_request`, paths `/auth` and `/error-page` | `checks.nginx` |
| 9090 | `--admin`, `127.0.0.1:9090` | `/healthz` and `/metrics` | Always, on every address |

Every port has fixed limits. A request whose headers are above about 64 KiB (8 KiB on the admin port) gets 431, and the gRPC check takes a message of at most 256 KiB. session does not read a request body: send none to the check, or set the proxy's maximum for it below about 190 KiB, else the check fails and the proxy refuses the request. Keep the proxy's own limit for parallel streams on one connection to session (`max_concurrent_streams` in Envoy, 1024 by default) below 2048. An idle HTTP connection stays open for 75 minutes (2 minutes on the admin port): a proxy should close its idle upstream connections sooner, as Envoy and nginx do by default.

Two rules:

- Only the proxy should reach the check ports. The chart's NetworkPolicy lets in only `networkPolicy.proxyFrom`: name the namespace where the proxy pods run.
- Only the proxy should reach the app. A caller that reaches the app directly is not checked.

In manifests of your own:

- `--admin` listens on loopback only unless you set it. A probe or a scraper outside the pod needs `--admin :9090`.
- `/healthz` answers 200 while at least one site is served. With several sites, watch `session_site_up` for each ([telemetry](telemetry.md)).
- `/healthz` does not answer before the start is complete, and a start can wait up to 2 minutes for its [key store](key-rotation.md#when-the-key-store-is-not-available). Give a startup probe at least 145 seconds, as the chart does (every 5 seconds, 30 failures). With many sites or slow issuers, allow more. A liveness probe alone restarts the service each time it waits.

## Envoy

First choose how Envoy asks: over **gRPC** (port 9001, on in the chart, preferred) or over **HTTP** (port 9002, off until `checks.http`). For gRPC, the filter is this, from the configuration that the tests run:

<!-- example: ext_authz -->

```yaml
# ...
          http_filters:
          - name: envoy.filters.http.ext_authz
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
              transport_api_version: V3
              failure_mode_allow: false
              status_on_error: { code: ServiceUnavailable }
              allowed_headers:
                patterns:
                - { exact: cookie }
                - { exact: authorization }   # the bearer of a route for callers without a browser (decision 0040)
                - { exact: accept }
                - { exact: sec-fetch-mode }
                - { exact: sec-fetch-site }
                - { exact: origin }
                - { exact: x-requested-with }
              grpc_service:
                envoy_grpc: { cluster_name: session_check_grpc }
                timeout: 4s
# ...
```

The whole file, [examples/envoy/envoy.yaml](../examples/envoy/envoy.yaml), has the HTTP filter, the routes and the clusters too. In a cluster, point its session clusters at `session.session.svc`.

Every site needs this:

- `normalize_path`, `merge_slashes` and `path_with_escaped_slashes_action: REJECT_REQUEST`, so the check sees the path that the router uses.
- A route for `/_session/` with `ext_authz` disabled.
- The same for `/.well-known/oauth-protected-resource` and every path under it, when a route takes a bearer token ([agents](agents.md)).
- `failure_mode_allow: false` and `status_on_error: ServiceUnavailable`, so that a check which fails lets nothing through.
- `allowed_headers` as above: session decides from these headers.
- An access log that does not print `cookie` or `authorization`.
- A long enough check timeout, as below.

**The check timeout** must be longer than session's store timeout plus its exchange timeout: 1.5 s + 2 s by default, and the example has 4 s.

Two settings matter here. An **exchange route** is a route of mode `exchange`: it gives the app a token made for one API. With **`refresh_every_route`**, a site refreshes the sign-in token on every route with a session.

- On an exchange route of a site with `refresh_every_route`, allow twice the exchange timeout (4 s by default).
- A store that reads in time and writes slowly can add one store timeout, at most once a minute for each session.
- A slow store adds more while a sign-in token is being refreshed. Give the timeout more room where the store can be slow. With the default timeouts:
  - A check that waits for another check's refresh, on a route without an exchange: up to 6 s. Two rare cases bring the limit to 8 s: a lock taken too late and released, or an ended pause found late.
  - On an exchange route the exchange comes on top, with its own exchange timeout and store calls. Measured: 6.2 s with 0.7 s for each store call, 9.6 s with 1.4 s.
  - The check that refreshes takes longer still. It also writes the lock, then the new tokens, or after a temporary failure the mark of the pause.

## Envoy Gateway

[examples/envoy-gateway/site.yaml](../examples/envoy-gateway/site.yaml) states the same rules in Envoy Gateway's API. **It has not been run**, so check it against your Envoy Gateway version. It sets **no check timeout**. Set one: see how your version sets the timeout of `extAuth`. It must be longer than the time session itself may take. With a store that answers quickly, that is 4 s by default on an exchange route of a site with `refresh_every_route`, and 3.5 s otherwise. A slow store takes more ([Envoy](#envoy), above).

The example has:

- an `HTTPRoute` for `/_session/` with no `SecurityPolicy`;
- the app's `HTTPRoute`, with a `SecurityPolicy` that has `extAuth` (`failOpen: false`, `headersToExtAuth`);
- a `ClientTrafficPolicy` for the path rules.

The objects name the Service `session` with no namespace. Apply them where that Service is, or add the namespaces and a `ReferenceGrant`. Coming from Envoy Gateway's `oidc` filter, [generate these from your policy](migrating-from-envoy-gateway-oidc.md).

### Changing the policy of a live route leaves it unchecked for a while

**Adding or replacing the `SecurityPolicy` of a route that is serving traffic can let requests reach the backend with no check for up to about 60 seconds on each gateway pod.** Envoy Gateway puts the filter of a policy on the listener and turns it on for each route. A connection that was open before the change keeps the old listener configuration until it is drained, but follows the new routes, which name a filter it does not have. New connections are checked. A deny-by-default policy on the listener does not close this. This was observed on a running gateway; the drain time is the gateway's setting, so measure it on yours.

Take the app offline first. These are the steps, for an app that may be unavailable for a few minutes:

1. Take the backend away: scale the app to zero, or point the route at nothing.
2. Apply the new policy. Run `session mint` first if the site is new.
3. Send requests without a session, marked so you can find them in the logs, until every gateway pod answers them with session's refusal.
4. Wait longer than the drain time (90 seconds for a 60 second drain), and send them again.
5. Bring the backend back.

A rollback has the same window, so it takes the same order. An app that cannot be unavailable must accept the window or keep its own authentication until the switch is over. No way to switch without taking the app offline has been proven here.

## nginx

The configuration that the tests run is [examples/nginx/nginx.conf](../examples/nginx/nginx.conf). Turn on the nginx check: `checks: {nginx: true}` in the chart, or `--check-nginx` without it. In a cluster, set the two `upstream` servers of the file to `session.session.svc:9003` and `session.session.svc:8080`.

**Copy the whole file.** It holds:

- the path check of `$session_bad_path`;
- `X-Original-URI`, `X-Original-Method` and `Host $http_host`;
- every header that session owns, set on every request, so that a browser's own copy never reaches the app;
- `@session_answer`, which turns session's 401 with markers into the redirect or the refusal.

A check that cannot be reached is a 503. A 431 of the check, for headers above its [limit](#the-service-and-its-ports), reaches the person as a 503 too.

A controller that only lets you name an auth URL (such as an ingress annotation) is not enough on its own. Without `@session_answer` a navigation gets a bare 401 and no redirect to sign in.

One difference from Envoy: only the first `Set-Cookie` of the check's answer reaches the browser.

## Check that it worked

```sh
docker run --rm ghcr.io/truvity/session-signin:X.Y.Z smoke https://docs.example.com
```

Replace `X.Y.Z` with your release. It runs signed out and needs no identity. Each check prints `PASS`, and the last line has `0 failed`. Then sign in with a browser, and open `https://docs.example.com/_session/whoami`.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| The proxy answers 503 to every request | It cannot reach session: check the address, the port and `networkPolicy.proxyFrom` |
| A page load gets a bare 401 | With Envoy, `sec-fetch-mode` is not in `allowed_headers`. With nginx, `@session_answer` is missing |
| A change in the app is refused (CSRF) | `x-requested-with` does not reach the check, or the app does not send it ([apps](apps.md)) |
| A bearer token is never seen | `authorization` does not reach the check |
| `session_checks_total` has the reason `gone` | The proxy's timeout is shorter than session's |
