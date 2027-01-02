# Examples

What goes in and what comes out. All names and people here are made up. Each output is what the code of this repository makes: a test fails when this page differs from it. A line `...` or `# ...` stands for lines left out.

## From an Envoy Gateway policy to a site file

In goes the `HTTPRoute` of a site and the `SecurityPolicy` that signs people in with Envoy Gateway's own OIDC filter:

<!-- example: securitypolicy -->
```yaml
# ...
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: docs
  namespace: apps
spec:
  parentRefs:
  - name: site-gateway
    namespace: gateway-system
  hostnames:
  - docs.example.com
  rules:
  - matches:
    - path: { type: PathPrefix, value: /app }
    - path: { type: Exact, value: /healthz }
    backendRefs:
    - name: docs
      port: 8080
  - matches:
    - path: { type: PathPrefix, value: / }
    backendRefs:
    - name: docs-static
      port: 8080
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: docs-oidc
  namespace: apps
spec:
  targetRefs:
  - group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: docs
  oidc:
    provider:
      issuer: https://issuer.example.com/realms/corp
      authorizationEndpoint: https://issuer.example.com/realms/corp/protocol/openid-connect/auth
    clientID: docs-envoy
    clientSecret:
      name: docs-oidc-client
    scopes: [profile, email]
    resources: [https://api.example.com/]
    redirectURL: https://docs.example.com/oauth2/callback
    logoutPath: /logout
    postLogoutRedirect:
      uri: "%REQ(x-forwarded-proto)%://%REQ(:authority)%/loggedout"
    forwardIDToken:
      header: x-id-token
    denyRedirect:
      headers:
      - name: X-Requested-With
        type: Exact
        value: XMLHttpRequest
      - name: Accept
        type: Prefix
        value: application/json
    cookieConfig:
      sameSite: Lax
    refreshToken: true
    defaultRefreshTokenTTL: 168h
  cors:
    allowOrigins:
    - type: Exact
      value: https://docs.example.com
```

```sh
session from-securitypolicy --out-dir out input.yaml
```

Out comes, among other files, the site file of `session`. It holds no secret: the client signs in with a key of its own. The generator also writes a report that says what it carried over and what it did not ([the move](migrating-from-envoy-gateway-oidc.md)).

<!-- example: site -->
```yaml
# ...
site: docs-oidc
host: docs.example.com
issuers:
  - id: login
    label: issuer.example.com
    issuer: https://issuer.example.com/realms/corp
    client:
      id: docs-envoy
      auth: private_key_jwt
      # ...
    scopes: [openid, profile, email]
    resources: [https://api.example.com/]
    endpoints:
      authorization: https://issuer.example.com/realms/corp/protocol/openid-connect/auth
signin:
  post_logout_redirect: /loggedout
routes:
  - match: { exact: /healthz }
    mode: identity-header
    unauthenticated: redirect
    deny_redirect:
      headers:
        - { name: x-requested-with, exact: XMLHttpRequest }
        - { name: accept, prefix: application/json }
# ...
```

## A policy and its answers

A [policy](policy.md) says who may reach a route. This is the policy of the [example files](../examples/policy-bundle.json), in Cedar:

<!-- example: policy -->
```json
{
...
 "policies": {
  "everyone-but-admin": "permit (principal, action, resource) unless { resource == Route::\"admin\" };",
  "admins": "permit (principal in Group::\"admins\", action, resource == Route::\"admin\");"
 }
}
```

A signed-in person of one group makes a request, and the answer is yes or no:

<!-- example: decisions -->
| The person's group | Request | Route | Answer |
| --- | --- | --- | --- |
| staff | `GET /reports/q3` | reports | yes |
| staff | `GET /admin/users` | admin | no |
| admins | `GET /admin/users` | admin | yes |
| admins | `PROPFIND /admin/users` | admin | no |

The last row is `no` because the policy's schema does not declare the method `PROPFIND`.

## What your app receives

On a route of mode `identity-header`, the app gets the header `X-Session-Identity`: a token that `session` signs and the app checks with the keys at `/_session/jwks`. Decoded, for a made-up person, it says:

<!-- example: identity -->
```json
{
  "aud": "reports",
  "email": "alex@example.com",
  "exp": 1798882260,
  "groups": [
    "staff"
  ],
  "iat": 1798882200,
  "idp": "corp",
  "iss": "https://docs.example.com",
  "name": "Alex Example",
  "sub": "3f1c9a6e-made-up"
}
```

It lives for one minute (`exp` less `iat`).

## A sign-in as it is written for audit

Each sign-in is an audit record. The person is a pseudonym, not their name, e-mail or subject. The key of this example is a test key, and the record's own identifier, which is new each time, is replaced by words.

<!-- example: sign-in -->
```json
{
  "activity_id": 1,
  "actor": {
    "user": {
      "type_id": 3,
      "uid": "session@example"
    }
  },
  "category_uid": 3,
  "class_uid": 3002,
  "metadata": {
    "event_code": "session.sign-in",
    "log_name": "example",
    "product": {
      "name": "session",
      "version": "0.17.2"
    },
    "uid": "(a new identifier for each record)",
    "version": "1.9.0"
  },
  "service": {
    "name": "session"
  },
  "severity_id": 1,
  "status_id": 1,
  "time": 1798882200000,
  "type_uid": 300201,
  "unmapped": {
    "session": {
      "issuer": "https://issuer.example.com/realms/corp",
      "site": "docs"
    }
  },
  "user": {
    "type_id": 1,
    "uid": "p1.202701.RhiS1zIS83Agqv0BJ8XxdQ"
  }
}
```
