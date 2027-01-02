# Replacing oauth2-proxy

For a site that has oauth2-proxy behind nginx (`auth_request`) or Envoy (`ext_authz`), or in front of its app as a reverse proxy. There is no converter and no compatibility mode: the paths, the settings and the headers are different. The oauth2-proxy names below are its 7.x flags; check them against your version.

**Decide first.** session does not fit when you need a reverse proxy (`--upstream`), a sign-in shared by cookie across subdomains (`--cookie-domain`), a client secret, a provider that is not OpenID Connect, or plain `X-Forwarded-*` headers that the app cannot stop reading.

## Feature by feature

| oauth2-proxy | session | What differs |
| --- | --- | --- |
| `--provider`, `--oidc-issuer-url` | `issuers[].issuer` in the site file | OpenID Connect only. Several issuers per site are possible |
| `--client-id`, `--client-secret` | `issuers[].client.id`, `private_key_jwt` | No secret. The issuer reads the key at `/_session/jwks` |
| `--scope` | `issuers[].scopes` | |
| `--code-challenge-method=S256` | Always on | |
| `--redirect-url` (`/oauth2/callback`) | `https://<host>/_session/callback` | Register it again |
| Cookie store, or `--session-store-type=redis` | A server-side store: DynamoDB, PostgreSQL, or a store driver over a socket | The cookie holds an id and no token. No Redis |
| `--cookie-secret` | The wrapping key in the key driver | |
| `--cookie-expire`, `--cookie-refresh` | `session.idle`, `session.max` | Tokens are refreshed only when an `exchange` route needs one, unless the site sets `session.refresh_every_route` |
| `--cookie-domain`, `--whitelist-domain` | None | One site per host. The issuer's own session gives single sign-on |
| `--email-domain`, `--authenticated-emails-file` | The [route policy](policy.md) on `principal.email` | It reads the claim as the issuer sends it |
| `--allowed-group`, `--allowed-role` | The route policy: `principal in Group::"…"` | Per route, not one list for the whole proxy |
| `--skip-auth-route`, `--skip-auth-regex` | A route with `mode: public` | Prefix or exact path; no regular expression and no method |
| `--skip-jwt-bearer-tokens`, `--extra-jwt-issuers` | A route with `callers: bearer` or `both`; an issuer with `login: false` | Access tokens per RFC 9068 by default, with a fixed audience and lifetime cap |
| `--api-route` (401, not a redirect) | A request that is not a page load gets a 401; `unauthenticated: "401"`; `deny_redirect` | |
| `--set-xauthrequest`, `--pass-user-headers` | `X-Session-Identity` on a route of `mode: identity-header` | A signed token the app must verify ([the identity header](apps.md#the-identity-header)). For an app that can only read a plain header: the email, unsigned, with `email_header` ([the email header](apps.md#the-email-header)). No user or groups header |
| `--pass-access-token`, `--pass-authorization-header` | None | A route of `mode: exchange` gives a token for that API's audience |
| `--upstream` | None | Keep your proxy; session only answers the check |
| `/oauth2/auth` | `--check-nginx` (`/auth`), `--check-grpc`, `--check-http` | |
| `/oauth2/start?rd=` | `/_session/login?return_to=` | A path of this site only |
| `/oauth2/sign_in` | `/_session/signin` | |
| `/oauth2/sign_out?rd=` | `POST /_session/logout`, or the page `/_session/signout` | No `GET` sign-out, no `rd` ([the sign-out contract](apps.md#the-sign-out-contract)) |
| `/oauth2/userinfo` | `/_session/whoami` | Other field names ([who is signed in](apps.md#who-is-signed-in)) |
| Back-channel logout: not documented | `/_session/backchannel-logout` | |
| CSRF cookie for the sign-in only | Also every state-changing request needs `X-Requested-With` | A front end that worked before can get `403` ([migrating](migrating-from-envoy-gateway-oidc.md#state-changing-requests)) |
| `--custom-templates-dir`, `--banner`, `--footer` | `error_page` only | The sign-in pages are fixed |
| `/ping`, `/ready` | `/healthz` on the `--admin` listener | `/metrics` there too |
| Request and auth logs | Security-audit events through an audit transport | A transport is required |

The claims that replace each `X-Forwarded-*` header are in the [README](../README.md#migrating-from-oauth2-proxy).

## The order of the move

1. Change the app to verify `X-Session-Identity`, while it still accepts the old headers from oauth2-proxy.
2. Register a new client at the issuer beside the old one ([register the client](install.md#register-the-client-at-the-issuer)).
3. Install session, run `session mint`, and route `/_session/` to it. Sign in there and read `/_session/whoami`. Nothing is protected by session yet.
4. Switch the proxy's check to session. On Envoy Gateway, read [the unchecked window of a live route](proxies.md#changing-the-policy-of-a-live-route-leaves-it-unchecked-for-a-while) first. Everybody signs in once more.
5. Stop accepting the plain headers in the app, then remove oauth2-proxy and its client.
