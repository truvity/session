# When not to use it

<a id="when-to-take-something-else"></a>

If your gateway's own filter is enough, keep it. `session` is one more service to run, with a store, keys and an audit writer. Take it when you need something the filter does not give you.

The facts about other products on this page were checked on 2026-12-18 against each product's documentation, not by running it. The [table](#how-it-compares) at the end gives the sources.

## What to take

**The OIDC filter of your gateway.** Envoy Gateway's filter needs no extra service and no store. It can share its cookies across subdomains (`cookieDomain`), which `session` refuses on purpose. In return, the tokens are in encrypted cookies, it takes a client secret, and it documents no back-channel logout (the issuer's own message that a person signed out).

**oauth2-proxy.** Take it when you want no store: with its default cookie store it is stateless. Those cookies hold the tokens, and a Redis store is optional. It shares a sign-in across subdomains with `cookie_domains`, and it works with nginx `auth_request`.

**Pomerium.** Take it when you want a whole access proxy: a policy language, device identity, an MCP gateway and an OpenID bridge for upstream apps.

**Authelia.** Take it when you have no issuer. It signs people in itself, with LDAP or a file, second factors and passkeys. It is also an OpenID provider, and as one it serves PAR, `private_key_jwt`, PKCE and RFC 9207 to its own clients. It is not a client of another issuer.

**mod_auth_openidc.** Take it when your site runs on Apache, or when you need DPoP (RFC 9449), certificate-bound tokens (RFC 8705) or a FAPI 2.0 profile.

## What `session` costs

- A store to run: PostgreSQL or DynamoDB.
- A key in AWS KMS, for production today. A self-hosted key service (a service of your own that keeps the root key) is in test.
- An audit writer. Without a working audit transport nobody can sign in.
- A change in your apps: `X-Requested-With: XMLHttpRequest` on each request other than `GET`, `HEAD` or `OPTIONS`, unless a route lifts the rule.
- Versions below 1.0: a new minor version can break an installation.

## When `session` cannot do it

- You need a reverse proxy in front of the app. `session` only answers whether a request may pass.
- One sign-in cookie must work on several subdomains. `session` has [one site per host](sites.md), and the issuer's own session gives single sign-on between them.
- Your issuer takes only a client secret, or is not OpenID Connect.
- An app must read the person from plain `X-Forwarded-*` headers. Only the email can be sent in a plain header ([`email_header`](site-settings.md#email-header)).

If none of this stops you, [choose an installation](choose-installation.md).

## How it compares

Checked 2026-12-18, against each product's current documentation, not by running it. "not documented" means the documentation does not settle the cell. "n/a" means the row does not apply to the product's design.

| | session | Envoy Gateway OIDC filter[^eg] | oauth2-proxy[^o2p] | Pomerium[^pom] | Authelia[^authelia] | mod_auth_openidc[^mod] |
| --- | --- | --- | --- | --- | --- | --- |
| PAR (RFC 9126) | Yes, unless the issuer has none ([0004](decisions/0004-browser-session-contract.md), [0033](decisions/0033-sluis-v1-as-an-issuer.md)) | not documented | not documented | not documented | n/a: its own login | Yes |
| `private_key_jwt` | Yes, the only method ([0005](decisions/0005-tokens-per-api-and-issuers.md)) | No: a client secret | not documented: a client secret | not documented: a client secret | n/a: its own login | Yes |
| PKCE | Yes, S256, always ([0004](decisions/0004-browser-session-contract.md)) | Yes | Yes (`code_challenge_method`) | not documented | n/a: its own login | Yes, S256 by default |
| `iss` check (RFC 9207) | Yes, when discovery says so ([0033](decisions/0033-sluis-v1-as-an-issuer.md)) | not documented | not documented | not documented | n/a: its own login | Partial: required in its FAPI 2.0 profile; RFC 9207 not named |
| Back-channel logout | Yes ([0031](decisions/0031-logout-across-hosts.md), [0053](decisions/0053-a-back-channel-logout-is-safe-to-retry.md)) | not documented | not documented | not documented (front-channel logout is) | n/a: its own login | Yes |
| Tokens kept server-side, not in cookies | Yes ([0004](decisions/0004-browser-session-contract.md)) | No: encrypted token cookies | Optional: the Redis store; the default keeps them in cookies | Yes | n/a: holds no issuer tokens; sessions in memory or Redis | Yes by default (`server-cache`); cookies optional |
| Envoy `ext_authz` gRPC | Yes, and HTTP ([0011](decisions/0011-host-adapter-rules.md), [0015](decisions/0015-envoy-http-mode-csrf-header-and-step-2-choices.md)) | n/a: a filter inside Envoy | not documented | not documented (it runs its own Envoy) | HTTP only | No: an Apache module |
| nginx `auth_request` | Yes ([0018](decisions/0018-nginx-adapter.md)) | No | Yes | No: forward auth removed in 0.22 | Yes | not documented |
| API Gateway Lambda authorizer | Yes, not yet run in a real account ([0012](decisions/0012-lambda.md)) | No | not documented | not documented | not documented | not documented |
| Per-audience token exchange (RFC 8693) | Yes ([0005](decisions/0005-tokens-per-api-and-issuers.md), [0016](decisions/0016-exchange-client-and-identity-header.md)) | not documented | not documented | not documented | No (planned, as a provider) | not documented |
| Bearer callers (RFC 9068, RFC 9728) | Yes, both; Envoy and nginx ([0040](decisions/0040-bearer-callers-beside-browsers.md)) | Partial: bearer JWTs through the `jwt` policy; RFC 9068 and 9728 not documented | Partial: `skip_jwt_bearer_tokens`; RFC 9068 and 9728 not documented | Partial: issuer tokens and JWTs (`bearer_token_format`); RFC 9728 for MCP servers; RFC 9068 not documented | Partial: its own provider's tokens, opt-in; RFC 9068 as a provider; no RFC 9728 | Partial: a resource-server mode, deprecated for mod_oauth2; RFC 9728 not documented |
| Signed identity header to upstreams | Yes: `X-Session-Identity`, ES256, 60 s ([0016](decisions/0016-exchange-client-and-identity-header.md), [0035](decisions/0035-the-idp-claim.md)) | No: it forwards the issuer's access or ID token | No: plain headers | Yes: `X-Pomerium-Jwt-Assertion`, ES256 | No: plain `Remote-*` headers | Yes: `OIDCPassUserInfoAs signed_jwt` |

[^eg]: Envoy Gateway, the latest documentation: the [API reference](https://gateway.envoyproxy.io/docs/api/extension_types/) (`OIDC`, `OIDCProvider`), the [OIDC task](https://gateway.envoyproxy.io/docs/tasks/security/oidc/) and the [JWT task](https://gateway.envoyproxy.io/docs/tasks/security/jwt-authentication/); Envoy's [OAuth2 filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/oauth2_filter).
[^o2p]: oauth2-proxy 7.15: the [configuration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview), the [session storage](https://oauth2-proxy.github.io/oauth2-proxy/configuration/session_storage), the [endpoints](https://oauth2-proxy.github.io/oauth2-proxy/features/endpoints) and the [nginx integration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/integrations/nginx).
[^pom]: Pomerium: the [identity provider settings](https://www.pomerium.com/docs/reference/identity-provider-settings), [authentication](https://www.pomerium.com/docs/capabilities/authentication), [getting the user's identity](https://www.pomerium.com/docs/capabilities/getting-users-identity), the [bearer token format](https://www.pomerium.com/docs/reference/bearer-token-format), [MCP](https://www.pomerium.com/docs/capabilities/mcp) and [upgrading](https://www.pomerium.com/docs/deploy/upgrading).
[^authelia]: Authelia: the [OpenID Connect support chart](https://www.authelia.com/integration/openid-connect/introduction/), the [first factor](https://www.authelia.com/configuration/first-factor/introduction/), [Envoy](https://www.authelia.com/integration/proxies/envoy/), [nginx](https://www.authelia.com/integration/proxies/nginx/), [trusted header SSO](https://www.authelia.com/integration/trusted-header-sso/introduction/) and [bearer tokens](https://www.authelia.com/integration/openid-connect/oauth-2.0-bearer-token-usage/).
[^mod]: mod_auth_openidc 2.4.20.6: the reference [`auth_openidc.conf`](https://github.com/OpenIDC/mod_auth_openidc/blob/master/auth_openidc.conf), the [ChangeLog](https://github.com/OpenIDC/mod_auth_openidc/blob/master/ChangeLog) and the wiki page [OAuth 2.0 Resource Server](https://github.com/OpenIDC/mod_auth_openidc/wiki/OAuth-2.0-Resource-Server).
