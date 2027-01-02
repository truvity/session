# When to take something else

If your gateway's own filter is enough, keep it. `session` is one more service to run, with a store, keys and an audit writer. Take it when you need something the filter does not give you.

The facts about other products on this page are from [how it compares](../README.md#how-it-compares). They were checked on 2026-12-18 against each product's documentation, not by running it.

## What to take

**The OIDC filter of your gateway.** Envoy Gateway's filter needs no extra service and no store. It can share its cookies across subdomains (`cookieDomain`), which `session` refuses on purpose. In return, the tokens are in encrypted cookies, it takes a client secret, and it documents no back-channel logout.

**oauth2-proxy.** Take it when you want no store: with its default cookie store it is stateless. Those cookies hold the tokens, and a Redis store is optional. It shares a sign-in across subdomains with `cookie_domains`, and it works with nginx `auth_request`.

**Pomerium.** Take it when you want a whole access proxy: a policy language, device identity, an MCP gateway and an OpenID bridge for upstream apps.

**Authelia.** Take it when you have no issuer. It signs people in itself, with LDAP or a file, second factors and passkeys. It is also an OpenID provider. It is not a client of another issuer.

**mod_auth_openidc.** Take it when your site runs on Apache, or when you need DPoP, certificate-bound tokens or a FAPI 2.0 profile.

## What `session` costs

- A store to run: PostgreSQL or DynamoDB.
- A key in AWS KMS, for production today. A self-hosted key service is in test.
- An audit writer. Without a working audit transport nobody can sign in.
- A change in your apps: `X-Requested-With: XMLHttpRequest` on each request other than `GET`, `HEAD` or `OPTIONS`, unless a route lifts the rule.
- Versions below 1.0: a new minor version can break an installation.

## When `session` cannot do it

- You need a reverse proxy in front of the app. `session` only answers whether a request may pass.
- One sign-in cookie must work on several subdomains. `session` has [one site per host](sites.md), and the issuer's own session gives single sign-on between them.
- Your issuer takes only a client secret, or is not OpenID Connect.
- An app must read the person from plain `X-Forwarded-*` headers. Only the email can be sent in a plain header ([`email_header`](site-settings.md#email-header)).

If none of this stops you, [choose an installation](choose-installation.md).
