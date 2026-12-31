# Let an AI agent call your site

An AI agent, an MCP client or a robot has no browser. It calls your site with an access token of your issuer in `Authorization: Bearer`, and session checks it on every request. session keeps no session, cookie or refresh token for it. This works behind Envoy and nginx, not on API Gateway ([0040](decisions/0040-bearer-callers-beside-browsers.md), [0058](decisions/0058-agents-and-software-as-callers.md)).

## What happens

1. The agent calls `https://app.example.com/mcp` with no token. The answer is a `401` with `WWW-Authenticate: Bearer resource_metadata="https://app.example.com/.well-known/oauth-protected-resource/mcp"`.
2. It reads that document (RFC 9728): the `resource` is `https://app.example.com/mcp`, and `authorization_servers` lists your issuers.
3. It reads the issuer's metadata and signs in: with the authorization code grant, PKCE and `resource=https://app.example.com/mcp`. An MCP client that nobody registered gives the URL of its Client ID Metadata Document as its `client_id`. The issuer reads the document; session never does.
4. It calls again with the token. Your app gets the identity header.

## The site file

```yaml
routes:
  - name: mcp
    match: { prefix: /mcp }
    mode: identity-header
    callers: bearer
    bearer:
      audiences:
        - https://app.example.com/mcp   # this site's host, exactly as `host` writes it
        - app-mcp-robots                # only if robots call: an exchange client of the issuer
      scopes: [openid]                  # optional: advertised to the client, never checked
      issuers: [corp]                   # optional: only these issuers' tokens, and only they are in the metadata
      clients:                          # optional: only these clients' tokens
        - https://agent.example.net/client.json
        - robot-exchange
```

An issuer that only vouches for tokens, such as a fleet's own, is `login: false` in the site file. A sluis issuer's access tokens have `typ` `JWT`, so its entry needs `bearer: { typ: JWT }`.

## The proxy

- Route `/.well-known/oauth-protected-resource` **and every path under it** to session without a check, as you route `/_session/`. The example configurations do.
- Send `authorization` to the check.
- Do not add CORS to anything you do not mean a browser page to call.

## The issuer

The issuer must offer this:

- A discovery document with its key set, at an `https` issuer URL.
- Access tokens that are signed JWTs, with an asymmetric algorithm. Their `typ` is `at+jwt`, or what the site file's `bearer.typ` names.
- In each token: `iss`, `sub`, `exp`, `iat`, and an `aud` that holds the route's audience, byte for byte. No `nonce` and no `at_hash`: that is an ID token, and it is refused.
- A lifetime (`exp - iat`) of at most the route's `max_ttl`, which is 15 minutes at most.
- `groups` when your policy asks for a group, and `client_id` or `azp` when the route lists `clients`. A token with both, on such a route, must name the same client in both.
- A token of at most 8 KiB.
- `iat`, and `nbf` when present, not in the future (30 seconds of clock skew are allowed).
- For an MCP client: metadata it can read, the authorization code grant with PKCE, and `resource=` (RFC 8707). A client that nobody registered also needs Client ID Metadata Documents.
- For a robot: a way to get such a token without a person.

What is tested:

- **Keycloak 26.8:** a robot's token from the client credentials grant, on bearer routes through Envoy and nginx.
- **A test double, not a real issuer:** the walk of an MCP client with a Client ID Metadata Document, and a robot's token exchange, through Envoy and nginx.
- **sluis:** no test runs this flow with sluis. The test with sluis version 1 covers parts of a person's sign-in only.

### Settings for sluis

These are not tested with this flow.

- **A resource row for the URL**, byte for byte, trailing slash included, with a short `ttl_cap`:

    ```yaml
    resources:
      https://app.example.com/mcp:
        requires: [app:mcp:user]
        ttl_cap: 10m
    ```

    `ttl_cap` of 15 minutes or less is **required**: sluis gives an agent-class access token 30 minutes by default, and session refuses a token that lives longer than the route's `max_ttl` (15 minutes at most). The audit reason is `ttl`.

- **For clients nobody registered**, `client_documents`: the hosts that may serve a document and the groups that may use such a client. See the sluis documentation on clients that describe themselves and on agent-class sessions.
- **For robots**, an exchange client that the workload's own token is exchanged for. sluis exchanges a token for a declared client, not for a resource URL, which is why the route above lists it as a second audience.

## The app

The app verifies `X-Session-Identity` as for a person ([apps.md](apps.md#the-identity-header)). Two claims matter here:

- `sub` and `groups` are who is asking and what they may do. A robot's `sub` names the workload.
- `client_id` is the client the token was given to. It is there for a bearer caller and never for a browser. Use it for a record of which software called, or to treat an agent's request differently from the person's own.

**Do not treat `client_id` as proof of which software is calling.** A public client's id can be used by any program that completes a sign-in with it. `bearer.clients` narrows what a route takes; it does not authenticate software.

A robot's `client_id` is the client it presented at the exchange, not the robot: tell robots apart by `sub`.

## An app that takes a token, not the identity header

A route of mode `exchange` takes a bearer when it asks for it:

```yaml
  - name: billing-mcp
    match: { prefix: /billing-mcp }
    mode: exchange
    audience: billing                   # the client the token is exchanged for
    callers: bearer
    bearer:
      audience: https://app.example.com/billing-mcp
      delegation: true
```

The exchange is delegated (RFC 8693 `actor_token`): the token is the person's, and names session in `act`. It needs:

- `session serve --actor-token-file PATH`: a token of session's own workload whose audience is the issuer, such as a projected ServiceAccount token.
- At sluis, on the target client, `delegation: { actors: [...] }` naming that workload. This lets session act for any person whose verified token for this route it receives, so name the actor on the clients that need it and no others.

It works for persons only: a robot on such a route gets a 403.

## What is not there

- Revocation before expiry: a token works until it ends, at most 15 minutes.
