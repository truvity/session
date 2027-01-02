# How it works

For a reader who wants to know what `session` does, not install it.

Your gateway (Envoy or nginx) asks `session` about each request: may this pass? `session` answers from a record that it keeps on the server. Your app's traffic does not go through `session`: the gateway sends it the headers of a request, never the body.

## A request

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant G as Gateway
    participant S as session
    participant A as Your app

    B->>G: request with a cookie
    G->>S: may this pass?
    S->>S: load the session, apply the route's rule and policy
    alt yes
        S-->>G: yes, with headers for the app
        G->>A: request
        A-->>B: response
    else no session
        S-->>B: sign in (a page), or 401 (an API call)
    else not allowed
        S-->>B: 403
    end
```

The cookie holds an id and nothing else. The gateway removes the identity headers and the `Authorization` that the browser sent, and puts in what `session` says. The app learns who is asking from a signed header ([an example](examples.md#what-your-app-receives)), or, on a route that asks for it, gets a token that is valid for one API only. A route can also take the token of a program or an AI agent that has no browser.

## The sign-in

A person who has no session is sent to your issuer, the OpenID Connect provider that you already have. `session` uses the authorisation code flow with PKCE. It authenticates as a client with a key (`private_key_jwt`) and holds no client secret. It has no passwords of its own. The issuer sends the person back with a code, `session` exchanges it for tokens, keeps them on the server, and gives the browser the cookie.

## The sign-out

A sign-out ends the session on the server, so every replica sees it at the next request. `session` asks the issuer to revoke the refresh token, where the issuer can, and sends the browser to the issuer's sign-out, with the ID token as a hint. It also ends the session when the issuer signs the person out and sends a back-channel logout.

## Where keys and tokens live

| What | Where |
| --- | --- |
| The session cookie | In the browser: an id only |
| Access and refresh tokens | In the store (PostgreSQL or DynamoDB), sealed. No access or refresh token is in the browser |
| The keys that seal | Data keys, wrapped by a wrapping key; a copy that is open stays in memory for 15 minutes |
| The keys that sign | Made ahead, wrapped by a root key that stays in a key service, and opened in memory to sign |
| The root key | AWS KMS, for production today. A self-hosted key service is in test |

`session` also writes an audit record for each sign-in, sign-out and refusal ([an example](examples.md#a-sign-in-as-it-is-written-for-audit)). The person in it is a pseudonym.

## When a part is down

| What is down | What happens |
| --- | --- |
| The store | A request that needs a session is refused with 503. Never let through |
| The issuer | Nobody can sign in. A signed-in person goes on while their current token lasts; after that, a route that needs a refresh or a new token answers 503 |
| The audit writer | Nobody can sign in (503). Checks go on; a record that cannot be sent is counted and raises an alert |
| The key service | Keys already open in memory serve for a while, up to 15 minutes. A request that needs a key that is not open gets 503 |
| The policy document | If a new one cannot be read or is refused, the one in force stays. A start without a valid one is refused |

The exact rules, with their limits, are in the [design](design.md). What the tests run, and what they do not prove, is in [how it is tested](explanation/how-it-is-tested.md). The reason for each choice is in the [decision records](decisions/README.md).
