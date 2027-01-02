# How it works

For a reader who wants to know what `session` does, not install it.

Your gateway (Envoy or nginx) asks `session` about each request: may this pass? AWS API Gateway works in another way, and has run in an emulator only ([Lambda](lambda.md)).

For a browser, `session` answers from a record that it keeps on the server. Your app's traffic does not go through `session`: the gateway sends it the headers of a request, never the body.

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

The cookie holds an id and nothing else. Envoy and nginx remove the `Authorization` and `session`'s own identity headers that the browser sent, and put in what `session` says. A route can give the app a signed header that says who is asking ([an example](examples.md#what-your-app-receives)), or a token that is made for one API. A route can also take the token of a program or an AI agent that has no browser.

## The sign-in

A person who has no session is sent to your issuer, the OpenID Connect provider that you already have. `session` uses the authorisation code flow with PKCE. It authenticates as a client with a key (`private_key_jwt`) and holds no client secret. It has no passwords of its own. The issuer sends the person back with a code, `session` exchanges it for tokens, keeps the access and refresh tokens on the server, and gives the browser the cookie.

## The sign-out

A sign-out ends the session on the server, so every replica sees it at the next request. `session` asks the issuer to revoke the refresh token, where the issuer can, and, if the issuer has a sign-out page, sends the browser there, with the ID token as a hint. It also ends the session when the issuer signs the person out and sends a back-channel logout: a message from the issuer straight to `session`, not through the browser.

## Where keys and tokens live

| What | Where |
| --- | --- |
| The session cookie | In the browser: an id only |
| Access and refresh tokens | In the store (PostgreSQL or DynamoDB), sealed. Tokens that are exchanged for programs stay in memory. No access or refresh token is in the browser |
| The keys that seal | Data keys, wrapped by a wrapping key; a copy that is open stays in memory for 15 minutes |
| The keys that sign | Made ahead, wrapped by a root key that stays in a key service, and opened in memory to sign. One optional fixed key for the issuer never leaves the key service |
| The root key | AWS KMS, for production today. A self-hosted key service is in test |

`session` also writes an audit record for sign-ins, sign-outs, and refusals such as the "no" of a policy ([an example](examples.md#a-sign-in-as-it-is-written-for-audit)). The person in it is a pseudonym.

## When a part is down

| What is down | What happens |
| --- | --- |
| The store | A request that needs a session is refused with 503 |
| The issuer | Nobody can sign in. Routes that need no new token go on; others answer 503. A server that restarts meanwhile cannot serve the site until the issuer is back |
| The audit queue or socket | Nobody can sign in (503). Checks go on; a record that is lost is counted, and the chart has an alert for it |
| The key service | Keys already open in memory serve for a while, up to 15 minutes. A request that needs a key that is not open fails: 503 for a check, 502 for some steps of a sign-in |
| The policy document | If a new one cannot be read or is refused, the one in force stays. A start without a valid one is refused |

The exact rules, with their limits, are in the [design](design.md). What the tests run, and what they do not prove, is in [how it is tested](explanation/how-it-is-tested.md). The reason for each choice is in the [decision records](decisions/README.md).
