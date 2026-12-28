# For an app behind session

What an app gets from session, what its front end calls, and how its back end verifies who is asking. Operators: [install.md](install.md).

The app holds no token and no session. The proxy asks session about every request, and session answers for the browser's cookie.

## Who is signed in

`GET /_session/whoami`, on the site's own host:

```json
{"idp":"corp","sub":"9f2c…","name":"Ada Example","email":"ada@example.com","groups":["admins"],"expires_at":"2026-01-01T12:30:00Z"}
```

| Status | Meaning |
| --- | --- |
| `200` | Signed in. `expires_at` is when the session ends if nothing else happens: the earlier of its idle and its absolute end |
| `401`, `error` `login_required`, with `login_url` | Nobody is signed in |
| `503`, `error` `unavailable`, with `Retry-After` | session cannot tell. It is not "signed out" |

Calling `whoami` does not extend the idle time; a request the proxy checks does.

An error is `application/problem+json` (RFC 9457): `type`, `title`, `status` (a number) and `error`, such as `{"error":"login_required","login_url":"…","status":401,"title":"Unauthorized","type":"about:blank"}`. Behind Envoy in HTTP mode a `503` of the check arrives without a body.

A person is `idp` and `sub` together: a subject is unique only within its issuer. Use this answer to draw the page. Decide access in the back end, with the identity header.

## The front end

```js
export async function whoami() {
  const res = await fetch("/_session/whoami", { cache: "no-store" });
  if (res.status === 401) return null;
  if (!res.ok) throw new Error(`whoami: ${res.status}`);
  return res.json();
}

export function signIn() {
  const here = location.pathname + location.search;
  location.assign("/_session/login?return_to=" + encodeURIComponent(here));
}

export async function signOut() {
  const res = await fetch("/_session/logout", {
    method: "POST",
    headers: { Accept: "application/json", "X-Requested-With": "XMLHttpRequest" },
  });
  if (!res.ok) throw new Error(`sign-out: ${res.status}`);
  const { logout_url } = await res.json();
  location.assign(logout_url); // the issuer's sign-out, then back to the site
}
```

### The sign-out contract

- `POST /_session/logout`, same origin, with `X-Requested-With: XMLHttpRequest`. The browser adds `Origin`. Without these the answer is `403` with `error` `csrf`.
- With `Accept: application/json` the answer is `200` `{"logout_url":"…"}`: **navigate to it**. Without that header the answer is a `303` to the issuer, which a `fetch` cannot follow across origins.
- The session ends before the answer. Skipping the navigation leaves the person signed in at the issuer, and the next sign-in asks no password.
- There is no `GET` sign-out. An app with no script of its own links to the page `/_session/signout`, whose button makes the same `POST`.
- Where the person lands afterwards is the site's setting `signin.post_logout_redirect`, not a parameter of the request.

## Other calls of the front end

A request with a method other than `GET`, `HEAD` or `OPTIONS` needs `X-Requested-With: XMLHttpRequest`, or it is a `403` `csrf`; a route with `csrf: same-origin` drops this one header ([migrating](migrating-from-envoy-gateway-oidc.md#state-changing-requests)).

When the session has ended, a page load is redirected to sign in. A `fetch` gets a `401` with `login_url` instead: send the person to sign in, as `signIn()` does, so that they come back to the page and not to the API address.

## The identity header

On a route of mode `identity-header`, each request the app receives carries `X-Session-Identity`: a compact JWS. A copy the caller sent is removed or overwritten.

```yaml
routes:
  - match: { prefix: / }
    mode: identity-header
    audience: reports        # the aud of the header; without it, the site's origin
```

| Part | Value |
| --- | --- |
| Header | `alg` `ES256`, `typ` `session-identity+jwt`, `kid` |
| `iss` | `https://<host>` of the site |
| `aud` | The route's `audience`, else `https://<host>` |
| `idp`, `sub` | The person. `idp` is the issuer's `id` in the site file |
| `name`, `email` | Present when the issuer gave them |
| `groups` | Always a list, possibly empty |
| `client_id` | Only for a [bearer caller](agents.md) whose token names a client: the client it was given to. A browser's header never has it. Its absence does not prove a browser, because a token may name no client |
| `iat`, `exp` | It lives 60 seconds, and one header is reused for up to 30 |

The app must check all of this on every request:

1. The signature, with the key set of `https://<host>/_session/jwks`, by `kid`. Accept `ES256` only.
2. `typ` is `session-identity+jwt`. The same key set holds the keys of session's client assertions, so this check matters.
3. `iss` and `aud` are the values you expect. Fix them in the app's configuration; do not take them from the request.
4. `exp` is in the future.

Refuse the request when the header is missing. Do not trust plain headers such as `X-Forwarded-User`: session sets none.

Cache the key set as its `Cache-Control` says, and read it again when you meet a `kid` you do not know: there is a new key every day. When you read it from inside your network, send the site's host as `Host`: an installation of several sites picks the site by it.

With the [`jose`](https://github.com/panva/jose) library:

```js
import { createRemoteJWKSet, jwtVerify } from "jose";

const site = "https://app.example.com";
const keys = createRemoteJWKSet(new URL(`${site}/_session/jwks`));

export async function person(headers) {
  const { payload } = await jwtVerify(headers["x-session-identity"] ?? "", keys, {
    algorithms: ["ES256"],
    typ: "session-identity+jwt",
    issuer: site,
    audience: site, // or the route's audience
    requiredClaims: ["exp", "sub"],
  });
  return { id: `${payload.idp}:${payload.sub}`, groups: payload.groups };
}
```

## The email header

Some apps cannot verify a token and read a person from a plain request header. For them a site names one header ([record 0057](decisions/0057-an-unsigned-email-header.md)), off by default:

```yaml
email_header: x-auth-request-email
```

- Every allowed request of a signed-in person then carries the `email` claim in it. A public route sends none.
- A person without an email gets no header, not an empty one. So does an address that is not visible ASCII or is longer than 254 bytes.
- **An address the issuer marks `email_verified: false` is sent like any other: session does not read that claim.** If it matters, have the issuer put only verified addresses in `email`.
- **The header is not signed.** The app believes whoever can reach it, so it must be reachable only through the proxy. An app that can verify a token uses [the identity header](#the-identity-header).
- A caller's own `x-auth-request-email`, `x-forwarded-email` and the configured names are removed on every allow answer, on every site.

The proxy has to do its part. In Envoy's HTTP mode the name must be in `allowed_upstream_headers`, or **a forged header reaches the app**. nginx sets or clears only the headers its configuration names: copy the lines of [the example](../examples/nginx/nginx.conf), with your name. The API Gateway authorizer cannot serve the setting and refuses the site file.

## An app that calls an API

The app never gets the sign-in token. Give the API's path a route of mode `exchange`: session trades the session's token for one of that API's audience and puts it in `Authorization` ([design, section 7](design.md#7-per-api-tokens-rfc-8693)).
