# 0061. A site may refresh the sign-in on every route

Status: proposed, 2026-12-27. Adds to the refresh rule of [0005](0005-tokens-per-api-and-issuers.md) and [0016](0016-exchange-client-and-identity-header.md).

## Context

session refreshes the sign-in token only on the way to a token exchange. On a site without an exchange route nothing is asked of the issuer after the sign-in, so a person who was removed, suspended or signed out at the issuer keeps the page until the session ends, up to `session.max`. A back-channel logout ends it sooner, but it needs an issuer that sends one for that event and can reach the site.

A short `session.max` bounds it too, at the price of a new sign-in each time, which interrupts a form being filled in and requests made in the background.

## Decision

A site may set `session.refresh_every_route: true`. It is off by default.

With it, a check of a route that reads a session refreshes the sign-in token when it ends within the skew, before the policy decides. The rules of the refresh are the ones of an exchange route: a refusal of `invalid_grant`, or a sign-in without a refresh token, ends the session; any other failure is a 503 and the session stays. How soon a removed person loses access is then the lifetime the issuer gives the access token.

The refresh has one lock for each session, with the setting and without it. The check that holds it reads the session again before it asks the issuer, and the others wait for what it stores. Before this, two exchanges for two audiences could refresh at once, and an issuer that rotates refresh tokens ends the session on the second. A check waits for that lock at most the exchange timeout. A refresh that has begun is not cut short by its caller: the call to the issuer has the whole exchange timeout, and the writes after it have a time of their own. A write that fails or times out is tried again in that time, because with rotation the answer holds the only copy of the new refresh token. A check refreshes at most once, also when the new token is already due.

With the setting, an access token whose issuer names no lifetime, at sign-in or at a refresh, is taken to live 5 minutes. A lifetime has to be longer than the skew of 30 seconds, or every request refreshes.

## Consequences

- The issuer must give a refresh token and name the access token's lifetime (`expires_in`). Without a refresh token the session ends with the first access token. A session that was signed in without a named lifetime before the setting was on is not checked again until it ends.
- While the issuer does not answer, the pages of such a site answer 503 once the access token has ended.
- While the issuer is slow, a check can take longer than a proxy waits for it, the more so on an exchange route, where the exchange follows the refresh. The proxy then refuses the request, and what was refreshed is stored for the next one.
- A replica that dies during a refresh leaves the lock until it ends, and the checks of that one session answer 503 until then.
- The claims stay those of the sign-in. A change of groups takes access away only when the issuer then refuses the refresh; session's own policy does not see the new groups.
- On routes that take a bearer and on public routes nothing changes. A request already running, a stream included, is not checked again.
- The process that answers checks needs the client assertion key, also for a site with no exchange route. For `session authorizer` that is a grant on the key; an answer API Gateway has cached is not checked until it ends.
- An earlier release refuses a site file that has the setting.

## Roads not taken

| Road | Why not |
| --- | --- |
| On by default | Changes what an installation asks of its issuer, and closes its pages while the issuer is down, without anybody choosing it |
| A timer of session's own | A second lifetime to keep in step with the issuer's. The access token's lifetime is the issuer's own word, set for each client |
| A short `session.max` | A full sign-in each time |
| Take the claims of the new ID token | A second change of behaviour; it can be added on its own |
