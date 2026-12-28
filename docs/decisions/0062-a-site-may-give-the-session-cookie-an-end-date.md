# 0062. A site may give the session cookie an end date

Status: proposed, 2026-12-28. Changes, for this one attribute, the sentence of [0004](0004-browser-session-contract.md) that the cookie rules are not per site.

## Context

The session cookie has no `Max-Age`: the server decides the lifetime, and the cookie ends with the browser's own session. A browser chooses when that is. A browser on a phone may discard such a cookie when it closes a page or the application, while the session on the server is still live, and the person has to sign in again.

The counter `session_checks_total` has one reason, `login_required`, both for a request with no cookie and for a cookie whose session is gone, so the two cannot be told apart from outside.

## Decision

- A site file may set `session.persistent_cookie: true`. The default is false.
- The session cookie is then sent with `Max-Age` equal to the site's `session.max`. It is sent once, at sign-in, when the session is created, so it ends with the session's absolute lifetime.
- Nothing else changes. The server alone decides whether a session is live: idle time, maximum lifetime, logout and back-channel logout. A cookie that outlives its session is refused like any other.
- A new counter, `session_login_required_total{site,cause}`, counts the browser requests answered `login_required`: `no_cookie` (none came, or none that is well formed) and `no_session` (a cookie that names no live session). `session_checks_total` and its reasons are unchanged.

## Consequences

- With the setting, the cookie is kept on the device's disk for up to `session.max`, and a person who closes the browser stays signed in until the server ends the session. A site used on shared devices should leave it off, or keep its idle time short.
- The setting does not lengthen a session. A site whose people are sent to sign in after a pause longer than `session.idle` has to change `session.idle`.
- A browser that keeps a separate cookie store for pages opened inside another application is not helped.
- An earlier release refuses a site file that names the key, so the image moves before the site file.

## Roads not taken

| Road | Why not |
| --- | --- |
| `Max-Age` on every site | It changes what closing the browser does on sites that did not ask |
| `Max-Age` equal to the idle time, sent again on use | The cookie would have to be set on the answers of allowed requests, which a proxy does not pass to the browser in every mode |
| `Expires` beside `Max-Age` | Every current browser honours `Max-Age`, and `Expires` depends on the device's clock |
| New reasons in `session_checks_total` | Existing queries and alerts select `reason="login_required"` |
