# 0054. A sign-out page: `GET /_session/signout`, one button that makes the logout

Status: proposed
Date: 2026-12-23

This record adds one path under `/_session/`. The logout of S6 ([0004](0004-browser-session-contract.md), [0015](0015-envoy-http-mode-csrf-header-and-step-2-choices.md), [0031](0031-logout-across-hosts.md)) does not change, and neither does its CSRF rule.

## Context

The logout is a `POST` with the header `X-Requested-With: XMLHttpRequest`. An app written for session calls it. An upstream that session protects as it is, and that has no sign-out button, gives a person no way to sign out: a link is a `GET`, and a plain form cannot send the header.

## Decision

`GET /_session/signout` is a page with one button, "Sign out of this site". A link to it is what an app, or a person, uses.

- **Opening it changes nothing.** The handler reads no session, no cookie and no parameter. Everybody gets the same bytes, so the page says nothing about who is signed in. There is no `return_to`: where the browser ends up is what the logout already decides.
- **The button makes the existing `POST /_session/logout`** from script, with the CSRF header, and follows the `logout_url` of the answer. So the session's own issuer, the revocation, the end-session, the cookies and the audit record are those of the logout. With no live session it does what the logout does then (0031).
- **One script, by hash.** The CSP is that of the sign-in page with `script-src 'sha256-…'` for this one script and `connect-src 'self'`. No inline script without the hash, and no script from elsewhere. It keeps `frame-ancestors 'none'` and `form-action 'none'`.
- **Not stored, no referrer.** `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, as the sign-in page. The script's one request asks for the policy `same-origin`, so that the browser sends the site's `Origin`.
- **One look** with the sign-in page, in light and dark. A refused or failed logout is said on the page, in a live region, and the button works again.
- A site of several issuers has the same page. A site whose issuers are all verify-only has none (404), as it has no sign-in page.
- A `GET` of the page is not audited, as a `GET` of the sign-in page is not. The logout is.

## Threat model

| Threat | Answer |
| --- | --- |
| Another site links or redirects a person to the page | The page shows and does nothing until the person presses the button |
| Another site frames the page over its own content (clickjacking) | `frame-ancestors 'none'` |
| Another site posts to the logout | Refused as before: the header, `Sec-Fetch-Site` and `Origin` |
| An open redirect | The page takes no parameter. The address the script follows is the answer of the site's own logout |

## Consequences

- A contract that changes ([AGENTS.md](../../AGENTS.md)): one more path under `/_session/`. A host that routes the whole prefix, as the examples and the generator do, needs no change. No flag, key, setting of the site file, or audit action.
- The page needs JavaScript and says so without it.
- The conformance suite gets a scenario that opens the page, sees the session alive, presses the button and lands at the issuer's sign-in.

## Roads not taken

| Road | Why not |
| --- | --- |
| A `GET` that signs out | Any page could sign a person out with an image or a link, and a browser that prefetches would too |
| A plain form, with the logout accepting a same-origin form without the header | It weakens the CSRF rule of the logout for a page that can send the header with a few lines of script |
| A script of its own at a path, `script-src 'self'` | It allows any script the site's host serves, the upstream's among them. A hash allows one |
| Show who is signed in | The page would read the session and differ for each visitor. `/_session/whoami` answers that |
