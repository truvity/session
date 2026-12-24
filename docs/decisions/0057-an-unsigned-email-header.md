# 0057. A site may send the person's email in a plain, unsigned header

Status: proposed
Date: 2026-12-24

This record adds to the identity header of [0005](0005-tokens-per-api-and-issuers.md) and [0016](0016-exchange-client-and-identity-header.md). It replaces neither.

## Context

session tells an app who the person is in `X-Session-Identity`, which the app verifies. Some apps cannot: they read a name from a request header and nothing else. An alert manager's interface, for example, takes the author of a silence from a header such as `X-Auth-Request-Email`. Without it such an app cannot say who did what, and the way out today is to keep a second proxy in front of it.

## Decision

- **The site file's `email_header` names one request header.** It is off by default, per site. The name starts with `x-`, is lower-case, and is not a header of the proxy or of session.
- **On every allowed request of a signed-in person** (modes `session`, `exchange` and `identity-header`, and an accepted bearer), the header carries the `email` claim. A public route sends none: no session is read there.
- **A person without an email gets no header**, never an empty one. So does an email that is not visible ASCII or is longer than 254 bytes.
- **A caller's own header is removed on every allow answer**, on public routes and on sites with the feature off too: the names `x-auth-request-email` and `x-forwarded-email` everywhere, every name that any site of the installation has configured, and the spelling of each with `_`, which some application servers read as the same header.
- **The header is not signed.** The app that reads it trusts whoever can reach it, so it must be reachable only through the proxy. An app that can verify a token uses the identity header.

## What the proxy must do

session can only say what to set and remove. The proxy does it:

- Envoy in gRPC mode does both from the answer.
- **Envoy in HTTP mode adds only the headers that `allowed_upstream_headers` names.** A configured header that is not there is neither added nor removed, so **a caller's own value reaches the app**. The same name must be in that list.
- **nginx changes only the headers its configuration names.** Every protected location sets the header from the check's answer.
- A request that the proxy does not send to the check is not cleaned by session. Remove the header at the proxy on such a route.
- The API Gateway authorizer can neither set nor remove a header: `session authorizer` refuses a site file with `email_header`.

## Consequences

- **An address the issuer marks `email_verified: false` is sent like any other.** session does not look at that claim, neither at the sign-in nor on a bearer: the value is what the issuer put in `email`. An issuer that lets a person choose an unverified address lets them choose what this header says.
- On a site of several issuers an address does not identify a person; `idp` and `sub` do.
- `X-Forwarded-Email` and `X-Auth-Request-Email` are now removed from callers' requests on every site. An installation in which something in front of session set one of them loses it.

## Roads not taken

| Road | Why not |
| --- | --- |
| Name, groups and subject headers as well | One header is what the known need asks; each more is another unsigned claim to trust |
| A header for each route | The feature is about the app, and the removal must be everywhere anyway |
| Sign the value | That is `X-Session-Identity` |
| A sidecar in front of the app that verifies the identity header and sets the plain one | It keeps the header signed up to the app's own pod, at the price of another process for each such app |
