# 0063. Error answers are problem+json, and a 503 says when to try again

Status: proposed, 2026-12-29. Adds to [0004](0004-browser-session-contract.md), whose 401 body keeps its members.

## Context

session answered an error with `{"error": "<word>"}` as `application/json`, and a 503 with no hint of when to try again. RFC 9457 is the usual shape of an HTTP API's error.

## Decision

- An error answer of the check, and of the paths a site's own pages call (`/_session/whoami`, `/_session/logout`, `/_session/jwks`), is `application/problem+json` with `type` `about:blank`, `title` (the status phrase), `status`, and the members of before: `error`, and `login_url` where there was one.
- A 503 of these carries `Retry-After: 5`.
- The back-channel logout keeps the answers of its protocol. Pages (`text/html`, `text/plain`) are unchanged.

## Consequences

- A client that reads `error` or `login_url` keeps working. A client that requires the content type `application/json`, or that decodes the body into a map of strings only (`status` is a number), has to change.
- The nginx example reads `Retry-After` from the check's `X-Session-Retry-After`.
- Envoy in HTTP mode treats a 503 of the check as its own error and drops the headers and body: a client behind it gets neither. gRPC mode passes both.
- A host no site serves, or a site not served, answers `whoami`, `logout` and `jwks` the same way; its other sign-in paths stay text.

## Roads not taken

| Road | Why not |
| --- | --- |
| A `type` URI for each error | There is no page to point at, and `error` already names the case |
| The shape chosen by the request's `Accept` | Two shapes to test, and the members a client reads are the same |
| `detail` with the cause | An answer names no internal detail |
