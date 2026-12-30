# 0074. session finishes the person's own logout too

Status: proposed
Date: 2026-12-30

This record extends [0072](0072-session-finishes-the-issuers-logout-itself.md) to the person's own logout, `POST /_session/logout` of [0031](0031-logout-across-hosts.md). The order of 0031 (delete, record, revoke, answer) stays.

## Context

The person's logout read the session, deleted it, recorded `logout` and revoked the refresh token, all inside the request.

- **A store that applied the delete and lost its answer** made session answer 503. The person's retry found no session and got 200, so `logout` was never recorded and the refresh token was never revoked at the issuer.
- **A browser that went away** after the delete ended the revocation with its request.
- Neither 503 of this path left a log line or a count.

## Decision

- **A session that cannot be read is 503, as before, with a WARN line.** Nothing goes on: nothing says yet that the cookie names a session.
- **Once the session was read, the work does not end with the request.** The deletion is tried with the times of 0072 (2 minutes in all, 15 seconds a try, pauses from half a second to 10 seconds) until it is confirmed. A session that is already gone counts as deleted, because this work read it live. A try is not bounded by `StoreTimeout`.
- **Then, once each:** the audit event `logout` and the revocation of the refresh token.
- **The request waits for at most 4 seconds.** With the session deleted it has the usual answer, also when the revocation is still under way; else 503, with the cookies kept, so that the person can try again. When the store and the issuer answer, nothing changes: the same calls in the same order, and nothing runs on after the answer.
- **A request for the same session while the work runs joins it**, so nothing is recorded or revoked twice. At most 1000 of a site's people's logouts are worked on at once, apart from the issuer's limit of 0072; one more is answered 503.
- **A failure is seen.** The first failed try is a WARN line; a logout that is given up, or refused for the limit, is an ERROR line and counts in `session_logout_unfinished_total{site}`. The lines say how the store failed, never who or which session, and no text of its error.
- **A server that stops** waits for these as for the issuer's.
- A person who signs in again meanwhile has a new session, which the work does not touch.

## Consequences

- A delete whose answer is lost, or a store that is slow or away for most of the 2 minutes, no longer loses the record or the revocation.
- **What is still lost:** a logout that is given up, or under way when the process ends and not done in time. If the store had applied the delete and no try could confirm it, the record and the revocation are missing, and only the ERROR line is left.
- Requests join only on one replica. Two replicas that sign out one session at once may both record it and revoke the token, as before.
- While the deletion fails the session is still alive. A refresh in that time can rotate the refresh token, and the one that is revoked is the one read at the start.
- On AWS Lambda a function is frozen after its answer, so what is not done by then goes on only while it handles other requests.
- Go API: `core.Core.DeleteWithin`.

## Roads not taken

| Road | Why not |
| --- | --- |
| Record and revoke before the delete | A logout that then fails would be recorded as done, and its token revoked |
| Keep the run going from the person's retry alone | The retry finds no session, and nothing tells it what was there |
| Retry the load as well | Nothing says yet that the cookie names a session, and anyone can send a cookie |
| Answer 200 before the deletion is confirmed | The person would be told of a sign-out that may fail |
