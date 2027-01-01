# 0083. A temporary failure of a refresh passes on the old token and pauses the session

Status: proposed
Date: 2027-01-01

Adds to the refresh of [0005](0005-tokens-per-api-and-issuers.md), [0016](0016-exchange-client-and-identity-header.md) and [0061](0061-a-site-may-refresh-the-sign-in-on-every-route.md). For a temporary failure only, it supersedes that an outage at a refresh is a 503. It narrows 0016 in one more point: a 429 with an OAuth error code is not a refusal.

## Context

A sign-in access token is refreshed from 30 seconds before it ends. Every failure of that refresh other than `invalid_grant` was a 503 for the request, although the old access token was still valid for up to 30 seconds. `Retry-After` was not read. Parallel checks shared one refresh only when it succeeded: a holder of the refresh lock that failed wrote nothing and released the lock, so each waiting check took it and asked the issuer again. A token endpoint that answered 429 or 503 was asked more, not less.

## Decision

- **A 429 is never a refusal in these calls,** whatever its body says. A refresh, an exchange and a delegated bearer exchange that are answered 429 are outages, `invalid_grant` included: no `exchange_refused`, no audit record of a refusal, no end of a session.
- **What is temporary.** A refresh that is answered with status 429 or any 5xx, or not answered (a transport error, an answer cut off, a timeout). `invalid_grant` on another 4xx ends the session as before. Every other failure keeps its answer: another refusal such as `invalid_client`, and a failure of session's own store, seal or client assertion, also an assertion that is ready only when the time of the call has ended. Only a refresh has temporary failures.
- **The request passes while the sign-in token has not ended.** The end of the access token, without the skew, by the clock of the replica that answers. The check reads the session again and goes on with it as the store holds it, with its groups and claims. A session that is gone is gone, and a read that fails is a 503. With a token that has ended, or whose end is unknown, the answer is 503. An exchange route tries the exchange with the token that is still valid; a token whose end is known and has passed is not exchanged. A token whose issuer named no lifetime, on a site with `refresh_every_route`, has the end that 0061 assumes, 5 minutes, and passes until then.
- **The end of an access token,** at the sign-in and at a refresh, is counted from before the request to the issuer, so that the stored end is never later than the real one.
- **The session pauses its refreshes.** The check that holds the refresh lock does not release it. It replaces it, on the condition of the version it holds, by a mark under the same key that says until when, and that ends then. The mark holds no secret. A check that does not get the lock reads it: while the mark lasts it neither waits nor asks the issuer for a refresh, and takes the temporary failure at once. The pause is about refreshes only: the exchange calls of an exchange route still go to the issuer during it. A mark that has ended counts as absent, also while the store still holds the item, and so does one that ends more than a second later than the longest pause from now, which a clock ahead of this one wrote. A check takes over an ended mark on the condition of the version it read. When the mark cannot be written, the lock is released as before.
- **How long.** What `Retry-After` asks for (seconds or an HTTP date), at least 1 second and at most 10; 2 seconds without a usable one.
- **A wait that ends is answered the same way.** A check that waits for another check's refresh waits at most its own exchange timeout. That limit bounds every read of the wait, and a read that it ends is the end of the wait, not a failure of the store. A write of the lock is not cut at the limit, because a write that is cut off may still arrive and leave a lock that nobody holds: its own store timeout bounds it. A check that has waited begins no such write, neither a lock nor the take-over of an ended mark, when less than 500 ms of its wait is left; its first try is always made. A lock that it learns of after the limit is released, and the wait ends. Then the session is read once more, with the store timeout. So the wait and what follows take at most the exchange timeout, one second for a write that began late enough, and one store timeout for the read, and one write more when a lock was taken too late and is released. The check passes under the same conditions as after a temporary failure; otherwise the answer is 503. It writes no mark and counts no refresh. When the caller has gone, or its deadline has ended, the answer is as before. A store that fails before the limit is a 503.
- **Per session only.** No other session is held back.
- **No new metric and no new audit record.** `session_refreshes_total` counts the calls to the issuer, a temporary failure as `error`. A check that is answered from the mark makes no call and is not counted. Refreshes that fail with `error` while no check answers 503 are requests that passed on the old token.

## Consequences

- An outage of the token endpoint, or its rate limit, is not seen by a person until the access token ends: at most the skew of 30 seconds after the refresh fell due. By the clock of the replica that answers, no request passes after that.
- Each session with a due token asks a failing issuer for a refresh once for each pause, whatever its traffic and however many replicas serve it. A replica whose clock is more than a second behind the writer's may read a mark of the longest pause as ended at its start, and then ask once itself.
- A change at the issuer (a removal, a lost group) counts when the old access token ends, as it does when the refresh succeeds late.
- The issuer may be back while a pause lasts. A session whose token has ended then answers 503 until the pause is over, at most 10 seconds.
- A 429 that names an OAuth error code no longer leaves the audit record of a refused refresh or exchange.
- The check that holds the lock is not bounded by the limit of a wait. It has the calls to the store and the issuer that a refresh had before, and after a temporary failure one write more, the mark, and one read more, the session. A store that is slow adds its time to each of them.
- A whole check reads the session once before any wait. With a store that answers quickly it takes at most 3.5 s by default, and on an exchange route of a site with `refresh_every_route` the exchange timeout twice, 4 s.
- With a slow store, one that waits on a route without an exchange takes up to two store timeouts, the exchange timeout and one second, 6 s. A lock taken too late and released, or a first try that finds an ended mark only near the limit, bring the limits to 8 s. On an exchange route the exchange comes on top, with its own exchange timeout and store calls.
- A lock can still be left that nobody holds, when a write outlasts its own store timeout and arrives all the same, or a release fails. That needs a store call to fail, and no longer follows from the limit of a wait. The lock then stays until it ends: checks of the session wait and pass on the old token, and a check after the token's end gets 503 until the lock ends.
- A write of the mark that arrives very late can meet the next holder's lock, as an unlock can today.
- A check that waits also passes when the refresh it waits for is only slow, or when the replica that held the lock has died: the lock that [0061](0061-a-site-may-refresh-the-sign-in-on-every-route.md) says answers 503 until it ends no longer does while the token has not ended.
- On an exchange route without `refresh_every_route`, the exchange timeout bounds the refresh and the exchange together. A refresh, or a wait for one, that lasts that long leaves no time for the exchange: that check is a 503. No timing is changed for it.
- During a rolling update, a replica of the earlier release takes the mark for a lock that another check holds. It waits at most its own exchange timeout, refreshes when the mark ends within that, and answers 503 otherwise.
- A caller of `core` with its own `Issuer` returns a `*core.TemporaryError` from `Refresh` to get this. Without it, nothing changes.

## Roads not taken

| Road | Why not |
| --- | --- |
| A pause for each issuer, in the process | One person's 429 would stop the refresh of everybody, and each replica would keep its own |
| Keep the 503 | A valid token is refused, and the issuer is asked again by every request while it says to stop |
| Pass until the pause ends, token or not | An outage would extend access past what the issuer gave |
| A mark in the session record | A write of the record races the idle refresh and the write of new tokens |
| A waiting check answers 503 when its wait ends | With an issuer that does not answer, the checks behind the first one end their wait before its mark is written, and a valid token is refused |
| A longer wait than the holder's call | It adds time to every such request, and an exchange route has none to give |
