# 0072. session finishes a back-channel logout itself

Status: proposed
Date: 2026-12-30

This record changes the consequence of [0053](0053-a-back-channel-logout-is-safe-to-retry.md) that a failed back-channel logout is made good by the issuer's retry. The order of 0053 (the `jti` is read, the sessions end, the `jti` is claimed) and its bound by `iat` stay.

## Context

A back-channel logout ran inside the issuer's request, with one try of at most `StoreTimeout` (1.5 seconds by default) for the end of the sessions. It was lost, and the person's session went on, in two cases:

- **The store was slow or away.** session answered 503 and left the rest to the issuer's retry. OpenID Connect Back-Channel Logout does not ask an issuer to try again, and Keycloak does not.
- **The issuer stopped waiting.** Keycloak waits 5 seconds. The end of the request canceled the store calls that were under way.

Both were seen: the second in the conformance suite on a machine whose disk stood still for some seconds, and both in a test with a slow store. session logged nothing and counted nothing.

`StoreTimeout` is short because a browser waits for a check, and a slow store is then as good as a store that is down. Nobody needs that haste for a logout that an issuer has sent and that is verified.

## Decision

- **The work on a verified logout token does not end with the request.** It goes on until the sessions have ended and the `jti` is claimed, for at most 2 minutes. A try has 15 seconds; the pauses between tries grow from half a second to 10 seconds.
- **The check of the token does not end with the request either.** It may have to fetch the issuer's keys, as for the first token after a start, and has 10 seconds. Keys that cannot be fetched are no verdict on the token: a WARN line and 503, where it was a refusal with 400, which no issuer sends again. That token is not tried again by session, because nothing says yet that it is genuine. While the keys cannot be fetched, a forged token leaves such a WARN line and no audit refusal with the reason `token`.
- **A token that is not verified yet is held for a limited number of requests.** At most 1000 of a site are checked apart from their requests. Above that the check ends with its request, so a caller must keep it open. None is refused for the number: a stranger could then push out an issuer's logouts.
- **The issuer has its answer within 4 seconds of the request**, the check of the token included: 200 or 400 when the work is done by then, else 503 while the work goes on. An issuer that tries again may do so.
- **The cut of a logout is fixed when it arrives**, for every try. A later try of a logout by subject ends no session that the first would have left alone, so a person who signs in again meanwhile stays signed in. A logout by `sid` reaches every session of the `sid`, as in 0053: that rests on the issuer never giving the `sid` to a sign-in after the logout.
- **The same token (its `jti`, `sid`, subject and `iat`) that arrives while session works on it joins that work** and gets its answer, or 503 when the 4 seconds are over first. One that arrives after it is refused as a replay, as before. At most 1000 verified tokens of a site are worked on at once; one more is answered 503 and counted as not finished.
- **A failure is seen.** A first try that fails is a WARN line, a logout that is given up is an ERROR line, and `session_logout_unfinished_total{site}` counts each one that was given up before the sessions had ended. The lines name the issuer and the error, never the person or the `sid`.
- **A server that stops** first takes no more requests, then waits for the logouts that it works on, within the 10 seconds that its shutdown has, and gives up the rest with their ERROR lines.

## Consequences

- A store that is slow, or away for most of the 2 minutes, no longer loses a logout.
- **What is still lost:** a logout during a longer outage of the store, one whose issuer's keys cannot be fetched, and one that is under way when the process ends and is not done in time. The token is not kept anywhere else: a store that is away cannot keep it. The session then ends at its idle or maximum limit, or with a refresh that the issuer refuses.
- A single read or claim of the `jti` keeps its limit of `StoreTimeout`: a store that needs longer for one call, each time, counts as down.
- An issuer that sends the same token again after a 503 can get 400 (`replay`), because session finished in the meantime. The sessions have ended.
- On AWS Lambda a function is frozen after its answer, so what is not done within the 4 seconds goes on only while the function handles other requests. There the issuer's retry counts, as before.

## Roads not taken

| Road | Why not |
| --- | --- |
| Only take the work off the issuer's request, and keep one try of `StoreTimeout` | It cures the issuer that hangs up, and not the slow store |
| A longer `StoreTimeout` | It holds for every check, and the proxy must wait longer than that |
| Keep the token in the store and let a job finish it | It needs the store that is away, and a job for what lasts two minutes |
| Answer 200 before the work is done | The issuer would hold a logout as done that may fail |

## Amendment of 2027-01-01: the time of a stop

Added after the first version of this record, and nothing above it is changed. All ports now close together within the 10 seconds, and the logouts have what is left of those 10 seconds and 3 seconds more, at least about 4 seconds with the second that giving up takes.
