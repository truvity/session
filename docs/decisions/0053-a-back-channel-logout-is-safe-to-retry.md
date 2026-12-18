# 0053. A back-channel logout is safe to retry: the sessions end first, the jti is claimed after

Status: proposed
Date: 2026-12-18

This record changes the order of the back-channel logout of [0010](0010-logout-pointer-items.md) and [0031](0031-logout-across-hosts.md), and bounds a logout by subject by the token's `iat`. The tombstones of 0010 stay; they are now never moved back.

## Context

A back-channel logout did two writes in this order:

1. claim the logout token's `jti` once (put if absent);
2. end the sessions of the `sid` or the subject: write the tombstone, find the sessions by their index entry, delete them.

If the claim was written but the request still failed, the issuer's retry of the same token was refused as a replay. The sessions were then never ended. Two cases lead there:

- step 2 fails after step 1 succeeded (the store refuses or times out), and session answers 503;
- step 1's write has an unknown outcome. atoom's DynamoDB store from 0.21.0 reports such a write as `unavailable` (reason `engine`): the write may have been applied. session answers 503, and the retry finds the `jti` claimed.

Swapping the two steps alone is not safe. Step 2 writes the tombstone at the time the logout arrives, and a logout by subject deletes every session of the subject. A logout token replayed before its `jti` is claimed would then end sessions that the person opened after the logout.

## Decision

- **The sessions end first; the `jti` is claimed after.** An issuer's retry ends the sessions whatever the first try did. A claim that fails answers 503, so the issuer retries.
- **The `jti` is read first.** A linearizable read of the claim comes before the sessions are ended. A claim that is there answers `400` with the reason `replay`, and nothing is ended. That is safe for every token: the claim is written only after the sessions have ended, so its presence proves they did, and a claim whose write had an unknown outcome landed after they had. Only first arrivals that run at once can both end the sessions, which is harmless. Without the read, a replay of a token whose `iat` is in the future would take its arrival as its cut each time and end the sessions opened after the logout.
- **The audit records the logout when it ends sessions**, before the claim, so a claim that then fails still leaves the logout in the trail. A logout that ends none is recorded after its claim; a replay records only the refusal. The record is at least once, not exactly once: a first try that ends sessions and then fails to claim is recorded, and its retry, which ends none and then claims, is recorded again; so are two first arrivals that run at once.
- **An `iat` before 1970 or after the token's `exp` is refused, and so is a token with no `exp`** (the claim outlives `exp`, so a replay meets the claim until the verifier refuses it as expired). One in the future is an issuer's clock that runs ahead: the logout is taken as issued at its arrival, so that issuer's logouts still end the sessions, and it is logged and counted in `session_logout_iat_ahead_total`. Refusing it would answer `400` to every logout of that issuer, which an issuer does not retry. One older than ten minutes is logged.
- **Running step 2 again never ends a session begun after the logout was issued:**
  - A logout by `sid` reaches all the sessions of the `sid`, as before. This rests on the issuer's contract: a sign-in completed after a logout never carries the `sid` that logout names. sluis meets it: it gives every sign-in at a client a `sid` of its own, so it may end one sign-in's session while the person's session at sluis goes on. Keycloak meets it if it sends a logout by `sid` only when its session is over, since every sign-in in one Keycloak session carries the same `sid`; that is still to be confirmed.
  - A logout by subject (a token with no `sid`) reaches only the sessions **whose sign-in began** up to its **cut**. The cut is the earlier of the time it arrives and the token's `iat` plus one minute (`LogoutSkew`). Its tombstone is written at the cut. A run that comes again (a retry after a failed try, since a replay is refused at the read) never ends a session whose sign-in began after `iat` plus one minute. Within that minute a later run's cut can be later than the first run's, so it can end a session begun between the two. That bound holds for one token. An issuer that mints a new token for each attempt, with a new `jti` and `iat` (sluis from its decision 0060 does), sends a new logout each time: a later attempt by subject can end a session whose sign-in began between the attempts, such as a person who signed out and back in while the delivery was backing off. That errs toward ending a session, and it is rare, because such an issuer sends a `sid` when it has one. No field of a logout by subject stays the same across re-minted attempts, so session does not try to tell them apart.
  - Each session keeps the time its sign-in began (`started`, in the sealed record). The logout compares that time with its cut, the same boundary as the sign-in's own tombstone check ([0010](0010-logout-pointer-items.md)), which refuses a session whose sign-in began at or before a tombstone. A sign-in in flight is therefore either refused at its check or ended by the logout, whichever of the two writes comes first. A session without `started` (made by an earlier release) or that does not open is ended.
- **A tombstone never moves back.** A run writes its tombstone only if none at that time or later is there (a read, then a put on the item's version or its absence). An earlier logout run again after a later one leaves the later tombstone in place.
- `core.LogoutBy` keeps its meaning: a logout at the time it arrives. `core.LogoutUntil` takes the issue time; the handler passes the token's `iat`.

## Consequences

- A failed back-channel logout is no longer lost: the issuer's retry ends the sessions.
- `LogoutSkew` allows for an issuer's clock that runs behind session's: a session whose sign-in began up to one minute after `iat` is ended by a logout by subject. One begun later is not. A sign-in that started between `iat` plus the skew and the arrival of the token is no longer refused by a logout by subject, because the person signed in at the issuer after the issuer ended the subject's sessions.
- An issuer's clock that runs behind session's by more than `LogoutSkew` would make a logout by subject miss sessions opened between `iat` plus the skew and the token's arrival. That is not silent: a session a logout by subject leaves alone because its sign-in began after the cut and before the token arrived, when the token arrived more than `LogoutSkew` after its `iat`, is counted in `session_logout_skipped_late_total`. The counter does not tell such a clock from a person who signed in again before a late delivery, which it rightly leaves alone: it is a signal to look at the issuer, not an alarm by itself.
- A logout by subject now opens each of the subject's sessions to read when its sign-in began: the back channel becomes a reader of the session-record seal key. It is the same key and purpose as every load of a session, and the key service is reached only when the data key is not cached, so no key, grant or permission is added. The cost grows with the subject's number of sessions. A session that does not open, as in an outage of the key service, is ended: the logout fails closed.
- A logout writes its tombstone with a read and a conditional put, where it was one put before. The rare path pays.
- A replayed logout token whose `jti` is claimed costs one linearizable read and ends nothing. A first try costs that read, a tombstone read, a conditional put, a linearizable query and the claim. A token claimed by a release before this one, whose try then failed, stays refused: its sessions are not ended by the retry, as before. Only a validly signed token of a site's issuer gets that far, and the back channel is reached from the issuer. If the path is ever reachable from outside the issuer's network, it needs a rate limit per issuer.

## Roads not taken

| Road | Why not |
| --- | --- |
| Swap the two steps and keep the tombstone at the arrival time | A replay before the claim would end the sessions the person opened after the logout (by subject) |
| Release the claim when step 2 fails | It does not cover a claim whose write had an unknown outcome |
| A two-state claim (`pending`, then `done`) | It also closes the gap, at the cost of a second item state and a third write; the bound by `iat` needs neither |
