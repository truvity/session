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

- **The sessions end first; the `jti` is claimed after.** An issuer's retry ends the sessions whatever the first try did. A refused claim (the `jti` already claimed) still answers `400` with the reason `replay`, after the sessions have ended. A claim that fails answers 503, so the issuer retries, and the retry ends nothing more.
- **Running step 2 again ends nothing the first run would not have:**
  - A logout by `sid` reaches all the sessions of the `sid`, as before. An issuer's `sid` names one session at the issuer, which a later sign-in never reuses. A later run reaches no newer session.
  - A logout by subject (a token with no `sid`) reaches only the sessions created up to its **cut**. The cut is the earlier of the time it arrives and the token's `iat` plus one minute (`LogoutSkew`). Its tombstone is written at the cut. A session whose creation time is after the cut is not deleted.
- **A tombstone never moves back.** A run writes its tombstone only if none at that time or later is there (a read, then a put on the item's version or its absence). An earlier logout run again after a later one leaves the later tombstone in place.
- `core.LogoutBy` keeps its meaning: a logout at the time it arrives. `core.LogoutUntil` takes the issue time; the handler passes the token's `iat`.

## Consequences

- A failed back-channel logout is no longer lost: the issuer's retry ends the sessions.
- `LogoutSkew` allows for an issuer's clock that runs behind session's: a session created up to one minute after `iat` is ended by a logout by subject. A session created later is not. A sign-in that started between `iat` plus the skew and the arrival of the token is no longer refused by a logout by subject, because the person signed in at the issuer after the issuer ended the subject's sessions.
- An issuer's clock that runs behind session's by more than `LogoutSkew` would make a logout by subject miss sessions opened between `iat` plus the skew and the token's arrival. That is not silent: a session a logout by subject leaves alone, when the token arrived more than `LogoutSkew` after its `iat`, is counted in `session_logout_skipped_late_total`.
- A logout writes its tombstone with a read and a conditional put, where it was one put before. The rare path pays.
- A replayed logout token, before or after its `jti` is claimed, runs step 2 again. That ends no session the first run would not have. It costs a tombstone read, a conditional put and a linearizable query before the replay is refused, where it was one claim before. Only a validly signed token of a site's issuer gets that far, and the back channel is reached from the issuer. If the path is ever reachable from outside the issuer's network, it needs a rate limit per issuer.

## Roads not taken

| Road | Why not |
| --- | --- |
| Swap the two steps and keep the tombstone at the arrival time | A replay before the claim would end the sessions the person opened after the logout (by subject) |
| Release the claim when step 2 fails | It does not cover a claim whose write had an unknown outcome |
| A two-state claim (`pending`, then `done`) | It also closes the gap, at the cost of a second item state and a third write; the bound by `iat` needs neither |
