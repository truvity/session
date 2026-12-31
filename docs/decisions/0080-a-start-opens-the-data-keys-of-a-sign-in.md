# 0080. A start opens the data keys of a sign-in

Status: proposed (the deployment's review is open)
Date: 2026-12-31

## Context

A `serve` that was restarted, and then lost its key store before its first sign-in, answered every sign-in with 503.

The signing pairs were not the reason: a start of `serve` opens the pair of the day of each ring ([0070](0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)). The data keys were. The `seal` block makes or opens a data key at its first use, and a sign-in is the first use of five of them: the keys of the sign-in record and of the session record, the two keyed hashes of store keys, and the month's pseudonym key of the audit records. Both places of the data keys, `wrapped` and `under-root`, behaved so on the KMS double.

## Decision

| Subject | Choice |
| --- | --- |
| Who | `session serve`, for each site that people sign in at. The sign-in function on Lambda is `serve` too. The authorizer takes no sign-in and does not change |
| What | The five data keys above, each used once on a value that is thrown away. The key of the exchanged tokens is not opened: a sign-in does not exchange |
| When | After the check that each ring has an active generation, so only a server that is going to serve makes a key, and before it listens |
| A failure | One warning for the site, `a data key of a sign-in is not opened at the start`, and the start goes on. The first failed key ends the site's opening. No wait and no new attempt: the request that needs the key opens it, as before |
| How long | At most 5 seconds for all sites together, side by side |
| A flag | None |

## Consequences

- After a good start a sign-in makes no call on the key store for 15 minutes, the time an opened key or pair stays in memory. A store that is away longer still ends sign-ins: this covers a restart next to a short outage, not an outage.
- A start makes 5 more calls on the key for each such site, or 10 where the store has no data keys yet under the root. They are the calls that the first sign-in made. A server that takes no sign-in in its first 15 minutes made none of them before.
- A data key that does not exist yet is made at the start and not at the first sign-in.
- The server listens later by the time of these calls, at most 5 seconds. The startup probe of the chart still holds the wait of 0070 and this.
- What a sign-in still needs from the key store: the pair of a new day (the first signature after 00:00 UTC), the pseudonym key of a new month, a data key after `session data-keys rotate`, and every signature of a site on an anchor key.

## Roads not taken

| Road | Why not |
| --- | --- |
| Open them inside the wait of 0070 | A refusal or a fault of one data key would delay or end a start that serves signed-in people well |
| Keep keys in memory longer than 15 minutes | It is the bound on how long a key outlives its removal |
| Open again before the 15 minutes end, so that a sign-in works through a longer outage | Calls on the key for ever from every idle server, and the same bound would be gone |
| Open the data keys of the authorizer too | A check opens a session record; it takes no sign-in, and its start has 10 seconds on Lambda. Not looked at here |
