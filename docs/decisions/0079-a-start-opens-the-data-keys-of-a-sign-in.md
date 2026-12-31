# 0079. A start opens the data keys of a sign-in

Status: proposed (the deployment's review is open)
Date: 2026-12-31

## Context

A `serve` that was restarted, and then lost its key store before its first sign-in, answered every sign-in with 503.

The signing pairs were not the reason: a start of `serve` opens the pair of the day of each ring ([0070](0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)). The data keys were. The `seal` block makes or opens a data key at its first use, and a sign-in is the first use of five of them: the keys of the sign-in record and of the session record, the two keyed hashes of store keys, and the month's pseudonym key of the audit records. Both places of the data keys, `wrapped` and `under-root`, behaved so on the KMS double.

## Decision

| Subject | Choice |
| --- | --- |
| Who | `session serve`, for each site that people sign in at. The sign-in function on Lambda is `serve` too. The authorizer takes no sign-in and does not change |
| What | The five data keys above, each used once on a value that is thrown away, the five side by side. The key of the exchanged tokens is not opened: a sign-in does not exchange |
| When | After the check that each ring has an active generation, so only a server that is going to serve makes a key, and before it listens |
| A failure | One warning for the site, `a data key of a sign-in is not opened at the start`, and the start goes on. It names each key that failed. No wait and no new attempt: the request that needs the key opens it, as before. The opening of an existing key that the limit left goes on in the `seal` block for up to 20 seconds, and its key is kept. The making of a new key ends with the limit |
| How long | At most 5 seconds for all sites together, side by side |
| A flag | None |

## Consequences

- After a start without that warning a sign-in makes no call on the key store for 15 minutes, the time an opened key or pair stays in memory, with the exceptions below. A store that is away longer still ends sign-ins: this covers a restart next to a short outage, not an outage.
- A start makes more calls on the key for each such site, counted on the KMS double: with wrapped data keys (the default) 10 `DeriveSharedSecret`, or 5 where the store has no data keys yet; with the data keys under the root 5 `Decrypt`, or 10 where there are none yet (`GenerateDataKey` and `Decrypt` for each). They are the calls that the first sign-in made. A server that takes no sign-in in its first 15 minutes made none of them before.
- A key store that is away is asked for five keys for each site, not once, and the AWS SDK sends a failed call up to 3 times.
- A data key that does not exist yet is made at the start and not at the first sign-in.
- The server listens later by the time of these calls, at most 5 seconds. The startup probe of the chart still holds the wait of 0070 and this.
- What a sign-in still needs from the key store: the pair of a new day (the first signature after 00:00 UTC), the pseudonym key of a new month, a data key after `session data-keys rotate`, and every signature of a site on an anchor key.

- A key store that hangs, and does not refuse, can hold up sign-ins for a short time after the server listens: a request that needs a key joins the opening that still runs, so it waits for an answer that does not come. In a test with a store that hung during the start and was back when the server listened, sign-ins answered 503 for 15 more seconds, and then worked. A request that sends the hanging call itself had the same effect before this change. What is new is that a start can do it.

## Roads not taken

| Road | Why not |
| --- | --- |
| Open the five one after another, and stop at the first failure | A store that is away was asked once for a site, but with a slow store the 5 seconds ended with some keys open and some not asked for: `/_session/login` then answered 302 and the callback 503 with the reason `audit` |
| Open them inside the wait of 0070 | A refusal or a fault of one data key would delay or end a start that serves signed-in people well |
| Keep keys in memory longer than 15 minutes | It is the bound on how long a key outlives its removal |
| Open again before the 15 minutes end, so that a sign-in works through a longer outage | Calls on the key for ever from every idle server, and the same bound would be gone |
| Open the data keys of the authorizer too | A check opens a session record; it takes no sign-in, and its start has 10 seconds on Lambda. Not looked at here |
