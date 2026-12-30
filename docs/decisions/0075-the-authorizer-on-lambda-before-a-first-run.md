# 0075. The authorizer on Lambda before a first run: frozen time, records, the pair at the start

Status: proposed (the deployment's review is open)
Date: 2026-12-30

## Context

session has not run on AWS Lambda. Before a first run of the authorizer beside a `session serve` in a container, on one store and one set of keys, a reading of the code found what a frozen execution environment would do differently.

- What the process keeps for a time is compared with `time.Now`, which carries a monotonic reading, and Go then compares the monotonic clock alone. A frozen environment's monotonic clock need not count the time it stood still, so a copy could live longer than its real time: a signed identity header past its `exp`, opened keys past their 15 minutes.
- The audit record of a signing key's change is sent in a goroutine that nobody waits for. A function that is frozen after its answer can lose it.
- The first request of a new environment opened the signing pair, a call on the root inside `--store-timeout`.
- The functions had no memory or timeout, and Lambda's defaults (128 MB, 3 s) do not suit.

## Decision

| Subject | Choice |
| --- | --- |
| Time on Lambda | What is kept for a time is timed by the wall clock. In session's own code the reading is stripped (`Round(0)`) on every host: the identity header's reuse, the JWKS copy and the copy of a bearer issuer's keys. atoom's seal and token blocks get a clock without the reading, on Lambda only, through the options they have |
| Audit of a ring's change | The authorizer waits for the records before its answer, and after its start, at most 1.5 s and never into the last 500 ms of the invocation. A record that is still not sent is logged, and goes on if the environment runs again. `serve` does not change |
| The pair at the start | The authorizer tries to open the pair that signs now of each wrapped ring at its cold start. It is best effort: a key store that is away, a refusal or no answer is one warning for the site, the start goes on, and the request that needs the pair tries again. One attempt, at most 5 s for all sites together, side by side. `serve` keeps [0070](0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md) |
| Memory and timeout | In `lambda/functions.json`: 512 MB for both, 8 s for the authorizer (under the 10 s an HTTP API waits), 25 s for the sign-in function. First figures, not measured |
| Rights | The functions' roles are the server's role of `session-infra`. docs/lambda.md states them, and a test holds them to the chart |

## Consequences

- A cold start of the authorizer makes the calls on the root that the first signature would have made, also in an environment that never needs one. A failed call does not end the start, and one site's fault does not end the others. But the opening can add up to 5 s, and a start that takes longer than Lambda's 10 s in total is ended by Lambda, where it was not before. The load of a site can call the root before the opening, as it did before; the 5 s do not bound that.
- A request that changes a ring is slower by the time the record takes.
- A wall clock that steps changes how long a copy lives. A step back ends the reuse of an identity header, the copy of the JWKS and the trust in an issuer's fetched keys, and does not hold the next fetch of them.
- Still on the monotonic clock: timers, among them atoom's policy loader (a policy document from AppConfig is read late by the time the environment stood still) and the sweeper of opened keys in atoom's seal block (an expired key can stay in the memory longer, unused).

## Roads not taken

| Road | Why not |
| --- | --- |
| The wall clock for atoom's blocks on every host | A process that is not frozen has no need, and the monotonic clock is not moved by a step of the wall clock |
| Send the records of a ring's change in the signature's path | The path of a signature does not wait for a transport ([0038](0038-signing-key-rotation-on-the-token-blocks-ring.md)), and `serve` would change |
| A Lambda extension that sends after the answer | An extension can read the function's memory ([0066](0066-on-lambda-the-one-refused-hardening-step-may-be-accepted.md)) |
| Provisioned concurrency to keep the cold start away | A cost for every deployment, before anybody has measured a cold start |
