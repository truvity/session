# 0070. A start waits for a key store that is temporarily not available

Status: proposed (the deployment's review is open)
Date: 2026-12-30

## Context

`session serve` needs its key store when it starts: the wrapping key to open the data keys, and the root to open the signing pairs. A cloud KMS can throttle or be out of reach for a moment, and a self-hosted key service can be sealed or without a leader after a restart of the machine it shares with session. Until now a start made one attempt, and what came of a store that was away depended on which key met it. Each row was seen in a test on the KMS double, before this change:

| What was away | What the start did |
| --- | --- |
| The wrapping key, one site | It ended: `no site can be served` |
| The wrapping key, for one of two sites | It served the other site. The first one answered 503 `site_unavailable` until somebody restarted the service, and `/healthz` answered 200 |
| The root, first start after `session mint` | It ended, and said to run `session mint`, which had run |
| The root, any later start | It started, `/healthz` answered 200, and every signature failed until the root was back |

The kind of a failure is known only at the key port. The driver for a cloud KMS and the one for a self-hosted key service answer `unavailable` or `deadline_exceeded` for a store that throttles, fails inside, is sealed or is not reached, and `permission_denied`, `not_found`, `failed_precondition` or `invalid_argument` for a refusal. A card's driver answers `resource_exhausted` with the reason `busy`, and `failed_precondition` with the reason `locked`. The `seal` and `token` blocks above the port turn an access denial into `unavailable` too, so an error of a block does not say whether another attempt can help.

## Decision

| Subject | Choice |
| --- | --- |
| Who waits | `session serve`, during its start. `mint` keeps its one attempt, and `ring`, `site erase` and the authorizer make one attempt as before |
| What is temporary | At the key port: `unavailable`, `deadline_exceeded`, `resource_exhausted` with the reason `busy`, `failed_precondition` with the reason `locked`. Nothing else |
| What is final | Every other refusal, at once and with the result it had before. So are two cases that the driver for a cloud KMS does not tell apart from a refusal: `KeyUnavailableException`, which it answers as it answers a disabled key, and a failure of the service that gives it its credentials, which is `internal` |
| How long | An attempt begins at most 2 minutes after the start began. The pauses are 1, 2, 4, 8 and then 15 seconds, each longer by up to a quarter at random. A call of the key port that gets no answer ends after 10 seconds |
| How many calls | At most 12 attempts for the whole start, whatever the number of sites, and one failed call in each: after it, the attempt asks the store nothing more |
| Signing pairs | A start opens the pair that signs now of each wrapped ring, by a signature that it discards. This is one `Decrypt` for each ring, which the first signature would have made |
| Several sites | The whole start waits, and listens on nothing. A site that is loaded is not loaded again. At the limit the start ends with an exit code other than 0: no site starts without its keys. This amends D4 of [0039](0039-several-sites-as-tenants-of-one-installation.md) for a key store that is not available, and for nothing else: a site that is refused is not served while the others are |
| What it says | At each pause a warning with the site, the call, the purpose, the kind and the pause. At the limit an error with the same facts. Never the text of a driver |
| Stop | SIGTERM ends the wait at once, with the exit code 0 |
| Probes | `/healthz` does not answer before the start is complete. The chart's startup probe allows 150 seconds, so the wait fits in it, and the chart does not change |
| AWS Lambda | No wait: one attempt, and a store that is not available ends the start. A cold start has seconds, a caller waits for it, and Lambda starts the function again |
| A flag | None. Nobody has needed another limit, and a start-up flag is a contract with the deployments |

## Consequences

- After a power cut or during a short outage of the key store, a service comes up without a person and without a restart loop.
- An installation of several sites no longer starts when the store is away for one of them: it waits, and then ends. Before, it served the other sites.
- A root that refuses is now seen, and logged, at the start and not at the first signature. The start does not end for it when the generations are in use, as before.
- A start makes one `Decrypt` for each ring earlier than before, also for a ring that nobody uses in that hour.
- While the service runs, nothing changes. Opened data keys and pairs stay in memory for up to 15 minutes. After that, a request that needs a key gets 503 until the store is back, and the service recovers by itself.
- The wait for PostgreSQL, up to 1 minute, counts in the 2 minutes.

## Roads not taken

| Road | Why not |
| --- | --- |
| Restarts by the platform alone | They heal only a start that ends. Two of the four rows above did not end |
| Try again whatever failed | A wrong key policy would look like an outage for 2 minutes, and fill the audit log of the KMS |
| Read the error of the blocks | They answer an access denial as `unavailable` |
| Serve the sites that are ready and load the rest later | A running service would then load sites, which nothing does today, for an outage that a start can wait out |
| Answer `/healthz` with 503 during the wait | The chart's liveness probe reads the same path. A startup probe already says what is needed |
| A wait without a limit | A wrong address looks like an outage. An ended start is seen by whoever watches restarts |
