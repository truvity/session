# 0076. `mint` waits for its key driver's socket, and a lost key store is `key_store`

Status: proposed (the deployment's review is open)
Date: 2026-12-30

## Context

With the root on a key driver over a socket, the driver is a sidecar of the `mint` pod. It listens only after its own start checks. `mint` asked at once, so on a loaded machine every attempt of a job could end with `no such file or directory`, and the sidecar, stopped with the pod, never said why it could not start.

With the key store away, session answered 503 as it should, but its log line and its counters said `store`, also when the session store was well. A person who reads them looks at the wrong system.

## Decision

| Subject | Choice |
| --- | --- |
| The minter and the socket | With `--root-key socket`, `session mint` waits until something listens on `--key-socket`, at most 30 seconds, and then goes on whatever it found. It connects and closes; it sends nothing |
| What this is not | A retry of a call at the key store. A run still makes one attempt for each ring ([0070](0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)) |
| The word | A failure to make or open a data key because the key store did not answer or refused is `key_store`, in the label `reason` of `session_checks_total` and `session_signins_total`, in the spans and in the log. `store` stays the session store's |
| How it is told apart | The seal block's refusal with the reason `key`, `root` or `denied`. When the caller's own time ended, the refusal names no port: then a call for a data key that is still running, or failed during this call, says that it was the key store |
| The log | `sign-in path refused` for a 503 also says how the call failed (`code` or `timeout`, and the word of a refusal). Never the text of an error |
| The browser | Every answer is as before |

`serve` keeps what [0070](0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md) says of its start.

## Roads not taken

| Road | Why not |
| --- | --- |
| A `startupProbe` on the key sidecar | The chart takes any driver's container. The driver images have no shell, and the chart does not know a health check of theirs. A deployment whose driver has one can put a probe in `keys.socket.mintSidecar` |
| Retries of the minter's calls | [0070](0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md): a minter makes one attempt, so that one request is one call |
| Call every failed seal or open `key_store` | The block also reads the session store for its keys |

## Consequences

- A `mint` job whose key sidecar never listens takes up to 30 seconds longer for each attempt, inside `mint.activeDeadlineSeconds`.
- Under load from several requests, a session store that hangs while a call for a data key is running, or was cancelled meanwhile, is called `key_store`.
- The store sidecar of the `mint` pod (`store.type: socket`) is not waited for.
