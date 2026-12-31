# 0078. The authorizer reads a due policy before it decides

Status: proposed (the deployment's review is open)
Date: 2026-12-31

## Context

[0075](0075-the-authorizer-on-lambda-before-a-first-run.md) left the refresh of a policy document on a timer, which does not advance while a Lambda function is frozen: a rarely run authorizer decided by an old document for long after a new one was deployed. 0075 calls it the timer of atoom's policy loader; it is that of session's own engine ([0021](0021-atoom-policy-loader-and-seal-block.md)).

atoom 0.43.0 counts frozen time in several places. Its seal and token blocks do so for the opened keys and pairs, but not for every limit they have.

## Decision

| Subject | Choice |
| --- | --- |
| When the authorizer reads | Before a check, when the source's `poll_after` (else 30 s) has passed since the last read began. On Lambda the engine gets the wall clock alone, which counts the frozen time. The timer stays |
| How long a check waits for the document | At most 1.5 s, and never into the last 500 ms of the invocation; a wait for a read of the timer included. This bounds the read, not the compiling of a new document after it |
| A read that fails | The set in force stays. A read that did not reach the document is not made again before 30 s, or `poll_after` if longer |
| `serve` | Does not change |
| The wall clock of the blocks on Lambda | Stays: the seal block's notice of an untrusted item and the retry waits of the token block still go by the monotonic clock |

## Consequences

- A check can be slower by up to 1.5 s, and by the compiling, when AppConfig is slow. It is not refused for it. Mostly this is once in the time between two reads.
- Not always: the function can freeze in the middle of a read of the timer. That read blocks other reads until it ends, and its 10 s limit counts only running time. Until then each check waits up to 1.5 s and decides by the set in force.
- A source that always takes longer than 1.5 s is read only by the timer.

## Roads not taken

| Road | Why not |
| --- | --- |
| atoom's `policy.Loader` with `ReloadIfDue` in place of session's engine | It replaces the engine, which serves every host, for a need of one |
| A read in the background, with the check decided by the old set | Lambda freezes the process after the answer, so the read may not finish, and the check still decides by the old set |
| Refuse when a due document cannot be read | An outage of AppConfig would become an outage of every site; today the set in force stays |
