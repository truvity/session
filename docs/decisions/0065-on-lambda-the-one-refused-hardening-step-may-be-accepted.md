# 0065. On AWS Lambda, the one hardening step that Lambda refuses may be accepted by a flag

Status: proposed. Amends the hardening of [0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md), which says that no flag skips a step; the rest of 0052 stands.

## Context

`session serve`, `mint` and `authorizer` harden their process before they read anything, and do not start when a step fails ([0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)). atoom measured that AWS Lambda refuses one of the steps: `prctl(PR_SET_DUMPABLE)` answers `EPERM`, and a function and its extensions run as one user, so an extension can read the function's memory. With 0052 as it is, the functions of [0012](0012-lambda.md) cannot start on Lambda. atoom's record 0085, section "Hardening on Lambda", gives every program one setting for this case, in `common/harden`.

## Decision

1. **No step is skipped.** `serve` and `authorizer` call `harden.ProcessWith` first, with the place (`place.Here`), and every step is tried in every place.
2. **Only one refusal can be accepted:** the step `dumpable`, when the error is `EPERM`, the program is on Lambda, and `--allow-memory-read-by-same-user` is given. The core limit, no debug endpoint and the memory out of swap stay required.
3. **The flag is off by default.** It is a flag of `serve` and `authorizer`, the two commands that serve on Lambda. `mint` does not have it: it is not a Lambda function ([docs/lambda.md](../lambda.md)). `lambda/functions.json` does not turn it on: the person who installs adds it to `SESSION_FLAGS`.
4. **The start says what is missing.** The start line is a warning, and names the step (`missing`, and `MISSING dumpable` at the head of `steps`).
5. **What the flag accepts, for the person who installs.** Every other process of the function, every extension included, can read what session holds: the opened keys, and also the data keys, tokens and cookies it has in memory while it serves. So the function carries only the extensions session itself names, which is the Lambda Web Adapter, at the version and digest of [`lambda/web-adapter.image`](../../lambda/web-adapter.image), in the sign-in function; the authorizer has none. No monitoring agent is added later. The flag is meant for keys that live for a short time and are made again: the signing pairs are daily generations ([0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)). Use `--root-key awskms` and `--key wrapping=awskms`, so that the root and the wrapping key never enter the process.
6. **The test meets the refusal for real.** `internal/refusedumpable` is a seccomp filter that makes the kernel answer `EPERM` to `PR_SET_DUMPABLE` and `PR_GET_DUMPABLE`. The unit tests put `serve` and `authorizer` under it, and `just test-lambda` runs both functions under it in the emulator. Nothing in session is replaced to make the refusal.

## Consequences

- session can start on Lambda, as far as tests off Lambda can show. **It has not run in a real AWS account**: the refusal is taken from atoom's measurement, and nothing else about the hardening there is proven by session.
- A function with the flag is weaker than a hardened server. An extension that someone adds, by a layer or by account-wide tooling, can read the keys and the tokens, and session cannot see or prevent it. The deployment has to control the function's layers.
- session does not refuse `--key SLOT=software` with the flag. A software key lasts long and lives in one execution environment only, and is not for Lambda ([docs/lambda.md](../lambda.md)).

## Roads not taken

| Road | Why not |
| --- | --- |
| Skip the hardening on Lambda | The other three steps work there, and a place detected wrongly would weaken a server |
| Accept the refusal without a setting when on Lambda | The person who installs has to decide that every extension may read the keys |
| Set the flag in `lambda/functions.json` | A packaging that turns it on has taken the decision for its user |
| Not run on Lambda | Rejected by atoom's record 0085: the setting is offered for keys that live for a short time |
