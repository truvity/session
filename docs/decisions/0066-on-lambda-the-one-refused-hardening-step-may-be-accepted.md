# 0066. On AWS Lambda, the one hardening step that Lambda refuses may be accepted by a flag

Status: proposed. Amends the hardening of [0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md), which says that no flag skips a step; the rest of 0052 stands.

## Context

`session serve`, `mint` and `authorizer` harden their process before they read anything, and do not start when a step fails ([0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)). atoom measured that AWS Lambda refuses one of the steps: `prctl(PR_SET_DUMPABLE)` answers `EPERM`, and a function and its extensions run as one user, so an extension can read the function's memory. With 0052 as it is, the functions of [0012](0012-lambda.md) cannot start on Lambda. atoom's record 0085, section "Hardening on Lambda", gives every program one setting for this case, in `common/harden`.

## Decision

1. **No step is skipped.** `serve` and `authorizer` call `harden.ProcessWith` first, with the place (`place.Here`), and every step is tried in every place.
2. **Only one refusal can be accepted:** the step `dumpable`, when the error is `EPERM`, the program is on Lambda, and `--allow-memory-read-by-same-user` is given. The core limit, no debug endpoint and the memory out of swap stay required.
3. **The flag is off by default.** It is a flag of `serve` and `authorizer`, the two commands that serve on Lambda. `mint`, `ring` and `site erase` take the service's flags as they are, so they accept it and ignore it; `mint` hardens as before and none of the three serves on Lambda. `lambda/functions.json` does not turn it on: the person who installs adds it to `SESSION_FLAGS`.
4. **The start says what is missing.** The start line is a warning, and names the step (`missing`, and `MISSING dumpable` at the head of `steps`).
5. **What the flag accepts, for the person who installs.** Every other process of the function, every extension included, can read what session holds: the opened keys, and also the data keys, tokens and cookies it has in memory while it serves. An extension also has the function's execution role (AWS Lambda's extensions documentation), so it can make the same KMS and store calls itself: KMS keeps key material from being copied, not from being used. The control is the list of layers together with a role that has the least privilege. So the function carries only the extensions session itself names, which is the Lambda Web Adapter, at the version and digest of [`lambda/web-adapter.image`](../../lambda/web-adapter.image), in the sign-in function; the authorizer has none. No monitoring agent is added later. The flag is meant for keys that live for a short time and are made again: the signing pairs are daily generations ([0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)). Use `--root-key awskms` and `--key wrapping=awskms`, so that the root and the wrapping key never enter the process.
6. **No software key without the step.** When the step was in fact accepted and any key slot resolves to the software driver, by `--key` or by default, the start is refused before a key is opened: atoom's guidance is that a program whose keys last long does not offer the setting. The lab root of [0065](0065-the-lab-root-on-a-developers-local-run.md) is a file of that driver and is refused in the same way, although it cannot occur there: it needs the store in memory, which is refused on Lambda. Where the step works, nothing changes. A key on a driver over `--key-socket` is in that driver's process, which session cannot judge: do not put a long-lived software key behind it on Lambda.
7. **The test meets the refusal for real.** `internal/refusedumpable` is a seccomp filter that makes the kernel answer `EPERM` to `PR_SET_DUMPABLE` and `PR_GET_DUMPABLE`. The unit tests put `serve` and `authorizer` under it, and `just test-lambda` runs both functions under it in the emulator. Nothing in session is replaced to make the refusal.

## Consequences

- session can start on Lambda, as far as tests off Lambda can show. **It has not run in a real AWS account**: the refusal is taken from atoom's measurement, and nothing else about the hardening there is proven by session.
- A function with the flag is weaker than a hardened server. An extension that someone adds, by a layer or by account-wide tooling, can read the keys and the tokens and can use the function's role, and session cannot see or prevent it. The deployment has to control the function's layers and keep the role's rights to what session needs.
- A deployment with the flag names every key slot on AWS KMS or on a driver over a socket.

## Roads not taken

| Road | Why not |
| --- | --- |
| Skip the hardening on Lambda | The other three steps work there, and a place detected wrongly would weaken a server |
| Accept the refusal without a setting when on Lambda | The person who installs has to decide that every extension may read the keys |
| Set the flag in `lambda/functions.json` | A packaging that turns it on has taken the decision for its user |
| Not run on Lambda | Rejected by atoom's record 0085: the setting is offered for keys that live for a short time |
