# 0077. An operator rotates the data keys with `session data-keys rotate`

Status: proposed (the deployment's review is open)
Date: 2026-12-30

## Context

atoom 0.42.0, security fix, please update. A deployment updates all instances that share a store in one go. Then it rotates once on an updated instance, or it starts on a new, empty store. session had no command that rotates.

With this version a server can also refuse to seal with the reason `rotate`: the newest data key that it has used is gone from the store. Before a rotation helps, the servers must be restarted. session called such a 503 `store`.

## Decision

| Subject | Choice |
| --- | --- |
| The command | `session data-keys rotate`: every site of the installation, or the one of `--rotate-site`. It takes the flags of `serve`, in both modes of `--data-keys`, and a `--time-limit` (5 minutes) |
| What it rotates | The purposes that seal: `session-record`, `signin-record`, `exchanged`. What is sealed already still opens |
| What it leaves | `session-key` and `lookup-key`, and it says so. Their hashes are the names under which the store finds a session, and a session for a sign-out of the issuer. Under a new key no server would find a session that exists. Also the keys whose generation session names itself: the pseudonyms and `ring-entry` |
| Purposes with no key | Nothing to rotate, and none is made. A site with no data key at all is an error that names both reasons: it was never used, or the flags are not those of `serve` |
| Its answer | One line for each site and purpose, with the new generation, whether it is finished, and what stands far above. A failure does not stop the others. The exit is non-zero when one failed or is not finished. Running it again is safe |
| An update | An ordinary rolling update counts as one go. Rotate once, when the last old server is gone |
| A server that refuses with `rotate` | First look why. After an older copy of the store: do not rotate, empty the store. Otherwise restart all servers and wait until the last old one is gone, then run the command once. The ERROR line of the server, the alert, the help and the documents say this order |
| When only an empty store helps | [key-rotation.md](../key-rotation.md#rotating-the-data-keys) names the cases |
| The identity | The role of `serve`. No role gets a new right, and the role of `mint` cannot run it |
| Its rules | The command mounts a seal block of its own, which may rotate those purposes in the scope of the site and nothing else. The server's own rules still refuse `Rotate`. It looks at the store as `serve` does, and refuses one of the other mode |
| Its process | Hardened as `mint` is, because it holds data keys. On one machine it is run with `systemd-run` and the memory lock of the unit |
| The word | A 503 for this reason is `rotate` in the log and in the label `reason`, not `store`. The answer to the browser is as before |
| The refresh | Before a refresh token is used, the server proves that it can seal the session. If it cannot, the check is a 503 and the token is kept. It needs no call of its own to the store or the key store: the write that follows uses the same data keys |
| The log | The ERROR line is said at most once in 10 minutes for a site and purpose. `passed_over` and `unfinished` are WARN lines of their own. The refusal `held` cannot occur: session never asks for a generation by its number |
| The alert | `SessionDataKeyMissing`, on one sign-in that is refused for it. No other alert sees that. Refused checks are in `SessionCheckUnavailable` |
| The audit | No record. The catalogue has no action that fits: `session.signing-key` needs a kid and a state, and `session.site-erase` is another act |

## Roads not taken

| Road | Why not |
| --- | --- |
| A rotation inside the running server, over a local socket | The better form: the server that refuses knows which generation it has used, so no restart is needed first. It is a new listener with rights of its own. For the one rotation after an update, when no server refuses, a process of its own is enough |
| Rotate every purpose | It would sign everybody out, and a sign-out of the issuer would miss sessions that were made before. A new, empty store does the same without the second effect |
| A flag for the two hash purposes | The same, and easy to give by mistake |
| Rotate at each start, or on a schedule | Nothing asks for it: atoom changes a data key before its limit of use |
| A role of its own | It would need nearly every right of `serve` |
| A new action in the audit catalogue | The catalogue is a contract with the deployments, so it is a decision of its own. It would need the site, the purpose and the generation |

## Consequences

- An update that asks for a rotation is two steps: the rolling update, then the command.
- The command does not see whether a server still refuses. Until there is a way, the order above is the operator's to keep.
- A line that is not finished needs the command again, once or more. A generation far above is no such case: the operator does nothing about it.
- An installation with a site that nobody has used yet gets an error for that site, and the other sites are rotated.
- The label `reason` has a new value, `rotate`.
