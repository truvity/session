# SessionItemsSkipped

Warning. A server left out items of its store because they do not check out. Sign-ins and requests usually go on. It can wait until morning, but in an installation that never moved between key formats, find out why on that day. [Go to the steps](#4-steps).

## 1. Purpose

At the end, you know which items were skipped and why, and the alert is expected or repaired.

The alert has a label `kind`:

- `ring-entry`: an entry of a **ring**, the list of signing keys of one site and purpose. The alert fires above `monitoring.rules.skippedRingEntries` (0 by default).
- `wrap`: a wrapped **data key**, which protects stored data. None is ever expected.

The alert ends up to about 2 hours after the last item that was counted. A server that has just started is watched from about an hour after its start.

An **expected** skip is a leftover of the move to proven wraps and entries, an upgrade of older installations. See [the move](../../key-rotation.md#moving-to-proven-wraps-and-entries). Any other skipped item is unexplained: someone or something may write to the store that should not.

## 2. Preconditions

- The chart `session` made the installation.
- You may read logs and run a command in a server pod.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| A line's `state` is what the entry says of itself, and nothing proves it | Go by the `kid`, not the state |
| The same item is counted again: a ring entry once an hour, a wrap up to 4 times | The number is higher than the number of items |
| Do not revoke the expected kids after the move | A needless revocation |
| An installation that started on the defaults should skip nothing | Any line is news |

## 4. Steps

### Step 1: Read what was skipped

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=3h --tail=5000 --prefix | grep '"msg":"item skipped"'
```

Sample output:

```text
[pod/session-7c9d8b5f4-4kq2m/session] {"time":"2027-01-12T03:02:11Z","level":"WARN","msg":"item skipped","event":"EXAMPLE","site":"docs","purpose":"identity-header","kid":"EXAMPLE","state":"dropped"}
```

A line for a ring entry has a `kid`. A line for a wrap has `scope`, `generation` and `recipient` instead. This step only reads.

### Step 2: Compare the kids with what you expect

After the move, the expected kids are those that `session ring show` listed as `dropped` in stage B. A pair that was made and retired while no server ran is also reported, and its kid is in a `minted` line of `mint`:

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=mint --tail=500 | grep '^minted'
```

Kept logs of older runs may be in your log system. This step only reads.

### Step 3: Act

| What you found | Do this |
| --- | --- |
| Expected ring entries after the move | Set `monitoring.rules.skippedRingEntries` to their number, for the site that has the most. Lower it as they go, for up to about 256 days |
| A kid you cannot explain | Treat it as a possible write to your store by someone else. Check who may write the store. If a key or a role leaked, follow [a compromise](../../key-rotation.md#a-compromise) |
| `wrap` | Check who may write the store. Ask the people who run it what changed. See [signing keys](../../key-rotation.md) |

Set the value in [a values file that holds all current values](sessionsitebusy.md#step-3-add-room) and run `helm upgrade`. Roll back by setting the old number. Do not delete items from the store by hand.

## 5. Afterwards

- The alert ends up to about 2 hours after the last counted item above the limit.
- Note the kids and the time, also when they were expected.
- If you lowered or raised `skippedRingEntries`, look again in a few weeks.

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the log lines](../../../cmd/session/stage.go), [the move](../../key-rotation.md#moving-to-proven-wraps-and-entries).
