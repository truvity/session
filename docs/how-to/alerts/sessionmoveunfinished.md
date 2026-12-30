# SessionMoveUnfinished

Warning. For 3 days the installation has run in a stage of an upgrade that it should have left. Nothing is broken. It can wait until morning, but plan the next stage: until the move is done, the security fix of that upgrade is not fully in effect. [Go to the steps](#4-steps).

## 1. Purpose

At the end, `keys.wraps` and `keys.entries` are back on their defaults, `proven`.

The **move** is an upgrade of older installations from the first form of key wraps to proven wraps and entries, in stages A, B and C. A new installation has nothing to do. The stages and their rules are in [the move](../../key-rotation.md#moving-to-proven-wraps-and-entries). Read it before you change a value.

## 2. Preconditions

- The chart `session` made the installation.
- You may read logs and change the values of the release.
- You can stop the service for a short time, for stage B.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| Going from stage A to the defaults in one step loses sessions and revocations | The order is A, B, C, never a jump |
| An earlier release must never run after stage B | Sessions lost or brought back |
| Stage B needs a stop: processes of A and B must not run side by side | A rolling update in B breaks |
| Stage B signs everybody in again once | People complain |
| A manual scale is reverted under GitOps | Use `replicaCount: 0` in the values |

## 4. Steps

### Step 1: Find the stage

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --tail=-1 | grep 'the move is not finished'
helm -n NAMESPACE get values RELEASE
```

Sample output of the first:

```text
{"time":"2027-01-12T03:02:11Z","level":"WARN","msg":"the move is not finished: follow docs/key-rotation.md to the defaults","wraps":"first-form","entries":"unproven"}
```

| `wraps` | `entries` | Stage |
| --- | --- | --- |
| `first-form` | `unproven` | A |
| `proven` | `unproven` | B |
| `proven` | `proven` | Done. The alert ends |

If the log was rotated, the values show the same two settings. This step only reads.

### Step 2: Do the next stage

Follow the stages in [the move](../../key-rotation.md#moving-to-proven-wraps-and-entries). With the chart:

- **A to B** needs a short stop. Suspend the CronJob, stop the service with `replicaCount: 0`, upgrade with `keys.wraps: proven`, `keys.entries: unproven` and the replicas back, run one `mint` Job, then resume the CronJob.
- **B to C** is `keys.entries: proven`, at least 10 minutes after B, as a rolling update. Before it, keep the kids that `session ring show` lists as `dropped`: see [SessionItemsSkipped](sessionitemsskipped.md).

The commands to suspend and resume are:

```sh
kubectl -n NAMESPACE patch cronjob NAME-mint -p '{"spec":{"suspend":true}}'
kubectl -n NAMESPACE patch cronjob NAME-mint -p '{"spec":{"suspend":false}}'
```

To roll back, follow "Going back" in the move. Stage A can go back to the earlier release. After stage B there is no way to an earlier release.

### Step 3: Check

`session ring show` (the whole command is in `helm get notes RELEASE -n NAMESPACE`) shows the day's pair `active` with `yes` under `SIGNS`. A sign-in works, and your app accepts the identity header.

## 5. Afterwards

- The alert ends a few minutes after the servers run on the defaults.
- Tell whoever watches KMS call counts: they rise in the move.
- Set `monitoring.rules.skippedRingEntries` as [SessionItemsSkipped](sessionitemsskipped.md) says.

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the warning](../../../cmd/session/stage.go), [the move](../../key-rotation.md#moving-to-proven-wraps-and-entries).
