# SessionMintNotSucceeding

Critical, but nothing is broken yet in a running installation. The job that makes the signing keys has not succeeded for too long. With the default settings you have at least 16 hours only when the alert has just begun because the last success is too old. When the series is missing, or the alert is hours old, it can be much less. Repair it today. Before you leave it until morning, check in step 1 how much time is left. [Go to the steps](#4-steps).

## 1. Purpose

At the end, the CronJob of `session mint` has succeeded again, by its own schedule.

- `session mint` makes the **signing pairs**: the key pairs that session signs with, one for each day (UTC).
- The chart runs it as the CronJob `NAME-mint`, by default at minute 17 of every hour.

The alert says that the CronJob has had no successful run for `monitoring.rules.mint.maxAgeHours` (6 by default), or that kube-state-metrics has no series of it. kube-state-metrics is the add-on that turns Kubernetes objects into metrics.

Pairs are made a day ahead. The last ones end between 23 and 47 hours after the last successful run. After that, sign-in and every request that needs a signature fail, and a server that restarts does not start. With a `maxAgeHours` above 6, less time is left.

## 2. Preconditions

- The chart `session` made the installation.
- You may read pods, logs, Jobs and CronJobs in the namespace of session, create a Job there, and run a command in a server pod.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise. `helm get notes RELEASE -n NAMESPACE` prints commands with your names.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| A run by hand ends the alert, also when the CronJob is still broken or suspended | The alert comes back only after `maxAgeHours` |
| A new installation whose `mint` never succeeded has no pairs at all | The servers do not start, and [SessionDown](sessiondown.md) fires too. Do the steps now |
| kube-state-metrics is missing or has another `namespace` label | The CronJob is healthy, but the alert fires all the time |
| A restart of the servers makes no pair | After the pairs ended, the restarted server does not start |
| `mint` does not repair a store that was emptied, replaced or restored from a copy. Do not run it by hand while a server runs: follow [when the store is lost](../../choose-installation.md#when-the-store-is-lost) | New pairs appear, sign-in can work, and the next pod that starts may refuse |

## 4. Steps

### Step 1: How much time is left

Run `session ring show` with the server's flags. Take the whole command from `helm get notes RELEASE -n NAMESPACE`, under "The signing keys, from inside a server pod". It starts so:

```sh
kubectl -n NAMESPACE exec deploy/NAME -c session -- session ring show ...
```

Sample output:

```text
PURPOSE          SLOT  GENERATION  STATE          SINCE                 SIGNS  KID
identity-header  -     20437       active         2027-01-12T00:00:00Z  yes    EXAMPLE
identity-header  -     20438       pre_published  2027-01-12T01:17:09Z         EXAMPLE
```

A `pre_published` line is the next day's pair, so a ring with one has pairs until the end of the next day (UTC). A ring with only an `active` line ends at the next midnight UTC: repair it now. `date -u` shows the time.

This step only reads.

### Step 2: Look at the CronJob

```sh
kubectl -n NAMESPACE get cronjob NAME-mint
```

Sample output:

```text
NAME           SCHEDULE     TIMEZONE   SUSPEND   ACTIVE   LAST SCHEDULE   AGE
session-mint   17 * * * *   <none>     False     0        23m             41d
```

| You see | Do this |
| --- | --- |
| `SUSPEND` is `True` | Ask who did it. An upgrade in stages suspends it on purpose. Otherwise resume it (below) |
| `LAST SCHEDULE` is old or `<none>` | `kubectl -n NAMESPACE describe cronjob NAME-mint` shows the events |
| `LAST SCHEDULE` is recent | The runs fail. Go to step 3 |
| `NotFound` | The chart's CronJob is gone. Restore it with `helm upgrade`, with [a values file that holds all current values](sessionsitebusy.md#step-3-add-room) |
| All is well, and the log of step 3 shows successful runs | The alert lacks its metric. See "Afterwards" |

To resume:

```sh
kubectl -n NAMESPACE patch cronjob NAME-mint -p '{"spec":{"suspend":false}}'
```

Roll back with the same command and `true`. Where a repository manages the cluster, make the change there.

### Step 3: Read the log of the last runs

```sh
kubectl -n NAMESPACE get jobs
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=mint --tail=50
```

A failed ring prints one line (sample):

```text
failed site=docs purpose=identity-header generation=20438 request_id=EXAMPLE: <error>
```

| The log says | Do this |
| --- | --- |
| `failed site=...` with a refusal of the key service | Look at the root key's policy, at the minter's role, and at `keys.rootInstallation`. It must equal the string in the key policy, character for character |
| `failed site=...` with a store error | Look at the minter's right to write, and at the store's health |
| `waiting for the key driver to listen on its socket` or `the key driver does not listen on its socket, going on` | Look at the `key` sidecar of the Job's pod: `kubectl -n NAMESPACE logs POD -c key`. Up to 0.14.1 these two lines do not exist: look there for `failed` lines too |
| No log at all | The pod did not start. `kubectl -n NAMESPACE describe pod POD` shows why: image, node, or swap |

A run that hangs is stopped after `mint.activeDeadlineSeconds` (600).

This step only reads.

### Step 4: Run mint by hand

```sh
kubectl -n NAMESPACE create job --from=cronjob/NAME-mint mint-now
kubectl -n NAMESPACE wait --for=condition=complete --timeout=10m job/mint-now
kubectl -n NAMESPACE logs job/mint-now -c mint
```

Sample output:

```text
job.batch/mint-now created
job.batch/mint-now condition met
nothing to mint site=docs purpose=identity-header: every generation up to 23h0m0s ahead is made
```

A `minted` or `nothing to mint` line for each ring, and no `failed` line, means success. If `mint-now` exists, take another name. There is nothing to roll back: the run makes only the missing pairs.

## 5. Afterwards

- **See the next run of the schedule succeed.** The success of your Job ends the alert, also when the CronJob is still broken. After minute 17, run step 2 and check that `LAST SCHEDULE` is new and that its Job completed.
- If the CronJob is healthy and the alert still fires, look for `kube_cronjob_created{namespace="NAMESPACE",cronjob="NAME-mint"}` in Prometheus. Without kube-state-metrics, set `monitoring.rules.mint.enabled: false` and watch the CronJob another way.
- [SessionSigningPairsEnding](sessionsigningpairsending.md) reads the servers. If it fires too, the pairs are close to their end.

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the CronJob](../../../charts/session/templates/mint.yaml), [mint](../../../cmd/session/mint.go).
