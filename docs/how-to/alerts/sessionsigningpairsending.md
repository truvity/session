# SessionSigningPairsEnding

Critical. A site is about to have no key to sign with, or has none. Sign-in and every request that needs a signature then fail. Make new signing pairs with `session mint` now. Do not restart the servers. If the store failed, or was changed or restored, [rule out a lost store](#step-3-make-the-pairs-now) before you make pairs. [Go to the steps](#4-steps).

## 1. Purpose

At the end, the ring of the alert has a signing pair for the next day, and the alert is over.

- A **signing pair** is the key pair that session signs with during one day (UTC).
- A **ring** is the list of signing pairs of one site for one purpose. The labels `site` and `purpose` of the alert name it.
- **`session mint`** is the command that makes the pairs. The chart runs it every hour, as a CronJob.

The alert says that for 15 minutes a server has seen too little time left until the last pair of the ring ends, or no pair at all. The limit is 22 minus `monitoring.rules.mint.maxAgeHours` hours, and at least 1. With the default of 6, the limit is 16 hours.

A pair ends at midnight UTC. `date -u` shows the time now.

## 2. Preconditions

- The chart `session` made the installation.
- You may read pods, logs and CronJobs in the namespace of session. You may create a Job there and run a command in a server pod.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment. It is `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise. The chart prints its commands with your names:

```sh
helm get notes RELEASE -n NAMESPACE
```

- Some repairs need a person who may change the root key's policy, the roles, or the store. The **root key** is the KMS key, or key of your key service, that protects the signing pairs.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| A restart of the servers makes no pair. After the pairs ended, a restarted server does not start | The log says ``the ring has no active generation: run `session mint` first`` |
| A run by hand hides a broken schedule, because a Job made from the CronJob counts as its run | [SessionMintNotSucceeding](sessionmintnotsucceeding.md) ends, and comes back hours later |
| `mint` does not repair a lost store. A store that was emptied, replaced or restored needs every server stopped first | New pairs appear, sign-in can work, and the next pod that starts may refuse: see [step 3](#step-3-make-the-pairs-now) |
| `mint` is suspended on purpose. An upgrade in stages suspends the CronJob | `SUSPEND` is `True` in step 1. Ask who did it |
| The alert without a fault: `maxAgeHours` is shorter than the time between two runs of `mint` | It fires at the same hours every day, and `mint` has no `failed` line |
| A site that any one replica does not serve is not watched by this alert, on any replica | [SessionSiteNotServed](sessionsitenotserved.md) fires, and this one does not |

## 4. Steps

### Step 1: See whether mint runs

```sh
kubectl -n NAMESPACE get cronjob NAME-mint
```

Sample output:

```text
NAME           SCHEDULE     TIMEZONE   SUSPEND   ACTIVE   LAST SCHEDULE   AGE
session-mint   17 * * * *   <none>     False     0        23m             41d
```

`SUSPEND` must be `False`, and `LAST SCHEDULE` recent. If `SUSPEND` is `True` and no upgrade is running, resume it:

```sh
kubectl -n NAMESPACE patch cronjob NAME-mint -p '{"spec":{"suspend":false}}'
```

Roll back with the same command and `true`. If a repository manages the cluster, make the change there too.

### Step 2: Read what the last runs said

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=mint --tail=50
```

A good run prints one line for each pair that it made, or for each ring with nothing to make (sample):

```text
minted site=docs purpose=identity-header generation=20438 kid=EXAMPLE state=pre_published request_id=EXAMPLE
nothing to mint site=docs purpose=client-assertion: every generation up to 23h0m0s ahead is made
```

The log also has each event as a JSON line. Find the lines of the site and purpose of the alert.

| The log says | Do this |
| --- | --- |
| `minted` or `nothing to mint` for the ring | `mint` works. Go to step 4 |
| `failed site=... purpose=...` and an error | Repair what the error names (below). Then step 3 |
| `site not minted for`, or the run ends with `session: site NAME: ...` | `mint` cannot read the site or its store. Repair what the line names |
| No line for the site of the alert | Compare the site documents and settings of the CronJob with those of the Deployment |
| No log, or `No resources found` | No pod of `mint` is left. Run `kubectl -n NAMESPACE describe cronjob NAME-mint`, and go to step 3 |

What a `failed` line usually points to:

- **The root key refuses the minter.** Look at the key policy of the root key and at the minter's role. `keys.rootInstallation` in the values must be exactly the string that the key policy names. The line's `request_id`, when KMS gave one, finds the call in CloudTrail.
- **The store refuses the write.** Look at the minter's right to write, and at the store's capacity.
- **The pod does not start.** Run `kubectl -n NAMESPACE describe pod POD`. The process also refuses to start on a node whose memory it cannot keep out of swap.

This step only reads, so there is nothing to roll back.

### Step 3: Make the pairs now

First find out whether the store is the same one as before. Ask who runs it what happened to it.

- **It never failed or changed.** Make the pairs, below.
- **It was only away.** Calls to it fail or failed: a `failed` line of `mint` with a store error, `ring reconcile` with an `error`, or checks with the reason `store`. The data is still there. Wait until it answers. Then make the pairs, below. It is **not** this case when the errors say that the table, schema or database does not exist: check that the server's settings name the right one, and if they do, it was emptied or replaced. After a failover to a server that lacked the last writes, it counts as restored from an older copy.
- **It was emptied or replaced.** It answers, but the data is gone: the table or database is new, or `session_login_required_total` with `cause="no_session"` rises for everybody with no failed write. **Do not only mint.** Follow [when the store is lost](../../choose-installation.md#when-the-store-is-lost): stop every `serve`, empty the store, `mint`, start.
- **It was restored from an older copy** shortly before the fault ([how to see it](sessiondatakeymissing.md#step-2-find-out-why-the-key-is-gone)). The same four steps. **Do not keep the copy.**

```sh
kubectl -n NAMESPACE create job --from=cronjob/NAME-mint mint-now
kubectl -n NAMESPACE wait --for=condition=complete --timeout=10m job/mint-now
kubectl -n NAMESPACE logs job/mint-now -c mint
```

Sample output:

```text
job.batch/mint-now created
job.batch/mint-now condition met
minted site=docs purpose=identity-header generation=20438 kid=EXAMPLE state=pre_published request_id=EXAMPLE
```

The log must have no `failed` line. If `mint-now` exists already, take another name, such as `mint-now-2`. If the wait ends without `condition met`, read the log and go back to step 2.

There is nothing to roll back. The run makes only the missing pairs, those that the schedule would have made.

### Step 4: See what a server sees

`session ring show` prints the rings. It needs the same flags as the server. Take the whole command from the notes, under "The signing keys, from inside a server pod" (`helm get notes RELEASE -n NAMESPACE`). It starts so:

```sh
kubectl -n NAMESPACE exec deploy/NAME -c session -- session ring show ...
```

Sample output:

```text
PURPOSE          SLOT  GENERATION  STATE          SINCE                 SIGNS  KID
identity-header  -     20437       active         2027-01-12T00:00:00Z  yes    EXAMPLE
identity-header  -     20438       pre_published  2027-01-12T01:17:09Z         EXAMPLE
```

Each ring must have one line with `yes` under `SIGNS`. From about 01:00 UTC it must also have a `pre_published` line, which is the next day's pair.

If a ring shows `this node holds no active key: it signs nothing`, the site is failing now. Go back to step 3.

If `mint` works and the server still shows no new pair, the server cannot read the ring. Look for the reason:

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --tail=500 | grep -E 'ring reconcile|cannot be opened'
```

`ring reconcile` with an `error` means that the server cannot read the store or the ring. `a signing pair of the ring cannot be opened` means that the root key refused the server: see the key policy and the server's role. After the repair, do not restart. A server reads the ring again about every minute.

This step only reads, so there is nothing to roll back.

## 5. Afterwards

- The alert ends by itself after a server has read the new pair. If it still fires after 15 minutes, do step 4 again.
- See the next scheduled run succeed. By default `mint` runs at minute 17 of every hour. Without this check, a broken schedule comes back later.
- If the alert fired without a fault, set `monitoring.rules.mint.maxAgeHours` to more than the time between two runs of `mint`. This matters also with `monitoring.rules.mint.enabled: false`, because this alert uses the value.
- If the pairs had ended before the repair, sign-ins failed from midnight UTC until the new pair. Say so in your incident report.
- Related: [SessionMintNotSucceeding](sessionmintnotsucceeding.md), [SessionSiteNotServed](sessionsitenotserved.md), [SessionSignInFailing](sessionsigninfailing.md).

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [mint](../../../cmd/session/mint.go), [ring](../../../cmd/session/ring.go), [signing keys](../../key-rotation.md).
