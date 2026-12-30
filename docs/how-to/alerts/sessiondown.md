# SessionDown

Critical. Prometheus has scraped no server of session for 5 minutes. Either no server runs, and then sign-in and every checked request fail, or only the scrape is broken. Look at the pods now. [Go to the steps](#4-steps).

## 1. Purpose

At the end, the server pods are ready and Prometheus scrapes them again.

While this alert fires, the other alerts that read the servers' metrics cannot fire.

## 2. Preconditions

- The chart `session` made the installation.
- You may read pods, logs and events in the namespace of session, and forward a port to a pod.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| A restart does not help when the server cannot start | The new pod ends with the same line. Read the line first |
| A server must have a signing pair to start, the keys that sign with it | ``run `session mint` first`` |
| A server with an unreachable key store waits, and listens on nothing for about 2 minutes | `the key store is not available, trying again` |
| A rollback across a change of `keys.wraps`, `keys.entries` or `keys.dataKeys` loses or refuses data | See [signing keys](../../key-rotation.md) before `helm rollback` |

## 4. Steps

### Step 1: Look at the pods

```sh
kubectl -n NAMESPACE get pods -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server
```

Sample output:

```text
NAME                       READY   STATUS             RESTARTS      AGE
session-7c9d8b5f4-4kq2m    0/1     CrashLoopBackOff   6 (2m ago)    11m
session-7c9d8b5f4-xx8vd    0/1     CrashLoopBackOff   6 (90s ago)   11m
```

| You see | Do this |
| --- | --- |
| Pods `1/1 Running` | The servers work. The scrape is broken: go to step 3 |
| `CrashLoopBackOff` or `0/1 Running` | Step 2 |
| `Pending` or `ImagePullBackOff` | `kubectl -n NAMESPACE describe pod POD` shows the reason in its events |
| No pods | Look at `kubectl -n NAMESPACE get deploy NAME`. A replica count of 0 is set on purpose during an upgrade in stages |

This step only reads.

### Step 2: Read why a server does not start

```sh
kubectl -n NAMESPACE logs POD -c session --tail=50
kubectl -n NAMESPACE logs POD -c session --previous --tail=50
```

A start that fails ends with a line `session: <reason>`. The other lines are JSON. Sample:

```text
session: site "docs", purpose "identity-header": the ring has no active generation: run `session mint` first, which makes the generations (decision 0052), and start the service after it
```

| The line says | Meaning, and what to do |
| --- | --- |
| ``run `session mint` first`` | A ring has no signing pair for today. Follow [SessionSigningPairsEnding](sessionsigningpairsending.md), steps 2 and 3 |
| `the key store is not available` | The KMS or key service did not answer within 2 minutes. Look at it. The pod retries by itself |
| `a data key cannot be made: the root refused the GenerateDataKey`, `... cannot be opened: the root refused the Decrypt` | The key policy or the role refuses the server. `keys.rootInstallation` must equal the string in the key policy |
| `postgres is not ready, trying again` | The database does not answer. Look at it |
| `the process cannot be hardened` | session keeps its memory out of swap, and this node does not allow it. Look at the node |
| `no site can be served: ...` | Every site file failed. See [SessionSiteNotServed](sessionsitenotserved.md) |

After the cause is repaired, Kubernetes starts the pod again by itself. To start it at once, delete the pod with `kubectl -n NAMESPACE delete pod POD`.

This step only reads.

### Step 3: Repair the scrape

Check the server itself. Run the port forward in one terminal:

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
```

And in a second:

```sh
curl -s http://127.0.0.1:9090/healthz
curl -s http://127.0.0.1:9090/metrics | grep '^session_site_up'
```

Sample output:

```text
ok
session_site_up{site="docs"} 1
```

If that works, the fault is between Prometheus and the pod. Look at:

1. The target in Prometheus (Status, Targets), and its error.
2. `networkPolicy.metricsFrom` in the values. It must select your Prometheus: `kubectl -n NAMESPACE get networkpolicy`.
3. The PodMonitor and its labels: `kubectl -n NAMESPACE get podmonitor NAME -o yaml`. Your Prometheus selects PodMonitors by a label.
4. With a scrape of your own, `monitoring.rules.job`. It must be the label `job` of the series, and the series need the label `namespace`.

Change a wrong value with `helm upgrade` and [a values file that holds all current values](sessionsitebusy.md#step-3-add-room). Roll back with `helm -n NAMESPACE rollback RELEASE REVISION`; `helm -n NAMESPACE history RELEASE` lists the revisions. Heed the last trap above.

## 5. Afterwards

- The alert ends a few minutes after a server is scraped again.
- Check that you can sign in to a site.
- A rollout whose new pods do not start leaves the old ones serving, and no alert of session fires. Run `kubectl -n NAMESPACE get deploy NAME` to see that all replicas are up to date.

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the start of serve](../../../cmd/session/app.go), [when the key store is not available](../../key-rotation.md#when-the-key-store-is-not-available).
