# SessionSiteBusy

Warning. Some requests of a site are answered 503 `site_busy`, because more checks run at once than the site's cap allows. Act now if people complain. Otherwise it can wait until morning. [Go to the steps](#4-steps).

## 1. Purpose

At the end, the site stays under its cap.

The **cap** is `siteMaxInflight`: the most checks of one site that one server runs at the same time. A **check** is the question your proxy asks session for each request. With a cap of 0, the default, there is no cap. The alert says that for 10 minutes more than `monitoring.rules.unavailablePercent` (1 by default) of the site's requests were over it. These requests are not in `session_checks_total`, so [SessionCheckUnavailable](sessioncheckunavailable.md) does not see them.

## 2. Preconditions

- The chart `session` made the installation.
- You may read logs, forward a port, and change the values of the release.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| The cause is often slow checks, not more traffic | A slow store or issuer: checks take longer, so more run at once |
| One client can cause it | One address in the proxy's access log |
| A higher cap hides a slow store | Requests wait longer, and the alert comes back |
| Each server counts for itself | Adding replicas shares the load |

## 4. Steps

### Step 1: Confirm, and look at the speed

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
```

In a second terminal:

```sh
curl -s http://127.0.0.1:9090/metrics | grep -E 'session_site_inflight_refused_total|session_check_duration_buckets_total.*outcome="allow"'
```

Sample output:

```text
session_site_inflight_refused_total{site="docs"} 1532
session_check_duration_buckets_total{site="docs",outcome="allow",le="0.01"} 210
session_check_duration_buckets_total{site="docs",outcome="allow",le="+Inf"} 9000
```

The second kind of line counts checks that took at most `le` seconds. In Prometheus, the 99th percentile is:

```promql
histogram_quantile(0.99, sum by (site, le) (rate(session_check_duration_buckets_total{outcome="allow"}[5m])))
```

This step only reads.

### Step 2: Decide what is slow or large

| You see | Do this |
| --- | --- |
| Checks are slow | Repair what is slow: the store, or the issuer on exchanges. See [SessionCheckUnavailable](sessioncheckunavailable.md), step 2 |
| Checks are fast, and many more requests than usual come from one client | Stop it at the proxy |
| Checks are fast, and the load is real | Step 3 |

Roll back a block at the proxy by removing it.

### Step 3: Add room

Add more replicas (`replicaCount`), or raise `siteMaxInflight`. `helm upgrade --values` replaces all values of the release, so the file must hold ALL current values. Start from the release, not from an old file: an old file can reset `keys.wraps`, `keys.entries` or `keys.revokedKids`.

```sh
helm -n NAMESPACE get values RELEASE -o yaml > values.yaml
helm -n NAMESPACE list
```

Change the value in `values.yaml`. Then upgrade with the same chart version, shown by `helm list`:

```sh
helm upgrade --install RELEASE oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace NAMESPACE --values values.yaml
```

Sample output:

```text
Release "session" has been upgraded. Happy Helming!
```

Watch the pods become ready with `kubectl -n NAMESPACE rollout status deploy/NAME`. Where a repository manages the cluster, change the values there instead.

Roll back with `helm -n NAMESPACE rollback RELEASE REVISION`; `helm -n NAMESPACE history RELEASE` lists the revisions.

## 5. Afterwards

- The alert ends when the share of refused requests is under the limit.
- Watch the memory and CPU of the server pods after a higher cap (`resources` in the values). The server sets Go's memory limit to 75 % of `limits.memory`, unless you give it a `GOMEMLIMIT`. High CPU and slow answers with memory near that limit mean that it is too small: raise `limits.memory`.
- If a client flooded the site, keep the limit at the proxy.

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [metrics](../../telemetry.md#metrics).
