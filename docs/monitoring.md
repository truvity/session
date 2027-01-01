# Monitoring: turn it on, the alerts, by symptom

`session serve` has `/metrics` on its admin port, 9090. The chart can make the scrape and the alerts, as a PodMonitor and a PrometheusRule of the Prometheus Operator (`monitoring.coreos.com/v1`). Each alert has a page that says what to do. Some problems reach no alert: see [by symptom](#by-symptom).

## Turn it on

Both are off by default. The cluster must have the operator's definitions before you turn them on.

```yaml
monitoring:
  podMonitor: {enabled: true, labels: {release: prometheus}}   # the label your Prometheus selects by, when it has one
  rules: {enabled: true, labels: {release: prometheus}}
networkPolicy:
  metricsFrom: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}}]   # where your Prometheus runs
```

- With the chart's NetworkPolicy on, the scrape gets through only from `networkPolicy.metricsFrom`. The chart refuses the PodMonitor without it.
- With a scrape of your own, leave the PodMonitor off. Give the label `job` of its series in `monitoring.rules.job`. The series need the label `namespace` too.
- Scrape at least once a minute. With the alerts on, the chart refuses a `monitoring.podMonitor.interval` of more.

## What the alerts need

- All alerts but one read session's own metrics, so they need the scrape.
- **SessionMintNotSucceeding needs kube-state-metrics**, the add-on that turns Kubernetes objects into metrics, with the label `namespace` of its series being the CronJob's. `mint` runs and ends, so nothing scrapes it. Without kube-state-metrics, set `monitoring.rules.mint.enabled: false`, or the alert fires all the time, and watch the CronJob another way. [SessionSigningPairsEnding](how-to/alerts/sessionsigningpairsending.md) reads the servers and stays on, but it comes later.

## The alerts

`unavailablePercent` is `monitoring.rules.unavailablePercent` (1 by default). The times are those of the [chart's rules](../charts/session/templates/prometheusrule.yaml).

| Alert | Severity | Fires when | Page |
| --- | --- | --- | --- |
| SessionDown | critical | No server is scraped for 5 minutes | [Runbook](how-to/alerts/sessiondown.md) |
| SessionSiteNotServed | critical | A server does not serve a site for 10 minutes | [Runbook](how-to/alerts/sessionsitenotserved.md) |
| SessionCheckUnavailable | critical | More than `unavailablePercent` of a site's checks answer 503 | [Runbook](how-to/alerts/sessioncheckunavailable.md) |
| SessionSigningPairsEnding | critical | Under `22 - maxAgeHours` hours of signing keys are left, for 15 minutes | [Runbook](how-to/alerts/sessionsigningpairsending.md) |
| SessionMintNotSucceeding | critical | The CronJob of `mint` has no success for `maxAgeHours`, or has no series | [Runbook](how-to/alerts/sessionmintnotsucceeding.md) |
| SessionSignInFailing | warning | 3 sign-ins of a site fail at the issuer and none succeeds | [Runbook](how-to/alerts/sessionsigninfailing.md) |
| SessionIssuerRefusesClient | critical | The issuer answers 3 token exchanges with `invalid_client` | [Runbook](how-to/alerts/sessionissuerrefusesclient.md) |
| SessionSiteBusy | warning | More than `unavailablePercent` of requests are over the site's cap, for 10 minutes | [Runbook](how-to/alerts/sessionsitebusy.md) |
| SessionAuditDropped | critical | An audit record was not sent in 15 minutes | [Runbook](how-to/alerts/sessionauditdropped.md) |
| SessionStoreWriteFailed | critical | More than 2% of checks fail to write to the store, for 15 minutes | [Runbook](how-to/alerts/sessionstorewritefailed.md) |
| SessionDataKeyMissing | critical | A sign-in is refused because a data key is gone from the store | [Runbook](how-to/alerts/sessiondatakeymissing.md) |
| SessionLogoutRevocationFailed | warning | More than 2 logouts in 6 hours cannot revoke the refresh token | [Runbook](how-to/alerts/sessionlogoutrevocationfailed.md) |
| SessionLogoutUnfinished | warning | A sign-out was given up before the sessions ended | [Runbook](how-to/alerts/sessionlogoutunfinished.md) |
| SessionItemsSkipped | warning | A server left out items of the store | [Runbook](how-to/alerts/sessionitemsskipped.md) |
| SessionMoveUnfinished | warning | `keys.wraps` or `keys.entries` is off its default for 3 days | [Runbook](how-to/alerts/sessionmoveunfinished.md) |

Each alert links to its page at the tag of your chart's release. A chart taken from git links to `master`.

## By symptom

In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise. `helm get notes RELEASE -n NAMESPACE` prints commands with your names.

### Sign-ins answer 503

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=30m --tail=1000 | grep 'sign-in path refused'
```

| `reason` on the line | Likely cause | Page |
| --- | --- | --- |
| `audit` | The audit transport does not take records. Nobody can sign in | [SessionAuditDropped](how-to/alerts/sessionauditdropped.md) |
| `store` | The session store | [SessionStoreWriteFailed](how-to/alerts/sessionstorewritefailed.md) |
| `key_store` | The key service or KMS | [SessionCheckUnavailable](how-to/alerts/sessioncheckunavailable.md#key_store) |
| `rotate` | A data key is gone from the store. First find out why | [SessionDataKeyMissing](how-to/alerts/sessiondatakeymissing.md) |
| `status N` or `token` (answered 502, not 503) | The issuer, or session cannot sign | [SessionSignInFailing](how-to/alerts/sessionsigninfailing.md) |
| `token`, with no issuer fault, right after `session ring revoke` | No signing key until `mint` runs | [SessionSigningPairsEnding](how-to/alerts/sessionsigningpairsending.md) |

### Pages answer 503

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
```

In a second terminal:

```sh
curl -s http://127.0.0.1:9090/metrics | grep -E 'session_checks_total.*unavailable|session_site_unavailable_total|session_site_inflight_refused_total'
```

| What rises | Page |
| --- | --- |
| `session_checks_total`, by its `reason` | [SessionCheckUnavailable](how-to/alerts/sessioncheckunavailable.md) |
| `session_site_unavailable_total` (503 `site_unavailable`) | [SessionSiteNotServed](how-to/alerts/sessionsitenotserved.md) |
| `session_site_inflight_refused_total` (503 `site_busy`) | [SessionSiteBusy](how-to/alerts/sessionsitebusy.md) |
| Nothing, and the proxy still answers 503 | The proxy cannot reach session: [SessionDown](how-to/alerts/sessiondown.md), then `networkPolicy.proxyFrom` |

### People are signed out

```sh
curl -s http://127.0.0.1:9090/metrics | grep -E 'session_login_required_total|session_idle_refresh_failed_total|session_refreshes_total'
```

Forward the port first, as above. `session_login_required_total` has a `cause`: `no_cookie` is a browser that sent no session cookie, `no_session` is a cookie whose session is gone.

| You see | Likely cause |
| --- | --- |
| `session_idle_refresh_failed_total` rises | Writes fail, and active people reach the idle limit: [SessionStoreWriteFailed](how-to/alerts/sessionstorewritefailed.md), or [SessionDataKeyMissing](how-to/alerts/sessiondatakeymissing.md) when it fires too |
| `session_refreshes_total` with `outcome="ended"` rises | The issuer ended the sessions, as it should |
| `session_refreshes_total` with `outcome="error"` rises, and few or no checks are 503 | The issuer fails refreshes for a while, and requests pass on the old access token until it ends ([0083](decisions/0083-a-temporary-failure-of-a-refresh.md)) |
| `no_session` rises for everybody, with no failed write | The store was emptied or replaced, or the key format changed. See [signing keys](key-rotation.md) |
| Only `no_cookie` | The browser or the proxy drops the cookie |

### A sign-out does not arrive

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=2h --tail=2000 | grep -E "back-channel logout|person's logout"
```

Follow [SessionLogoutUnfinished](how-to/alerts/sessionlogoutunfinished.md). No line proves nothing: a logout that works at the first try logs nothing, and a logout token that session refuses leaves only an audit record. So look for the logout in your audit records, and for the issuer's request in your proxy's access log. If neither has it, check the logout address registered [at the issuer](install.md#register-the-client-at-the-issuer).

### Pods do not start

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --tail=50 --prefix
```

Follow [SessionDown](how-to/alerts/sessiondown.md), step 2. A rollout whose new pods do not start leaves the old ones serving, and no alert of session fires. The alerts on Deployments that come with most Prometheus installations show it.

## What no alert sees

- Most failed sign-ins. The alerts see two kinds only: those that fail at the issuer, when none succeeds ([SessionSignInFailing](how-to/alerts/sessionsigninfailing.md)), and those refused because a data key is gone from the store ([SessionDataKeyMissing](how-to/alerts/sessiondatakeymissing.md)). `session_signins_total` counts all of them by outcome and reason ([telemetry](telemetry.md#metrics)). A sign-in from outside, on a schedule, sees them all: `session-signin check` does one with a test identity.
- The 503 of a site over its cap and of a site that is not served are not in `session_checks_total`. They have alerts of their own, [SessionSiteBusy](how-to/alerts/sessionsitebusy.md) and [SessionSiteNotServed](how-to/alerts/sessionsitenotserved.md).
